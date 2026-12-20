package com.jacksonlin.labs.appos;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import com.jacksonlin.labs.appos.adb.AdbConnection;
import com.jacksonlin.labs.appos.adb.ShellResult;
import com.jacksonlin.labs.appos.adb.SyncClient;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONObject;

/**
 * M7-04 (docs/12 §5.2–§5.4, §6.2, docs/11 F-NET-05, F-NET-08): the guest agent, from the App.
 *
 * <p>Two jobs, both tied to the resident instance (Main.startResident):
 * <ul>
 * <li><b>Link.</b> While the instance runs, the App holds the stream {@code open-pipe appos.agent}
 * gives over the control channel, one guest connection at a time, and opens the next one when it
 * ends. The pipe has no authentication: any guest process can connect and claim to be the agent.
 * The service already lets only whitelisted messages through (ctl.rs, appos_proto::agent); this
 * side checks again with {@link AgentProto.GuestReader} and closes the stream on anything else.
 * What a guest message can do here is limited to telling the App whether the guest's network is
 * up ({@code hello}, {@code net-state}): it is recorded and logged, nothing else. To a hello the
 * App answers with the connectivity check URLs ({@code probe}, the setting) and {@code net up}
 * (metered as the phone's network is; {@code net down} when the phone has none). M7-05: as the
 * phone's network changes, {@link HostNet} sends the new state the same way ({@link #hostNetChanged}).
 * <li><b>Install.</b> Once per boot, at sys.boot_completed, over the internal adb channel
 * ({@code open-local tcp 5555}): the agent's versionCode in the guest against the bundled one
 * (AgentPlan), {@code sync:} push of assets/appos-agent.apk and {@code pm install} when they
 * differ, and then always {@code am start-foreground-service} of the agent's service.
 * </ul>
 * The state goes to files/release-smoke/agent.json for tools/release-smoke.sh (agent).
 */
final class Agent {
    private Agent() {}

    private static final String TAG = "M1";
    static final String SMOKE = "agent";
    /** adbd can take a while after sys.boot_completed; the push and pm install too. */
    private static final long CONNECT_MS = 60000;
    private static final long CNXN_MS = 15000;
    /** open-pipe waits for the guest's connection; the call ends early when the instance does. */
    private static final long PIPE_WAIT_MS = 24L * 3600 * 1000;

    private static final Object LOCK = new Object();
    private static Context context;
    private static boolean running;
    private static int generation;
    private static ParcelFileDescriptor stream;
    private static FileOutputStream out;
    private static boolean installStarted;

    // The record (under LOCK).
    private static String installResult = "pending";
    private static long installedBefore = -2;
    private static long bundled = -1;
    private static String action = "";
    private static boolean startOk;
    private static String installError = "";
    private static int helloVersion = -1;
    private static boolean registered, validated;
    private static int links, bad;
    private static String defaultNetwork = "";
    private static String guestPrivateDns = "", guestProbeHttp = "", guestProbeHttps = "";

    /** The resident instance started: its service attaches to Ctl soon. */
    static void instanceStarted(Context c) {
        synchronized (LOCK) {
            context = c.getApplicationContext();
            running = true;
            installStarted = false;
            installResult = "pending";
            installedBefore = -2;
            action = "";
            startOk = false;
            installError = "";
            helloVersion = -1;
            registered = validated = false;
            links = bad = 0;
            defaultNetwork = "";
            guestPrivateDns = guestProbeHttp = guestProbeHttps = "";
            final int gen = ++generation;
            Thread t = new Thread(new Runnable() {
                @Override public void run() { linkLoop(gen); }
            }, "appos-agent-link");
            t.setDaemon(true);
            t.start();
        }
    }

    /** The instance ended: the stream is gone with it. */
    static void instanceEnded() {
        synchronized (LOCK) {
            running = false;
            generation++;
            closeLocked();
        }
    }

    /** sys.boot_completed of the resident instance: check, install and start the agent. */
    static void booted(Context c) {
        synchronized (LOCK) {
            if (!running || installStarted) return;
            installStarted = true;
            final int gen = generation;
            final Context app = c.getApplicationContext();
            Thread t = new Thread(new Runnable() {
                @Override public void run() { install(app, gen); }
            }, "appos-agent-install");
            t.setDaemon(true);
            t.start();
        }
    }

    /** The connectivity check setting changed: tell a connected agent at once. */
    static void probeChanged(Context c) {
        byte[] frame = probeFrame(c.getApplicationContext());
        synchronized (LOCK) {
            writeLocked(frame);
        }
    }

    static String[] probe(Context c) {
        SharedPreferences p = c.getSharedPreferences(SettingsActivity.PREFS, Context.MODE_PRIVATE);
        return AgentPlan.probe(p.getString(AgentPlan.PROBE_MODE, AgentPlan.MODE_DEFAULT),
                p.getString(AgentPlan.PROBE_HTTP, ""), p.getString(AgentPlan.PROBE_HTTPS, ""));
    }

    private static byte[] probeFrame(Context c) {
        String[] urls = probe(c);
        byte[] frame = AgentProto.encodeProbe(urls[0], urls[1]);
        return frame != null ? frame : AgentProto.encodeProbe("", "");
    }

    // -- the link --------------------------------------------------------------------------

    private static boolean current(int gen) {
        synchronized (LOCK) { return running && gen == generation; }
    }

    private static void linkLoop(int gen) {
        while (current(gen)) {
            ParcelFileDescriptor pfd;
            try {
                pfd = Ctl.openPipe(AgentProto.PIPE, PIPE_WAIT_MS);
            } catch (InterruptedException e) {
                return;
            } catch (IOException e) {
                if (!current(gen)) return;
                Log.i(TAG, "agent: open-pipe: " + e.getMessage());
                SystemClock.sleep(2000);
                continue;
            }
            FileOutputStream o = new FileOutputStream(pfd.getFileDescriptor());
            synchronized (LOCK) {
                if (!running || gen != generation) {
                    try { pfd.close(); } catch (IOException ignored) { }
                    return;
                }
                closeLocked();
                stream = pfd;
                out = o;
                links++;
            }
            Log.i(TAG, "agent: link " + links);
            serve(pfd, gen);
            boolean was;
            synchronized (LOCK) {
                if (stream == pfd) closeLocked();
                was = registered || validated;
                registered = validated = false;
            }
            // M7-06: a guest connecting and leaving over and over writes nothing; a lost network does.
            if (was) record();
        }
    }

    /** Reads guest messages until the stream ends or one is not whitelisted. */
    private static void serve(ParcelFileDescriptor pfd, int gen) {
        AgentProto.GuestReader reader = new AgentProto.GuestReader();
        List<Object> got = new ArrayList<Object>();
        byte[] buf = new byte[4096];
        try (FileInputStream in = new FileInputStream(pfd.getFileDescriptor())) {
            while (current(gen)) {
                int n = in.read(buf);
                if (n <= 0) return;
                got.clear();
                reader.push(buf, 0, n, got);
                for (Object item : got) {
                    if (item instanceof AgentProto.Bad) {
                        synchronized (LOCK) { bad++; }
                        Log.w(TAG, "agent: closing the link: " + item);
                        return;
                    }
                    handle((AgentProto.GuestMsg) item);
                }
            }
        } catch (IOException e) {
            Log.i(TAG, "agent: link: " + e.getMessage());
        }
    }

    /** M7-06 (security review): a guest process may send whitelisted messages as fast as it likes;
     * what one does here is bounded: a hello gets its two frames back (the service drops what the
     * guest does not read), and the state is logged and written to the record only when it
     * changed, so that repeated messages cost no log line and no disk write. */
    private static void handle(AgentProto.GuestMsg msg) {
        Context c;
        synchronized (LOCK) { c = context; }
        boolean changed;
        if (msg.kind == AgentProto.GuestMsg.Kind.HELLO) {
            byte[] probe = c == null ? AgentProto.encodeProbe("", "") : probeFrame(c);
            byte[] net = HostNet.frame(c);
            synchronized (LOCK) {
                changed = helloVersion != msg.version;
                helloVersion = msg.version;
                writeLocked(probe);
                writeLocked(net);
            }
            if (changed) Log.i(TAG, "agent: hello version " + msg.version);
        } else {
            synchronized (LOCK) {
                changed = registered != msg.registered || validated != msg.validated;
                registered = msg.registered;
                validated = msg.validated;
            }
            if (changed) Log.i(TAG, "agent: net-state registered=" + msg.registered + " validated=" + msg.validated);
        }
        if (changed) record();
    }

    /** M7-05 (docs/12 §5.5): the phone's network changed (HostNet): {@code net up} or
     * {@code net down} to a connected agent. Without one, its next hello gets the state then. */
    static void hostNetChanged(byte[] frame) {
        synchronized (LOCK) {
            writeLocked(frame);
        }
    }

    private static void writeLocked(byte[] frame) {
        if (out == null || frame == null) return;
        try {
            out.write(frame);
        } catch (IOException e) {
            Log.i(TAG, "agent: write: " + e.getMessage());
        }
    }

    private static void closeLocked() {
        if (stream == null) return;
        try { Os.shutdown(stream.getFileDescriptor(), OsConstants.SHUT_RDWR); } catch (ErrnoException ignored) { }
        try { stream.close(); } catch (IOException ignored) { }
        stream = null;
        out = null;
    }

    // -- the installation --------------------------------------------------------------------

    private static void install(Context app, int gen) {
        long mine = -1;
        try {
            mine = app.getPackageManager().getPackageInfo(app.getPackageName(), 0).getLongVersionCode();
        } catch (Exception ignored) {
            // The App's own package is always there.
        }
        synchronized (LOCK) { bundled = mine; }
        String error = "";
        String result = "fail";
        try (Link link = connect(gen)) {
            ShellResult list = link.adb.shell(AgentPlan.LIST_COMMAND);
            long have = AgentPlan.installedVersion(new String(list.stdout, StandardCharsets.UTF_8));
            AgentPlan.Action act = AgentPlan.action(have, mine);
            synchronized (LOCK) { installedBefore = have; action = act.name().toLowerCase(java.util.Locale.ROOT); }
            Log.i(TAG, "agent: guest has " + have + ", bundled " + mine + ": " + act);
            if (act != AgentPlan.Action.KEEP) push(app, link.adb, act);
            ShellResult start = link.adb.shell(AgentPlan.START_COMMAND);
            boolean ok = AgentPlan.startSucceeded(start.exitCode,
                    new String(start.stdout, StandardCharsets.UTF_8), new String(start.stderr, StandardCharsets.UTF_8));
            synchronized (LOCK) { startOk = ok; }
            if (!ok) throw new IOException("am start-foreground-service: " + AgentPlan.excerpt(start.stdout)
                    + " " + AgentPlan.excerpt(start.stderr));
            Log.i(TAG, "agent: service started");
            result = "pass";
            // For the record: the guest's default network once the agent says it registered.
            long until = SystemClock.elapsedRealtime() + 30000;
            while (SystemClock.elapsedRealtime() < until && current(gen)) {
                synchronized (LOCK) { if (registered) break; }
                SystemClock.sleep(500);
            }
            // registered comes right after NetworkAgent.register(); ConnectivityService makes the
            // network the default a moment later (netd builds it first): ask until it has.
            String line = "";
            until = SystemClock.elapsedRealtime() + 30000;
            while (current(gen)) {
                ShellResult cs = link.adb.shell("dumpsys connectivity | grep -m 1 -E '^Active default network: [0-9]+$'");
                line = new String(cs.stdout, StandardCharsets.UTF_8).trim();
                if (line.matches("Active default network: [0-9]{1,6}") || SystemClock.elapsedRealtime() > until) break;
                SystemClock.sleep(1000);
            }
            // And what the agent wrote: Private DNS off, the probe URLs ("null" = the image's).
            String dns = setting(link.adb, "private_dns_mode");
            String http = setting(link.adb, "captive_portal_http_url");
            String https = setting(link.adb, "captive_portal_https_url");
            synchronized (LOCK) {
                defaultNetwork = line.matches("Active default network: [0-9]{1,6}") ? line.substring(24) : "none";
                guestPrivateDns = dns;
                guestProbeHttp = http;
                guestProbeHttps = https;
            }
        } catch (IOException | RuntimeException e) {
            error = e.getMessage() == null ? e.toString() : e.getMessage();
            Log.w(TAG, "agent: install: " + error);
        }
        synchronized (LOCK) {
            installResult = result;
            installError = error.length() > 200 ? error.substring(0, 200) : error;
        }
        record();
    }

    /** One Settings.Global value of the guest's, as a short excerpt. */
    private static String setting(AdbConnection adb, String key) throws IOException {
        ShellResult r = adb.shell("settings get global " + key);
        return AgentPlan.excerpt(r.stdout).replace("|", "").trim();
    }

    /** sync: push of the asset to a fresh path, pm install, removal of the staged file. */
    private static void push(Context app, AdbConnection adb, AgentPlan.Action act) throws IOException {
        String path = AgentPlan.stagePath(new SecureRandom().nextLong());
        try (InputStream apk = app.getAssets().open(AgentPlan.ASSET); SyncClient sync = adb.sync()) {
            sync.push(apk, path, 0644, (int) (System.currentTimeMillis() / 1000));
        }
        try {
            ShellResult r = adb.shell(AgentPlan.installCommand(act, path));
            if (!AgentPlan.installSucceeded(new String(r.stdout, StandardCharsets.UTF_8)))
                throw new IOException("pm install: " + AgentPlan.excerpt(r.stdout) + " " + AgentPlan.excerpt(r.stderr));
            Log.i(TAG, "agent: installed (" + act + ")");
        } finally {
            adb.shell("rm -f " + path);
        }
    }

    /** files/release-smoke/agent.json: the install and the link, replaced whole. */
    private static void record() {
        Context c;
        JSONObject json;
        synchronized (LOCK) {
            c = context;
            if (c == null) return;
            String result = "pass".equals(installResult) && registered ? "pass"
                    : "fail".equals(installResult) ? "fail" : "pending";
            json = Smoke.record(SMOKE, result, Smoke.variant(c), Smoke.debuggable(c));
            try {
                json.put("install", installResult).put("installed_before", installedBefore)
                        .put("bundled", bundled).put("action", action).put("started", startOk)
                        .put("error", installError).put("hello_version", helloVersion)
                        .put("registered", registered).put("validated", validated)
                        .put("links", links).put("bad", bad).put("default_network", defaultNetwork)
                        .put("guest_private_dns_mode", guestPrivateDns).put("guest_probe_http", guestProbeHttp)
                        .put("guest_probe_https", guestProbeHttps);
                String[] probe = probe(c);
                json.put("probe_http", probe[0]).put("probe_https", probe[1]);
            } catch (Exception error) {
                Log.e("M1-ERR", "agent record", error);
            }
        }
        Smoke.write(c.getFilesDir(), SMOKE, json);
    }

    // -- the adb link (as InstallJob's) ----------------------------------------------------

    private static final class Link implements AutoCloseable {
        final ParcelFileDescriptor pfd;
        final AdbConnection adb;
        Link(ParcelFileDescriptor pfd, AdbConnection adb) { this.pfd = pfd; this.adb = adb; }
        @Override public void close() {
            try { Os.shutdown(pfd.getFileDescriptor(), OsConstants.SHUT_RDWR); } catch (ErrnoException ignored) { }
            adb.close();
            try { pfd.close(); } catch (IOException ignored) { }
        }
    }

    /** open-local tcp 5555 (retried while adbd is not listening yet), then CNXN. */
    private static Link connect(int gen) throws IOException {
        long start = SystemClock.elapsedRealtime();
        ParcelFileDescriptor pfd;
        while (true) {
            if (!current(gen)) throw new IOException("the instance ended");
            try {
                pfd = Ctl.openLocal(DevMode.GUEST_ADB_PORT, 10000);
                break;
            } catch (Ctl.CtlException error) {
                if (!"ECONNREFUSED".equals(error.error) || SystemClock.elapsedRealtime() - start > CONNECT_MS)
                    throw error;
                SystemClock.sleep(1000);
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        }
        final FileDescriptor fd = pfd.getFileDescriptor();
        InputStream in = new FileInputStream(fd);
        OutputStream o = new FileOutputStream(fd);
        final java.util.concurrent.atomic.AtomicBoolean shook = new java.util.concurrent.atomic.AtomicBoolean();
        Thread guard = new Thread(new Runnable() {
            @Override public void run() {
                SystemClock.sleep(CNXN_MS);
                if (!shook.get()) {
                    try { Os.shutdown(fd, OsConstants.SHUT_RDWR); } catch (ErrnoException ignored) { }
                }
            }
        }, "appos-agent-cnxn");
        guard.setDaemon(true);
        guard.start();
        try {
            AdbConnection adb = AdbConnection.connect(in, o);
            shook.set(true);
            return new Link(pfd, adb);
        } catch (IOException error) {
            shook.set(true);
            try { pfd.close(); } catch (IOException ignored) { }
            throw error;
        }
    }
}
