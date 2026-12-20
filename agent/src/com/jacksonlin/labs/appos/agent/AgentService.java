package com.jacksonlin.labs.appos.agent;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.ContentResolver;
import android.content.Intent;
import android.media.MediaScannerConnection;
import android.net.IpPrefix;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkAgent;
import android.net.NetworkAgentConfig;
import android.net.NetworkCapabilities;
import android.net.NetworkScore;
import android.net.RouteInfo;
import android.os.Environment;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.provider.Settings;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.VmSocketAddress;
import android.util.Log;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

/**
 * M7-04 (docs/12 §5.2–§5.4): the guest agent's one service.
 *
 * <p>It connects to the host over vsock (CID 2, port 5000, first bytes "pipe:appos.agent" and a
 * NUL; the same entry the guest's clipboard uses), says hello with its versionCode, and then
 * does what the host's messages say: {@code net up} registers one connected Ethernet network
 * (§5.3: eth0, 10.0.2.15/24, default route via 10.0.2.2, DNS 10.0.2.3), {@code net down}
 * unregisters it, {@code probe} sets the URLs NetworkMonitor probes for validation (the App's
 * setting "Connectivity check address"; an empty URL restores the image's default). It reports
 * {@code net-state} whenever registration or validation changes. That is all the host can learn
 * from it; the host checks every message (whitelist, length cap, hang up on anything else).
 *
 * <p>M7-07 (§8.3): {@code scan} and {@code delete} name a file below the emulated volume
 * ({@code 0/Download/x.jpg}) that a guest app wrote, renamed or removed by path, which
 * MediaProvider's daemon never saw (the volume's data plane does not go through it); both are
 * a MediaScannerConnection.scanFile of /storage/emulated/&lt;path&gt;, which indexes a file that
 * is there and drops the rows of one that is not. {@code scan-all} scans the whole volume (at
 * boot, and when the host lost track). None of these is answered.
 *
 * <p>Also on every start: {@code private_dns_mode=off} (§5.4: encryption is the host
 * resolver's). Lessons of M7-01: the capabilities carry NOT_VCN_MANAGED (without it the
 * network meets no default request and is torn down as unwanted), and after
 * onNetworkUnwanted the agent registers again; android:persistent does nothing in /data, so
 * this is a foreground service with START_STICKY, started by the App and by BootReceiver.
 *
 * <p>Threads: one link thread connects, reads and reconnects with backoff; everything about the
 * NetworkAgent runs on the main looper. Log tag AppOSAgent.
 */
public final class AgentService extends Service {
    static final String TAG = "AppOSAgent";
    private static final String CHANNEL = "net";
    private static final String PIPE = "pipe:appos.agent";
    private static final int VMADDR_CID_HOST = 2;
    private static final int PIPE_PORT = 5000;
    private static final String IFACE = "eth0";
    private static final String ADDRESS = "10.0.2.15";
    private static final String GATEWAY = "10.0.2.2";
    /** docs/12 §5.4: a virtual address the service answers through the host's resolver. */
    private static final String DNS = "10.0.2.3";
    /** ConnectivityManager.TYPE_ETHERNET, for the legacy NetworkInfo. */
    private static final int TYPE_ETHERNET = 9;
    /** NetworkAgent.VALIDATION_STATUS_VALID. */
    private static final int VALIDATION_STATUS_VALID = 1;
    private static final String HTTP_URL = "captive_portal_http_url";
    private static final String HTTPS_URL = "captive_portal_https_url";

    private static final Object WRITE = new Object();
    private static Thread link;
    private static volatile FileDescriptor current;

    // Main looper only.
    private Handler main;
    private NetworkAgent agent;
    private boolean wantUp;
    private boolean metered;
    private int mtu = 1500;
    private boolean validated;
    private long unwantedDelayMs = 1000;

    @Override public IBinder onBind(Intent intent) { return null; }

    @Override public void onCreate() {
        super.onCreate();
        main = new Handler(Looper.getMainLooper());
        Log.i(TAG, "service create version " + versionCode());
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        foreground();
        privateDnsOff();
        synchronized (AgentService.class) {
            if (link == null || !link.isAlive()) {
                link = new Thread(new Runnable() {
                    @Override public void run() { linkLoop(); }
                }, "agent-link");
                link.setDaemon(true);
                link.start();
            }
        }
        Log.i(TAG, "start " + (intent == null ? "sticky" : "explicit") + " flags=" + flags);
        storageState();
        return START_STICKY;
    }

    /** M7-07: what an app sees of shared storage (F-FILE-01), one line for the log. */
    private void storageState() {
        java.io.File dir = getExternalFilesDir(null);
        Log.i(TAG, "storage " + Environment.getExternalStorageState() + " extdir=" + dir);
    }

    private void foreground() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, "Network", NotificationManager.IMPORTANCE_MIN));
        Notification n = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_upload_done)
                .setContentTitle("AppOS network").setOngoing(true).build();
        startForeground(1, n);
    }

    private int versionCode() {
        try {
            return (int) getPackageManager().getPackageInfo(getPackageName(), 0).getLongVersionCode();
        } catch (Exception e) {
            return 1;
        }
    }

    private void privateDnsOff() {
        try {
            ContentResolver cr = getContentResolver();
            if (!"off".equals(Settings.Global.getString(cr, "private_dns_mode"))) {
                boolean ok = Settings.Global.putString(cr, "private_dns_mode", "off");
                Log.i(TAG, "private_dns_mode off " + ok);
            }
        } catch (Throwable error) {
            Log.w(TAG, "private_dns_mode: " + error);
        }
    }

    // -- the link to the host ------------------------------------------------------------

    private void linkLoop() {
        long backoff = 500;
        while (true) {
            FileDescriptor fd = null;
            try {
                fd = Os.socket(OsConstants.AF_VSOCK, OsConstants.SOCK_STREAM, 0);
                Os.connect(fd, new VmSocketAddress(PIPE_PORT, VMADDR_CID_HOST));
                writeAll(fd, (PIPE + "\0").getBytes(StandardCharsets.US_ASCII));
                current = fd;
                send(Wire.hello(versionCode()));
                main.post(new Runnable() { @Override public void run() { reportState(); } });
                Log.i(TAG, "link up");
                backoff = 500;
                readLoop(fd);
                Log.i(TAG, "link closed by the host");
            } catch (ErrnoException | IOException e) {
                Log.i(TAG, "link: " + e);
            } finally {
                current = null;
                if (fd != null) {
                    try { Os.close(fd); } catch (ErrnoException ignored) { }
                }
            }
            try { Thread.sleep(backoff); } catch (InterruptedException e) { return; }
            backoff = Math.min(backoff * 2, 10000);
        }
    }

    private static void writeAll(FileDescriptor fd, byte[] b) throws ErrnoException, IOException {
        int off = 0;
        while (off < b.length) {
            int n = Os.write(fd, b, off, b.length - off);
            if (n <= 0) throw new IOException("short write");
            off += n;
        }
    }

    private static void readFully(FileDescriptor fd, byte[] b) throws ErrnoException, IOException {
        int off = 0;
        while (off < b.length) {
            int n = Os.read(fd, b, off, b.length - off);
            if (n <= 0) throw new IOException("eof");
            off += n;
        }
    }

    private void readLoop(FileDescriptor fd) throws ErrnoException, IOException {
        byte[] header = new byte[4];
        while (true) {
            try {
                readFully(fd, header);
            } catch (IOException eof) {
                return;
            }
            long n = (header[0] & 0xffL) | (header[1] & 0xffL) << 8 | (header[2] & 0xffL) << 16 | (header[3] & 0xffL) << 24;
            if (n < 1 || n > Wire.MSG_MAX) throw new IOException("bad length " + n);
            byte[] payload = new byte[(int) n];
            readFully(fd, payload);
            final Wire.HostMsg msg = Wire.parse(payload);
            if (msg == null) throw new IOException("bad message from the host");
            main.post(new Runnable() { @Override public void run() { handle(msg); } });
        }
    }

    /** Writes one frame to the host if the link is up; dropped otherwise (hello resyncs). */
    private static void send(byte[] frame) {
        synchronized (WRITE) {
            FileDescriptor fd = current;
            if (fd == null) return;
            try {
                writeAll(fd, frame);
            } catch (ErrnoException | IOException e) {
                Log.i(TAG, "send: " + e);
            }
        }
    }

    // -- main looper ---------------------------------------------------------------------

    private void reportState() {
        send(Wire.netState(agent != null, agent != null && validated));
    }

    private void handle(Wire.HostMsg msg) {
        switch (msg.kind) {
            case SCAN:
            case DELETE:
                scan("/storage/emulated/" + msg.path);
                return;
            case SCAN_ALL:
                Log.i(TAG, "scan-all");
                scan(Environment.getExternalStorageDirectory().getAbsolutePath());
                return;
            case NET_UP: {
                boolean changed = !wantUp || metered != msg.metered || mtu != msg.mtu;
                wantUp = true;
                metered = msg.metered;
                mtu = msg.mtu;
                Log.i(TAG, "net up metered=" + metered + " mtu=" + mtu);
                if (agent == null) register();
                else if (changed) {
                    agent.sendNetworkCapabilities(capabilities());
                    agent.sendLinkProperties(linkProperties());
                }
                break;
            }
            case NET_DOWN:
                Log.i(TAG, "net down");
                wantUp = false;
                unregister();
                break;
            case PROBE:
                if (probe(msg.http, msg.https) && agent != null) {
                    // NetworkMonitor reads the URLs when the network is created: register anew.
                    unregister();
                    if (wantUp) register();
                }
                break;
        }
        reportState();
    }

    private int scans;

    /** M7-07: index a path again, a file or a whole tree; MediaProvider runs it on its side. */
    private void scan(String path) {
        if (++scans <= 20 || scans % 100 == 1) Log.i(TAG, "scan #" + scans);
        try {
            MediaScannerConnection.scanFile(this, new String[] {path}, null, null);
        } catch (RuntimeException e) {
            Log.w(TAG, "scan: " + e.getClass().getSimpleName());
        }
    }

    /** True when a setting changed. */
    private boolean probe(String http, String https) {
        ContentResolver cr = getContentResolver();
        boolean changed = false;
        try {
            changed |= put(cr, HTTP_URL, http);
            changed |= put(cr, HTTPS_URL, https);
        } catch (Throwable error) {
            Log.w(TAG, "probe settings: " + error);
        }
        Log.i(TAG, "probe http=" + (http.isEmpty() ? "default" : http) + " https="
                + (https.isEmpty() ? "default" : https) + " changed=" + changed);
        return changed;
    }

    private static boolean put(ContentResolver cr, String key, String value) {
        String now = Settings.Global.getString(cr, key);
        String want = value.isEmpty() ? null : value;
        if (want == null ? now == null : want.equals(now)) return false;
        Settings.Global.putString(cr, key, want);
        return true;
    }

    private NetworkCapabilities capabilities() {
        NetworkCapabilities.Builder b = new NetworkCapabilities.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_CONGESTED)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VCN_MANAGED)
                .setLinkUpstreamBandwidthKbps(100000)
                .setLinkDownstreamBandwidthKbps(100000);
        if (!metered) b.addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
        return b.build();
    }

    private LinkProperties linkProperties() {
        try {
            LinkProperties lp = new LinkProperties();
            lp.setInterfaceName(IFACE);
            lp.setLinkAddresses(Collections.singletonList(new LinkAddress(InetAddress.getByName(ADDRESS), 24)));
            lp.addRoute(new RouteInfo(new IpPrefix(InetAddress.getByName("10.0.2.0"), 24), null, IFACE,
                    RouteInfo.RTN_UNICAST));
            lp.addRoute(new RouteInfo(new IpPrefix(InetAddress.getByName("0.0.0.0"), 0),
                    InetAddress.getByName(GATEWAY), IFACE, RouteInfo.RTN_UNICAST));
            lp.setDnsServers(Collections.singletonList(InetAddress.getByName(DNS)));
            lp.setMtu(mtu);
            return lp;
        } catch (java.net.UnknownHostException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private void register() {
        try {
            NetworkScore.Builder score = new NetworkScore.Builder();
            try { score.setLegacyInt(100); } catch (Throwable error) { Log.w(TAG, "setLegacyInt: " + error); }
            NetworkAgentConfig.Builder config = new NetworkAgentConfig.Builder();
            try {
                config.setLegacyType(TYPE_ETHERNET).setLegacyTypeName("ETHERNET");
            } catch (Throwable error) {
                Log.w(TAG, "legacy type: " + error);
            }
            validated = false;
            final NetworkAgent mine = new NetworkAgent(this, Looper.getMainLooper(), TAG, capabilities(),
                    linkProperties(), score.build(), config.build(), null) {
                @Override public void onNetworkUnwanted() {
                    main.post(new Runnable() { @Override public void run() { unwanted(this_()); } });
                }
                private NetworkAgent this_() { return this; }
                @Override public void onValidationStatus(final int status, android.net.Uri redirect) {
                    main.post(new Runnable() { @Override public void run() { validation(this_(), status); } });
                }
            };
            agent = mine;
            Network network = mine.register();
            mine.markConnected();
            Log.i(TAG, "registered " + network);
        } catch (Throwable error) {
            agent = null;
            Log.e(TAG, "register failed", error);
        }
    }

    private void unregister() {
        if (agent == null) return;
        NetworkAgent old = agent;
        agent = null;
        validated = false;
        try { old.unregister(); } catch (Throwable error) { Log.w(TAG, "unregister: " + error); }
        Log.i(TAG, "unregistered");
    }

    private void unwanted(NetworkAgent which) {
        if (which != agent) return;
        Log.w(TAG, "network unwanted; registering again in " + unwantedDelayMs + " ms");
        unregister();
        reportState();
        final long delay = unwantedDelayMs;
        unwantedDelayMs = Math.min(unwantedDelayMs * 2, 60000);
        main.postDelayed(new Runnable() {
            @Override public void run() {
                if (wantUp && agent == null) {
                    register();
                    reportState();
                }
            }
        }, delay);
    }

    private void validation(NetworkAgent which, int status) {
        if (which != agent) return;
        boolean now = status == VALIDATION_STATUS_VALID;
        Log.i(TAG, "validation " + (now ? "valid" : "not valid"));
        if (now) unwantedDelayMs = 1000;
        if (now != validated) {
            validated = now;
            reportState();
        }
    }
}
