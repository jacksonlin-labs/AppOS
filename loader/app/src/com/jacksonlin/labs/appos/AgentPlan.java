package com.jacksonlin.labs.appos;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * M7-04 (docs/12 §5.2, §5.4, §6.4): the pure part of the guest agent's installation and of the
 * connectivity check setting, without Android, for the JVM tests. {@link Agent} does the I/O.
 *
 * <p>Every boot, after sys.boot_completed, the App asks the guest's package manager over the
 * internal adb channel for the agent's versionCode and compares it with the bundled one (the
 * App's own versionCode: agent/build.sh builds both from loader/app/VERSION): absent → install,
 * older → replace, newer (the App was downgraded) → replace with -d, equal → keep. In every case
 * it then starts the agent's service explicitly (the boot's BOOT_COMPLETED has gone by when the
 * agent was only just installed). All adb output is untrusted guest output: it is matched
 * against exact patterns and never echoed beyond a short, sanitized excerpt.
 */
final class AgentPlan {
    private AgentPlan() {}

    static final String PACKAGE = "com.jacksonlin.labs.appos.agent";
    static final String SERVICE = PACKAGE + "/.AgentService";
    /** The asset loader/app/build.sh packs. */
    static final String ASSET = "appos-agent.apk";
    static final String STAGE_PREFIX = "/data/local/tmp/appos-agent-";
    static final String LIST_COMMAND = "pm list packages --show-versioncode " + PACKAGE;
    static final String START_COMMAND = "am start-foreground-service -n " + SERVICE;

    enum Action { INSTALL, UPGRADE, DOWNGRADE, KEEP }

    private static final Pattern LISTED = Pattern.compile(
            "package:" + Pattern.quote(PACKAGE) + " versionCode:([0-9]{1,10})");

    /**
     * The installed versionCode from {@link #LIST_COMMAND}'s output: -1 when the agent is not
     * listed. `pm list packages <filter>` matches substrings, so other lines may be there; only
     * the exact package counts, and two lines for it, or one that does not parse, count as not
     * installed (a reinstall puts things right).
     */
    static long installedVersion(String output) {
        long found = -1;
        int seen = 0;
        for (String raw : output.split("\n", 200)) {
            String line = raw.endsWith("\r") ? raw.substring(0, raw.length() - 1) : raw;
            if (!line.startsWith("package:" + PACKAGE + " ") && !line.equals("package:" + PACKAGE)) continue;
            seen++;
            Matcher m = LISTED.matcher(line);
            if (m.matches()) {
                long v = Long.parseLong(m.group(1));
                found = v <= Integer.MAX_VALUE ? v : -1;
            } else {
                found = -1;
            }
        }
        return seen == 1 ? found : -1;
    }

    static Action action(long installed, long bundled) {
        if (installed < 0) return Action.INSTALL;
        if (installed < bundled) return Action.UPGRADE;
        if (installed > bundled) return Action.DOWNGRADE;
        return Action.KEEP;
    }

    /** The pm command for an action other than KEEP, on a staged path. */
    static String installCommand(Action action, String path) {
        if (action == Action.KEEP) throw new IllegalArgumentException("keep");
        if (!stagePathOk(path)) throw new IllegalArgumentException("path");
        return (action == Action.DOWNGRADE ? "pm install -r -d " : "pm install -r ") + path;
    }

    static String stagePath(long random) {
        return String.format(Locale.ROOT, "%s%016x.apk", STAGE_PREFIX, random);
    }

    static boolean stagePathOk(String path) {
        return path.matches(Pattern.quote(STAGE_PREFIX) + "[0-9a-f]{16}\\.apk");
    }

    /** pm install's verdict: its last non-empty line is exactly "Success". */
    static boolean installSucceeded(String stdout) {
        String last = null;
        for (String raw : stdout.split("\n", 200)) {
            String line = raw.trim();
            if (!line.isEmpty()) last = line;
        }
        return "Success".equals(last);
    }

    /** am's verdict: "Starting service: Intent { cmp=com.jacksonlin.labs.appos.agent/.AgentService }" and no
     * "Error" line (am exits 0 on some of its errors). */
    static boolean startSucceeded(int exitCode, String stdout, String stderr) {
        if (exitCode != 0) return false;
        boolean starting = false;
        for (String raw : (stdout + "\n" + stderr).split("\n", 200)) {
            String line = raw.trim();
            if (line.startsWith("Error") || line.startsWith("Exception")) return false;
            if (line.startsWith("Starting service:") && line.contains("cmp=" + SERVICE)) starting = true;
        }
        return starting;
    }

    /** At most 160 bytes of guest output as printable ASCII, for a log line or a record. */
    static String excerpt(byte[] b) {
        String s = new String(b, StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length() && out.length() < 160; i++) {
            char c = s.charAt(i);
            out.append(c >= 0x20 && c < 0x7f ? c : c == '\n' ? '|' : '?');
        }
        return out.toString();
    }

    // -- the connectivity check address (docs/12 §5.4, docs/11 F-NET-08) -------------------

    /** SettingsActivity.PREFS keys. */
    static final String PROBE_MODE = "agent_probe_mode";
    static final String PROBE_HTTP = "agent_probe_http";
    static final String PROBE_HTTPS = "agent_probe_https";
    /** The image's own URLs (NetworkMonitor's defaults, Google's): the agent clears its settings. */
    static final String MODE_DEFAULT = "default";
    /** A pair reachable from mainland China, Google's own generate_204 on www.google.cn. */
    static final String MODE_CN = "cn";
    static final String MODE_CUSTOM = "custom";
    static final String CN_HTTP = "http://www.google.cn/generate_204";
    static final String CN_HTTPS = "https://www.google.cn/generate_204";

    /** {http, https} for the probe message: "" means the image's default. An unknown mode or
     * a custom pair that does not pass AgentProto.probeUrlOk falls back to the default. */
    static String[] probe(String mode, String http, String https) {
        if (MODE_CN.equals(mode)) return new String[] {CN_HTTP, CN_HTTPS};
        if (MODE_CUSTOM.equals(mode)) {
            String h = http == null ? "" : http.trim();
            String s = https == null ? "" : https.trim();
            if (AgentProto.probeUrlOk(false, h) && AgentProto.probeUrlOk(true, s)) return new String[] {h, s};
        }
        return new String[] {"", ""};
    }
}
