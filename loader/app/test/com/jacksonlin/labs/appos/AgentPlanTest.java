package com.jacksonlin.labs.appos;

import static com.jacksonlin.labs.appos.JvmTests.*;

/** M7-04: AgentPlan, the agent's install decision on guest pm / am output, and the probe setting. */
final class AgentPlanTest {
    private AgentPlanTest() {}

    static void run() {
        test("agentplan installed version: exact package line only", () -> {
            equal(-1L, AgentPlan.installedVersion(""));
            equal(2L, AgentPlan.installedVersion("package:com.jacksonlin.labs.appos.agent versionCode:2\n"));
            equal(7L, AgentPlan.installedVersion("package:com.jacksonlin.labs.appos.agentx versionCode:9\r\npackage:com.jacksonlin.labs.appos.agent versionCode:7\r\n"));
            // Substring matches of other packages do not count; neither do odd lines for ours.
            equal(-1L, AgentPlan.installedVersion("package:com.jacksonlin.labs.appos.agent.evil versionCode:9\n"));
            equal(-1L, AgentPlan.installedVersion("package:com.jacksonlin.labs.appos.agent versionCode:x\n"));
            equal(-1L, AgentPlan.installedVersion("package:com.jacksonlin.labs.appos.agent\n"));
            equal(-1L, AgentPlan.installedVersion("package:com.jacksonlin.labs.appos.agent versionCode:2 extra\n"));
            equal(-1L, AgentPlan.installedVersion("package:com.jacksonlin.labs.appos.agent versionCode:99999999999\n"));
            // Two lines for it: not trusted, reinstall.
            equal(-1L, AgentPlan.installedVersion("package:com.jacksonlin.labs.appos.agent versionCode:2\npackage:com.jacksonlin.labs.appos.agent versionCode:3\n"));
            equal(-1L, AgentPlan.installedVersion(" package:com.jacksonlin.labs.appos.agent versionCode:2\n"));
        });
        test("agentplan action and pm command", () -> {
            equal(AgentPlan.Action.INSTALL, AgentPlan.action(-1, 3));
            equal(AgentPlan.Action.UPGRADE, AgentPlan.action(2, 3));
            equal(AgentPlan.Action.DOWNGRADE, AgentPlan.action(4, 3));
            equal(AgentPlan.Action.KEEP, AgentPlan.action(3, 3));
            String path = AgentPlan.stagePath(0x0123456789abcdefL);
            equal("/data/local/tmp/appos-agent-0123456789abcdef.apk", path);
            check(AgentPlan.stagePathOk(path), "stage path");
            check(!AgentPlan.stagePathOk(path + "; reboot"), "no shell metacharacters");
            equal("pm install -r " + path, AgentPlan.installCommand(AgentPlan.Action.INSTALL, path));
            equal("pm install -r " + path, AgentPlan.installCommand(AgentPlan.Action.UPGRADE, path));
            equal("pm install -r -d " + path, AgentPlan.installCommand(AgentPlan.Action.DOWNGRADE, path));
            throwsType(IllegalArgumentException.class, () -> AgentPlan.installCommand(AgentPlan.Action.KEEP, path));
            throwsType(IllegalArgumentException.class, () -> AgentPlan.installCommand(AgentPlan.Action.INSTALL, "/tmp/x; rm -rf /"));
        });
        test("agentplan pm install and am verdicts", () -> {
            check(AgentPlan.installSucceeded("Performing Streamed Install\nSuccess\n"), "success");
            check(AgentPlan.installSucceeded("Success"), "bare success");
            check(!AgentPlan.installSucceeded("Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: x]\n"), "failure");
            check(!AgentPlan.installSucceeded("Success\nFailure [x]\n"), "last line wins");
            check(!AgentPlan.installSucceeded(""), "empty");
            String ok = "Starting service: Intent { cmp=com.jacksonlin.labs.appos.agent/.AgentService }\n";
            check(AgentPlan.startSucceeded(0, ok, ""), "started");
            check(!AgentPlan.startSucceeded(1, ok, ""), "exit code");
            check(!AgentPlan.startSucceeded(0, ok + "Error: Not found; no service started.\n", ""), "error line");
            check(!AgentPlan.startSucceeded(0, "Starting service: Intent { cmp=dev.appos.evil/.S }\n", ""), "other component");
            check(!AgentPlan.startSucceeded(0, "", ""), "nothing");
        });
        test("agentplan excerpt is short printable ASCII", () -> {
            byte[] raw = "a\nb\u0001cé".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            equal("a|b?c?", AgentPlan.excerpt(raw));
            byte[] big = new byte[1000];
            java.util.Arrays.fill(big, (byte) 'x');
            equal(160, AgentPlan.excerpt(big).length());
        });
        test("agentplan probe setting", () -> {
            String[] d = AgentPlan.probe(AgentPlan.MODE_DEFAULT, "http://a/b", "https://a/b");
            equal("", d[0]);
            equal("", d[1]);
            String[] cn = AgentPlan.probe(AgentPlan.MODE_CN, null, null);
            equal(AgentPlan.CN_HTTP, cn[0]);
            equal(AgentPlan.CN_HTTPS, cn[1]);
            String[] c = AgentPlan.probe(AgentPlan.MODE_CUSTOM, " http://example.org/204 ", "https://example.org/204");
            equal("http://example.org/204", c[0]);
            equal("https://example.org/204", c[1]);
            String[] bad = AgentPlan.probe(AgentPlan.MODE_CUSTOM, "ftp://x/", "https://example.org/204");
            equal("", bad[0]);
            equal("", bad[1]);
            String[] unknown = AgentPlan.probe("weird", null, null);
            equal("", unknown[0]);
            // Both presets encode as a probe message.
            check(AgentProto.encodeProbe(AgentPlan.CN_HTTP, AgentPlan.CN_HTTPS) != null, "cn encodes");
        });
    }
}
