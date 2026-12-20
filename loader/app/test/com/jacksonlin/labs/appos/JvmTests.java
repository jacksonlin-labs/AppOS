package com.jacksonlin.labs.appos;

import java.io.File;
import java.util.Arrays;
import java.util.Objects;

public final class JvmTests {
    interface Case { void run() throws Exception; }
    private static int passed, failed;

    static void test(String name, Case body) {
        name = name.replace("\r", "\\r").replace("\n", "\\n");
        try {
            body.run();
            passed++;
            System.out.println("PASS " + name);
        } catch (Throwable error) {
            failed++;
            System.out.println("FAIL " + name + ": " + error);
            error.printStackTrace(System.out);
        }
    }

    static void check(boolean condition, String why) {
        if (!condition) throw new AssertionError(why);
    }

    static void equal(Object expected, Object actual) {
        if (!Objects.equals(expected, actual))
            throw new AssertionError("expected <" + expected + ">, got <" + actual + ">");
    }

    static void bytes(byte[] expected, byte[] actual) {
        check(Arrays.equals(expected, actual), "byte arrays differ");
    }

    static void throwsType(Class<? extends Throwable> type, Case body) throws Exception {
        try { body.run(); }
        catch (Throwable error) {
            if (type.isInstance(error)) return;
            throw new AssertionError("expected " + type.getName() + ", got " + error, error);
        }
        throw new AssertionError("expected " + type.getName());
    }

    static void deleteTree(File file) throws Exception {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        check(!file.exists() || file.delete(), "cannot remove " + file);
    }

    public static void main(String[] args) {
        String group = args.length > 1 ? args[1] : null;
        if (group == null || group.equals("fetch")) FetchTest.run();
        if (group == null || group.equals("zipcheck")) ZipCheckTest.run();
        if (group == null || group.equals("licensecheck")) LicenseCheckTest.run(new File(args[0]));
        if (group == null || group.equals("exclusive")) ExclusiveTest.run();
        if (group == null || group.equals("wizard")) WizardTest.run();
        if (group == null || group.equals("selfcheck")) SelfCheckTest.run();
        if (group == null || group.equals("datawipe")) DataWipeTest.run();
        if (group == null || group.equals("diagbundle")) DiagBundleTest.run();
        if (group == null || group.equals("proto")) { AdbTest.run(); AdbReplayTest.run(new File(args[0])); }
        if (group == null || group.equals("ctl")) CtlTest.run(new File(args[0]));
        if (group == null || group.equals("catalog")) CatalogTest.run(new File(args[0]));
        if (group == null || group.equals("systems")) SystemsTest.run(new File(args[0]));
        if (group == null || group.equals("migrate")) MigrateTest.run();
        if (group == null || group.equals("bootstages")) { BootStagesTest.run(new File(args[0])); RunRecordTest.run(); }
        if (group == null || group.equals("issuelink")) IssueLinkTest.run();
        if (group == null || group.equals("devmode")) DevModeTest.run();
        if (group == null || group.equals("appearance")) AppearanceTest.run();
        if (group == null || group.equals("apkcheck")) ApkCheckTest.run(new File(args[0]));
        if (group == null || group.equals("clipboard")) ClipboardSyncTest.run();
        if (group == null || group.equals("agent")) AgentProtoTest.run(new File(args[0]));
        if (group == null || group.equals("dns")) CtlDnsTest.run(new File(args[0]));
        if (group == null || group.equals("files")) CtlFilesTest.run();
        if (group == null || group.equals("battery")) CtlBatteryTest.run(new File(args[0]));
        if (group == null || group.equals("agent")) AgentPlanTest.run();
        if (group == null || group.equals("pcm")) CtlPcmTest.run(new File(args[0]));
        if (group == null || group.equals("sensor")) CtlSensorTest.run(new File(args[0]));
        System.out.println("jvmtest: " + passed + " passed, " + failed + " failed");
        if (failed != 0 || passed == 0) System.exit(1);
    }
}
