package com.jacksonlin.labs.appos;

import static com.jacksonlin.labs.appos.JvmTests.*;

final class SelfCheckTest {
    private static final String PASS_LINE = "{\"case\":\"selfcheck\",\"result\":\"pass\"}";
    private static final String FAIL_LINE = "{\"case\":\"selfcheck\",\"result\":\"fail\"}";

    private static SelfCheck.Input pixel() {
        SelfCheck.Input in = new SelfCheck.Input();
        in.abis64 = new String[] { "arm64-v8a" };
        in.pageSize = 4096;
        in.sdk = 34;
        in.kernel = "4.19.113-g8f3a";
        in.device = "redfin";
        in.totalMem = 7_823_970_304L;
        in.availableBytes = 6_000_000_000L;
        in.requiredBytes = SelfCheck.STORAGE_FIRST_INSTALL;
        in.mechanismExit = 0;
        in.mechanismOutput = PASS_LINE;
        in.mechanismMs = 27;
        return in;
    }

    private static void row(SelfCheck.Input in, SelfCheck.Key key, SelfCheck.Tier tier,
                            String value, String reason) {
        SelfCheck.Item item = SelfCheck.evaluate(in).item(key);
        equal(key, item.key); equal(tier, item.tier);
        equal(value, item.value); equal(reason, item.reason);
    }

    private static void memoryRow(long bytes, SelfCheck.Memory memory, SelfCheck.Tier tier, String reason) {
        SelfCheck.Input in = pixel(); in.totalMem = bytes;
        equal(memory, SelfCheck.memory(bytes)); equal(memory, SelfCheck.evaluate(in).memory);
        row(in, SelfCheck.Key.MEMORY, tier, Long.toString(bytes), reason);
    }

    private static void mechanism(int exit, boolean timedOut, String output, String reason) {
        equal(reason, SelfCheck.mechanismReason(exit, timedOut, output));
        SelfCheck.Input in = pixel();
        in.mechanismExit = exit; in.mechanismTimedOut = timedOut; in.mechanismOutput = output;
        row(in, SelfCheck.Key.MECHANISM, "ok".equals(reason) ? SelfCheck.Tier.PASS : SelfCheck.Tier.REJECT,
                "27", reason);
    }

    static void run() {
        test("SelfCheck defaults and constants", () -> {
            SelfCheck.Input in = new SelfCheck.Input();
            equal(0, in.abis64.length); equal(-1, in.mechanismExit); equal(-1L, in.mechanismMs);
            equal(1_073_741_824L, SelfCheck.GIB);
            equal(7_516_192_768L, SelfCheck.MEMORY_PASS);
            equal(5_905_580_032L, SelfCheck.MEMORY_TRY);
            equal(6_000_000_000L, SelfCheck.STORAGE_FIRST_INSTALL);
            equal(4096L, SelfCheck.PAGE_SIZE); equal(5000L, SelfCheck.MECHANISM_TIMEOUT_MS);
        });
        test("SelfCheck redfin all rows pass", () -> {
            SelfCheck.Result result = SelfCheck.evaluate(pixel());
            equal(SelfCheck.Tier.PASS, result.verdict);
            equal(SelfCheck.Memory.GB8, result.memory);
            check(result.officialDevice && result.downloadAllowed, "Pixel should pass");
            for (SelfCheck.Item item : result.items) equal(SelfCheck.Tier.PASS, item.tier);
        });
        test("SelfCheck panther all rows pass", () -> {
            SelfCheck.Input in = pixel();
            in.device = "panther"; in.sdk = 37; in.kernel = "6.1.75-android14-11";
            in.totalMem = 7_850_000_000L;
            SelfCheck.Result result = SelfCheck.evaluate(in);
            equal(SelfCheck.Tier.PASS, result.verdict); equal(SelfCheck.Memory.GB8, result.memory);
            check(result.officialDevice && result.downloadAllowed, "Pixel should pass");
            for (SelfCheck.Item item : result.items) equal(SelfCheck.Tier.PASS, item.tier);
        });
        test("SelfCheck ABI exact match and measured order", () -> {
            SelfCheck.Input in = pixel(); in.abis64 = new String[] { "x86_64", "arm64-v8a" };
            row(in, SelfCheck.Key.ABI, SelfCheck.Tier.PASS, "x86_64,arm64-v8a", "ok");
            in.abis64 = new String[] { "arm64-v8a-extra", "ARM64-V8A" };
            row(in, SelfCheck.Key.ABI, SelfCheck.Tier.REJECT, "arm64-v8a-extra,ARM64-V8A", "no_arm64");
        });
        test("SelfCheck empty and null ABI reject", () -> {
            SelfCheck.Input in = pixel(); in.abis64 = new String[0];
            row(in, SelfCheck.Key.ABI, SelfCheck.Tier.REJECT, "", "no_arm64");
            in.abis64 = null;
            row(in, SelfCheck.Key.ABI, SelfCheck.Tier.REJECT, "", "no_arm64");
        });
        test("SelfCheck page size pass and reject", () -> {
            SelfCheck.Input in = pixel();
            row(in, SelfCheck.Key.PAGE_SIZE, SelfCheck.Tier.PASS, "4096", "ok");
            in.pageSize = 16384;
            row(in, SelfCheck.Key.PAGE_SIZE, SelfCheck.Tier.REJECT, "16384", "page_size");
            equal(SelfCheck.Tier.REJECT, SelfCheck.evaluate(in).verdict);
        });
        test("SelfCheck SDK recorded without rejection", () -> {
            SelfCheck.Input in = pixel();
            for (int sdk : new int[] { 0, 33, 34, 37, 99 }) {
                in.sdk = sdk;
                row(in, SelfCheck.Key.HOST_SDK, SelfCheck.Tier.PASS, Integer.toString(sdk), "recorded");
            }
        });
        test("SelfCheck kernel parses supported versions", () -> {
            String[] releases = { "4.19.113-g8f3a", "6.1.75-android14-11", "5.4", "4.19", "10.0.1" };
            int[][] versions = { {4, 19}, {6, 1}, {5, 4}, {4, 19}, {10, 0} };
            SelfCheck.Input in = pixel();
            for (int i = 0; i < releases.length; i++) {
                int[] version = SelfCheck.kernelVersion(releases[i]);
                equal(2, version.length); equal(versions[i][0], version[0]); equal(versions[i][1], version[1]);
                check(SelfCheck.kernelOk(releases[i]), "supported kernel rejected");
                in.kernel = releases[i]; row(in, SelfCheck.Key.KERNEL, SelfCheck.Tier.PASS, releases[i], "ok");
            }
        });
        test("SelfCheck old kernel rejects", () -> {
            SelfCheck.Input in = pixel();
            for (String release : new String[] { "4.14.180", "4.18", "3.99", "0.19" }) {
                check(!SelfCheck.kernelOk(release), "old kernel accepted");
                in.kernel = release;
                row(in, SelfCheck.Key.KERNEL, SelfCheck.Tier.REJECT, release, "kernel_old");
            }
            int[] version = SelfCheck.kernelVersion("4.14.180");
            equal(4, version[0]); equal(14, version[1]);
        });
        test("SelfCheck unreadable malformed and overflowing kernel reject", () -> {
            SelfCheck.Input in = pixel();
            for (String release : new String[] { null, "", "abc", "4", "x.19", " 4.19", "4.x",
                    "2147483648.19", "4.2147483648" }) {
                equal(null, SelfCheck.kernelVersion(release));
                check(!SelfCheck.kernelOk(release), "malformed kernel accepted");
                in.kernel = release;
                row(in, SelfCheck.Key.KERNEL, SelfCheck.Tier.REJECT, release == null ? "" : release,
                        "kernel_unparsed");
            }
        });
        test("SelfCheck mechanism timeout takes precedence", () -> {
            for (int exit : new int[] { -1, 0, 1, 127, 159 })
                mechanism(exit, true, PASS_LINE, "mechanism_timeout");
        });
        test("SelfCheck mechanism not started", () -> mechanism(-1, false, PASS_LINE, "mechanism_not_started"));
        test("SelfCheck mechanism signal", () -> {
            mechanism(128, false, PASS_LINE, "mechanism_signal");
            mechanism(159, false, null, "mechanism_signal");
        });
        test("SelfCheck mechanism auxv", () -> mechanism(1, false, PASS_LINE, "mechanism_auxv"));
        test("SelfCheck mechanism filter", () -> mechanism(2, false, PASS_LINE, "mechanism_filter"));
        test("SelfCheck mechanism SIGSYS", () -> mechanism(4, false, PASS_LINE, "mechanism_sigsys"));
        test("SelfCheck mechanism exec", () -> mechanism(127, false, PASS_LINE, "mechanism_exec"));
        test("SelfCheck mechanism other exits", () -> {
            for (int exit : new int[] { -2, 3, 5, 126 }) mechanism(exit, false, PASS_LINE, "mechanism_exit");
        });
        test("SelfCheck mechanism needs same line case and pass", () -> {
            for (String output : new String[] { null, "", "noise", FAIL_LINE,
                    "{\"case\":\"boot\",\"result\":\"pass\"}",
                    "\"case\":\"selfcheck\"\n\"result\":\"pass\"" })
                mechanism(0, false, output, "mechanism_no_pass_line");
        });
        test("SelfCheck mechanism pass tolerates noise CRLF and field order", () -> {
            mechanism(0, false, PASS_LINE, "ok");
            mechanism(0, false, "noise\r\n" + PASS_LINE + "\r\nother\n", "ok");
            mechanism(0, false, "prefix {\"result\":\"pass\",\"case\":\"selfcheck\"} suffix", "ok");
            SelfCheck.Input in = pixel(); in.mechanismMs = -1;
            row(in, SelfCheck.Key.MECHANISM, SelfCheck.Tier.PASS, "-1", "ok");
        });
        test("SelfCheck explicit selfcheck failure rejects mixed output", () -> {
            mechanism(0, false, PASS_LINE + "\n" + FAIL_LINE, "mechanism_no_pass_line");
            mechanism(0, false, FAIL_LINE + "\n" + PASS_LINE, "mechanism_no_pass_line");
        });
        test("SelfCheck official device table and row", () -> {
            check(SelfCheck.official("redfin", 34), "redfin missing");
            check(SelfCheck.official("panther", 37), "panther missing");
            check(!SelfCheck.official("redfin", 37), "wrong redfin SDK");
            check(!SelfCheck.official("panther", 34), "wrong panther SDK");
            check(!SelfCheck.official(null, 34), "null device official");
            check(!SelfCheck.official("Redfin", 34), "device must match exactly");
            check(!SelfCheck.official("other", 34), "unknown device official");
            SelfCheck.Input in = pixel();
            row(in, SelfCheck.Key.DEVICE, SelfCheck.Tier.PASS, "redfin/34", "ok");
            in.device = null;
            row(in, SelfCheck.Key.DEVICE, SelfCheck.Tier.TRY, "/34", "untested_device");
            check(!SelfCheck.evaluate(in).officialDevice, "null device marked official");
        });
        test("SelfCheck memory exactly seven GiB", () ->
                memoryRow(7 * SelfCheck.GIB, SelfCheck.Memory.GB8, SelfCheck.Tier.PASS, "ok"));
        test("SelfCheck memory below seven GiB", () ->
                memoryRow(7 * SelfCheck.GIB - 1, SelfCheck.Memory.GB6, SelfCheck.Tier.TRY, "memory_untested"));
        test("SelfCheck memory exactly five and half GiB", () ->
                memoryRow(11 * SelfCheck.GIB / 2, SelfCheck.Memory.GB6, SelfCheck.Tier.TRY, "memory_untested"));
        test("SelfCheck memory below five and half GiB", () ->
                memoryRow(11 * SelfCheck.GIB / 2 - 1, SelfCheck.Memory.LOW, SelfCheck.Tier.TRY, "memory_low"));
        test("SelfCheck memory real Pixel readings", () -> {
            memoryRow(7_640_596L * 1024, SelfCheck.Memory.GB8, SelfCheck.Tier.PASS, "ok");
            memoryRow(73 * SelfCheck.GIB / 10, SelfCheck.Memory.GB8, SelfCheck.Tier.PASS, "ok");
            memoryRow(0, SelfCheck.Memory.LOW, SelfCheck.Tier.TRY, "memory_low");
        });
        test("SelfCheck storage exact boundary and low storage", () -> {
            SelfCheck.Input in = pixel();
            row(in, SelfCheck.Key.STORAGE, SelfCheck.Tier.PASS, "6000000000", "ok");
            check(SelfCheck.evaluate(in).downloadAllowed, "boundary download blocked");
            in.availableBytes--;
            row(in, SelfCheck.Key.STORAGE, SelfCheck.Tier.TRY, "5999999999", "storage_low");
            check(!SelfCheck.evaluate(in).downloadAllowed, "low storage allows download");
            equal(SelfCheck.Tier.TRY, SelfCheck.evaluate(in).verdict);
            in.availableBytes += 2;
            check(SelfCheck.evaluate(in).downloadAllowed, "above boundary blocked");
        });
        test("SelfCheck storage no requirement permits existing store", () -> {
            SelfCheck.Input in = pixel(); in.availableBytes = -1;
            for (long required : new long[] { 0, -1 }) {
                in.requiredBytes = required;
                row(in, SelfCheck.Key.STORAGE, SelfCheck.Tier.PASS, "-1", "ok");
                check(SelfCheck.evaluate(in).downloadAllowed, "no requirement blocks download");
            }
        });
        test("SelfCheck aggregation single TRY and TRY plus REJECT", () -> {
            SelfCheck.Input in = pixel(); in.device = "other";
            equal(SelfCheck.Tier.TRY, SelfCheck.evaluate(in).verdict);
            in.pageSize = 16384;
            equal(SelfCheck.Tier.REJECT, SelfCheck.evaluate(in).verdict);
            in.device = "redfin"; in.totalMem = 0; in.availableBytes = 0;
            equal(SelfCheck.Tier.REJECT, SelfCheck.evaluate(in).verdict);
        });
        test("SelfCheck ordered immutable result snapshot", () -> {
            SelfCheck.Input in = pixel(); SelfCheck.Result result = SelfCheck.evaluate(in);
            equal(SelfCheck.Key.values().length, result.items.size());
            for (int i = 0; i < SelfCheck.Key.values().length; i++) {
                SelfCheck.Key key = SelfCheck.Key.values()[i];
                equal(key, result.items.get(i).key);
                equal(result.items.get(i), result.item(key));
                check(result.item(key).value != null, "null measured value");
            }
            throwsType(UnsupportedOperationException.class, () -> result.items.clear());
            throwsType(UnsupportedOperationException.class, () -> result.items.set(0, result.items.get(0)));
            in.abis64[0] = "x86_64"; in.device = "other";
            equal("arm64-v8a", result.item(SelfCheck.Key.ABI).value);
            equal("redfin/34", result.item(SelfCheck.Key.DEVICE).value);
            equal(SelfCheck.Tier.PASS, result.verdict);
            for (SelfCheck.Item item : SelfCheck.evaluate(new SelfCheck.Input()).items)
                check(item.value != null, "default measurement is null");
        });
        test("SelfCheck cache key includes fingerprint and version", () -> {
            equal("build/fingerprint#42", SelfCheck.cacheKey("build/fingerprint", 42));
            equal("#0", SelfCheck.cacheKey(null, 0)); equal("#7", SelfCheck.cacheKey("", 7));
            check(!SelfCheck.cacheKey("fp", 1).equals(SelfCheck.cacheKey("fp", 2)), "version omitted");
            check(!SelfCheck.cacheKey("fp", 1).equals(SelfCheck.cacheKey("fp2", 1)), "fingerprint omitted");
        });
    }
}
