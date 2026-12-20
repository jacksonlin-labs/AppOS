package com.jacksonlin.labs.appos;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.TreeSet;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static com.jacksonlin.labs.appos.JvmTests.*;

/** Independent binary fixtures exercise the offline parser without Android tooling. */
final class ApkCheckTest {
    private static final String ANDROID = "http://schemas.android.com/apk/res/android";

    private static final class Temp implements AutoCloseable {
        final File dir = Files.createTempDirectory("appos-apkcheck-").toFile();
        int next;
        Temp() throws Exception { }
        File apk(byte[] manifest, String... entries) throws Exception {
            File file = new File(dir, "test-" + next++ + ".apk");
            try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(file.toPath()))) {
                if (manifest != null) {
                    ZipEntry entry = new ZipEntry("AndroidManifest.xml");
                    // STORED makes the oversize fixture independent of compression behavior.
                    CRC32 crc = new CRC32(); crc.update(manifest);
                    entry.setMethod(ZipEntry.STORED); entry.setSize(manifest.length); entry.setCrc(crc.getValue());
                    zip.putNextEntry(entry); zip.write(manifest); zip.closeEntry();
                }
                for (String name : entries) { zip.putNextEntry(new ZipEntry(name)); zip.closeEntry(); }
            }
            return file;
        }
        ApkCheck.Apk read(Axml xml, String... entries) throws Exception { return ApkCheck.read(apk(xml.build(), entries)); }
        @Override public void close() throws Exception { deleteTree(dir); }
    }

    private static final class Bytes extends ByteArrayOutputStream {
        void u8(int n) { write(n); }
        void u16(int n) { write(n); write(n >>> 8); }
        void u32(int n) { u16(n); u16(n >>> 16); }
        void add(byte[] b) { write(b, 0, b.length); }
    }
    private static byte[] chunk(int type, int header, byte[] body) {
        Bytes b = new Bytes(); b.u16(type); b.u16(header); b.u32(8 + body.length); b.add(body); return b.toByteArray();
    }
    private static void put32(byte[] b, int p, int n) {
        for (int i = 0; i < 4; i++) b[p + i] = (byte) (n >>> (8 * i));
    }
    private static void put16(byte[] b, int p, int n) { b[p] = (byte) n; b[p + 1] = (byte) (n >>> 8); }
    private static int get32(byte[] b, int p) {
        return (b[p] & 255) | ((b[p + 1] & 255) << 8) | ((b[p + 2] & 255) << 16) | (b[p + 3] << 24);
    }

    /** Writes ResXMLTree bytes directly; it shares no parser or encoders with ApkCheck. */
    private static final class Axml {
        String pkg = "dev.appos.tiny", split, root = "manifest", sdkText;
        int sdkType = 0x10, sdk = 24, low = 1, major;
        boolean utf8 = true, resources, extraNodes, nestedSdk, omitSdk, omitVersion, omitMinAttribute;
        String padding, versionText;
        boolean sdkRawOnly;
        int rootOffset, sdkOffset;
        final List<String> strings = new ArrayList<String>();
        int str(String s) { if (s == null) return -1; int i = strings.indexOf(s); if (i < 0) { i = strings.size(); strings.add(s); } return i; }
        int[] attr(String ns, String name, int type, int data, String text) {
            int value = str(text);
            return new int[] {str(ns), str(name), value, type, type == 3 ? value : data};
        }
        byte[] start(String name, List<int[]> attrs) {
            Bytes b = new Bytes(); b.u32(1); b.u32(-1); b.u32(-1); b.u32(str(name));
            b.u16(20); b.u16(20); b.u16(attrs.size()); b.u16(0); b.u16(0); b.u16(0);
            for (int[] a : attrs) {
                b.u32(a[0]); b.u32(a[1]); b.u32(a[2]); b.u16(8); b.u8(0); b.u8(a[3]); b.u32(a[4]);
            }
            return chunk(0x102, 16, b.toByteArray());
        }
        byte[] end(String name) {
            Bytes b = new Bytes(); b.u32(1); b.u32(-1); b.u32(-1); b.u32(str(name)); return chunk(0x103, 16, b.toByteArray());
        }
        byte[] namespace(int type) {
            Bytes b = new Bytes(); b.u32(1); b.u32(-1); b.u32(str("android")); b.u32(str(ANDROID));
            return chunk(type, 16, b.toByteArray());
        }
        void len8(Bytes b, int n) { if (n > 127) b.u8((n >>> 8) | 128); b.u8(n); }
        byte[] pool() {
            Bytes data = new Bytes(), offsets = new Bytes();
            for (String s : strings) {
                offsets.u32(data.size());
                byte[] bytes = s.getBytes(utf8 ? StandardCharsets.UTF_8 : StandardCharsets.UTF_16LE);
                if (utf8) { len8(data, s.length()); len8(data, bytes.length); }
                else { if (s.length() >= 32768) data.u16((s.length() >>> 16) | 0x8000); data.u16(s.length()); }
                data.add(bytes); data.u8(0); if (!utf8) data.u8(0);
            }
            while (data.size() % 4 != 0) data.u8(0);
            Bytes b = new Bytes(); b.u32(strings.size()); b.u32(0); b.u32(utf8 ? 0x100 : 0);
            b.u32(28 + strings.size() * 4); b.u32(0); b.add(offsets.toByteArray()); b.add(data.toByteArray());
            return chunk(1, 28, b.toByteArray());
        }
        byte[] build() {
            strings.clear();
            List<int[]> attrs = new ArrayList<int[]>();
            attrs.add(attr(null, "package", 3, 0, pkg));
            if (split != null) attrs.add(attr(null, "split", 3, 0, split));
            if (!omitVersion) {
                attrs.add(attr(ANDROID, resources ? "renamedVersion" : "versionCode", versionText == null ? 0x11 : 3, low, versionText));
                attrs.add(attr(ANDROID, resources ? "renamedMajor" : "versionCodeMajor", 0x10, major, null));
            }
            byte[] rootStart = start(root, attrs);
            List<int[]> sdkAttrs = new ArrayList<int[]>();
            if (!omitMinAttribute) {
                int[] a = attr(ANDROID, resources ? "renamedSdk" : "minSdkVersion", sdkType, sdk, sdkText);
                if (sdkRawOnly) a[4] = -1;
                sdkAttrs.add(a);
            }
            byte[] sdkStart = start("uses-sdk", sdkAttrs), sdkEnd = end("uses-sdk");
            byte[] wrapperStart = start("application", Collections.<int[]>emptyList()), wrapperEnd = end("application");
            byte[] rootEnd = end(root), nsStart = namespace(0x100), nsEnd = namespace(0x101);
            if (padding != null) str(padding);
            byte[] pool = pool();
            Bytes body = new Bytes(); body.add(pool);
            if (resources) {
                Bytes ids = new Bytes();
                for (String s : strings) ids.u32(s.equals("renamedVersion") ? 0x0101021b
                        : s.equals("renamedMajor") ? 0x01010576 : s.equals("renamedSdk") ? 0x0101020c : 0);
                body.add(chunk(0x180, 8, ids.toByteArray()));
            }
            if (extraNodes) { body.add(nsStart); body.add(chunk(0x7777, 8, new byte[0])); }
            rootOffset = 8 + body.size(); body.add(rootStart);
            if (nestedSdk) body.add(wrapperStart);
            sdkOffset = 8 + body.size();
            if (!omitSdk) { body.add(sdkStart); body.add(sdkEnd); }
            if (nestedSdk) body.add(wrapperEnd);
            if (extraNodes) {
                Bytes text = new Bytes(); text.u32(1); text.u32(-1); text.u32(str("android"));
                text.u16(8); text.u8(0); text.u8(3); text.u32(str("android"));
                body.add(chunk(0x104, 16, text.toByteArray()));
            }
            body.add(rootEnd); if (extraNodes) body.add(nsEnd);
            return chunk(3, 8, body.toByteArray());
        }
    }

    private static ApkCheck.Verdict judge(ApkCheck.Apk... apks) { return ApkCheck.judge(Arrays.asList(apks)); }
    private static void bad(File file) throws Exception {
        long start = System.nanoTime();
        throwsType(ApkCheck.BadApk.class, () -> ApkCheck.read(file));
        check(System.nanoTime() - start < 2_000_000_000L, "Bad APK took over 2 seconds");
    }

    static void run(File fixtures) {
        File dir = new File(fixtures, "apkcheck");
        test("apkcheck existing hello", () -> {
            ApkCheck.Apk a = ApkCheck.read(new File(dir, "p0-hello.apk"));
            equal("dev.appos.p0.hello", a.packageName); equal(null, a.split); equal(24, a.minSdk);
            check(a.abis.isEmpty(), "hello has native libraries"); equal(null, a.minSdkCodename);
            check(!a.minSdkUnresolved, "hello SDK unresolved");
            ApkCheck.Verdict v = judge(a); equal(ApkCheck.Problem.NONE, v.problem); check(v.ok(), "hello rejected");
            equal("", v.message(true)); equal("", v.message(false));
        });
        test("apkcheck existing split set and structural verdicts", () -> {
            ApkCheck.Apk base = ApkCheck.read(new File(dir, "split-base.apk"));
            ApkCheck.Apk arm = ApkCheck.read(new File(dir, "split-config.arm64_v8a.apk"));
            ApkCheck.Apk zh = ApkCheck.read(new File(dir, "split-config.zh.apk"));
            equal(null, base.split); equal("config.arm64_v8a", arm.split); equal("config.zh", zh.split);
            equal(new TreeSet<String>(Arrays.asList("arm64-v8a")), arm.abis); equal(1, zh.minSdk);
            equal(1L, base.versionCode); equal(1L, arm.versionCode); equal(1L, zh.versionCode);
            for (List<ApkCheck.Apk> order : Arrays.asList(Arrays.asList(zh, arm, base), Arrays.asList(base, zh, arm))) {
                ApkCheck.Verdict v = ApkCheck.judge(order);
                equal(ApkCheck.Problem.NONE, v.problem); equal("dev.appos.testsplit", v.packageName);
            }
            ApkCheck.Verdict noBase = judge(arm, zh);
            equal(ApkCheck.Problem.NO_BASE, noBase.problem); equal(null, noBase.packageName);
            check(noBase.message(true).contains("base.apk") && noBase.message(false).contains("base.apk"), "base advice missing");
            equal(ApkCheck.Problem.MANY_BASES, judge(base, ApkCheck.read(new File(dir, "p0-hello.apk"))).problem);
            equal(null, judge(base, base).packageName);
            equal(ApkCheck.Problem.EMPTY, judge().problem); equal(null, judge().packageName);
            equal(ApkCheck.Problem.DUPLICATE_SPLIT, judge(base, zh, zh).problem);
        });
        test("apkcheck existing noarm64 and minsdk35", () -> {
            ApkCheck.Apk noarm = ApkCheck.read(new File(dir, "noarm64.apk"));
            equal(new TreeSet<String>(Arrays.asList("armeabi-v7a")), noarm.abis);
            ApkCheck.Verdict v = judge(noarm); equal(ApkCheck.Problem.NO_ARM64, v.problem);
            equal("armeabi-v7a", v.detail); check(v.message(true).contains("客户机只运行 64 位应用"), "ABI explanation missing");
            check(v.message(true).contains("armeabi-v7a"), "ABI missing");
            ApkCheck.Apk newer = ApkCheck.read(new File(dir, "minsdk35.apk")); equal(35, newer.minSdk);
            v = judge(newer); equal(ApkCheck.Problem.MIN_SDK, v.problem); equal("35", v.detail);
            check(v.message(true).contains("Android 15"), "Android version missing");
        });
        test("apkcheck SDK strings references defaults and direct children", () -> {
            try (Temp t = new Temp()) {
                Axml x = new Axml(); x.sdkType = 3; x.sdkText = "VanillaIceCream";
                ApkCheck.Apk a = t.read(x); equal("VanillaIceCream", a.minSdkCodename);
                ApkCheck.Verdict v = judge(a); equal(ApkCheck.Problem.MIN_SDK_PREVIEW, v.problem);
                check(v.message(true).contains("VanillaIceCream") && v.message(false).contains("preview OS"), "preview explanation missing");
                x.sdkText = "30"; a = t.read(x); equal(30, a.minSdk); equal(null, a.minSdkCodename);
                x.sdkText = " Vani-lla!_42 "; equal("Vanilla_42", t.read(x).minSdkCodename);
                x.sdkText = String.join("", Collections.nCopies(40, "A")); equal(32, t.read(x).minSdkCodename.length());
                for (int type : new int[] {1, 2, 7}) {
                    x.sdkType = type; x.sdkText = null; a = t.read(x);
                    check(a.minSdkUnresolved, "reference must be unresolved"); equal(1, a.minSdk);
                    equal(ApkCheck.Problem.NONE, judge(a).problem);
                }
                x = new Axml(); x.omitSdk = true; x.omitVersion = true; a = t.read(x);
                equal(1, a.minSdk); equal(0L, a.versionCode);
                x = new Axml(); x.omitMinAttribute = true; equal(1, t.read(x).minSdk);
                x = new Axml(); x.nestedSdk = true; x.sdk = 35; equal(1, t.read(x).minSdk);
            }
        });
        test("apkcheck raw string fallback and decimal version strings", () -> {
            try (Temp t = new Temp()) {
                Axml x = new Axml(); x.sdkType = 3; x.sdkText = "30"; x.sdkRawOnly = true;
                equal(30, t.read(x).minSdk);
                x.versionText = "4294967295"; equal(4294967295L, t.read(x).versionCode);
                x.versionText = "4294967296"; bad(t.apk(x.build()));
                x.versionText = "9999999999999999999999999999999999"; bad(t.apk(x.build()));
                x.versionText = "invalid"; bad(t.apk(x.build()));
            }
        });
        test("apkcheck UTF encodings resource IDs version major and extra chunks", () -> {
            try (Temp t = new Temp()) {
                for (boolean utf8 : new boolean[] {true, false}) {
                    Axml x = new Axml(); x.utf8 = utf8; x.resources = true; x.extraNodes = true;
                    x.low = -1; x.major = 2; x.sdkType = 3; x.sdkText = "30";
                    ApkCheck.Apk a = t.read(x); equal(0x2ffffffffL, a.versionCode); equal(30, a.minSdk);
                    x.major = -1; equal(-1L, t.read(x).versionCode);
                    // Make the referenced SDK string use each extended length encoding.
                    x.sdkText = String.join("", Collections.nCopies(utf8 ? 140 : 32768, "A"));
                    equal(32, t.read(x).minSdkCodename.length());
                }
            }
        });
        test("apkcheck ABI paths and sorted union", () -> {
            try (Temp t = new Temp()) {
                ApkCheck.Apk a = t.read(new Axml(), "lib/x86_64/a.so", "lib/armeabi-v7a/b.so");
                equal("armeabi-v7a,x86_64", judge(a).detail); equal(ApkCheck.Problem.NO_ARM64, judge(a).problem);
                a = t.read(new Axml(), "lib/arm64-v8a/a.so", "lib/armeabi-v7a/b.so");
                equal(ApkCheck.Problem.NONE, judge(a).problem);
                a = t.read(new Axml(), "lib/arm64-v8a/", "lib/x86_64/a.txt", "lib/x86_64/sub/a.so",
                        "lib/invalid abi/a.so", "lib//a.so", "lib/abcdefghijklmnopqrstuvwxyz1234567/a.so");
                check(a.abis.isEmpty(), "non-library entries counted");
                Axml split = new Axml(); split.split = "config.arm";
                a = t.read(new Axml(), "lib/x86_64/a.so");
                equal(ApkCheck.Problem.NONE, judge(a, t.read(split, "lib/arm64-v8a/a.so")).problem);
            }
        });
        test("apkcheck verdict priority versions packages SDK and messages", () -> {
            try (Temp t = new Temp()) {
                ApkCheck.Apk base = t.read(new Axml()); Axml x = new Axml(); x.split = "config.x";
                x.pkg = "dev.other.app"; x.low = 2;
                equal(ApkCheck.Problem.MIXED_PACKAGES, judge(base, t.read(x)).problem);
                x.pkg = base.packageName;
                equal(ApkCheck.Problem.MIXED_VERSIONS, judge(base, t.read(x), t.read(x)).problem);
                x.low = 1; x.sdk = 35; ApkCheck.Apk sdk35 = t.read(x);
                equal(ApkCheck.Problem.DUPLICATE_SPLIT, judge(base, sdk35, sdk35).problem);
                x.split = "config.preview"; x.sdkType = 3; x.sdkText = "Preview";
                equal(ApkCheck.Problem.MIN_SDK_PREVIEW, judge(base, sdk35, t.read(x)).problem);
                for (int api : new int[] {35, 36, 37, 38}) {
                    x = new Axml(); x.sdk = api;
                    ApkCheck.Verdict v = judge(t.read(x, "lib/x86/a.so"));
                    equal(ApkCheck.Problem.MIN_SDK, v.problem); equal(Integer.toString(api), v.detail);
                    check(v.message(true).contains(api == 38 ? "API 38" : "Android " + (api - 20)), "SDK label wrong");
                    check(v.message(false).contains(api == 38 ? "API 38" : "Android " + (api - 20)), "English SDK label wrong");
                    check(!v.message(true).contains("安全沙箱") && !v.message(true).contains("隔离"), "prohibited wording");
                }
                x = new Axml(); x.split = "config.high"; x.sdk = 37;
                equal("37", judge(base, sdk35, t.read(x)).detail);
            }
        });
        test("apkcheck bad archives and oversized manifest", () -> {
            try (Temp t = new Temp()) {
                File plain = new File(t.dir, "plain.apk"); Files.write(plain.toPath(), new byte[] {1, 2, 3}); bad(plain);
                bad(t.apk(null)); bad(t.apk("<manifest package=\"dev.appos.bad\"/>".getBytes(StandardCharsets.UTF_8)));
                bad(t.apk(new byte[(int) ApkCheck.MANIFEST_MAX + 1]));
                File compressed = new File(t.dir, "streamed.apk");
                try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(compressed.toPath()))) {
                    zip.putNextEntry(new ZipEntry("AndroidManifest.xml"));
                    zip.write(new byte[(int) ApkCheck.MANIFEST_MAX + 1]); zip.closeEntry();
                }
                byte[] archive = Files.readAllBytes(compressed.toPath());
                boolean patched = false;
                for (int i = 0; i <= archive.length - 46; i++) {
                    if (get32(archive, i) == 0x02014b50) { put32(archive, i + 24, 1); patched = true; break; }
                }
                check(patched, "central directory not found");
                Files.write(compressed.toPath(), archive); bad(compressed);
            }
        });
        test("apkcheck bad root package and split names", () -> {
            try (Temp t = new Temp()) {
                Axml x = new Axml(); x.root = "application"; bad(t.apk(x.build()));
                for (String pkg : new String[] {"a..b", "1abc", "dev/a.b", "dev.a;b", "a", "", "dev." + String.join("", Collections.nCopies(253, "a"))}) {
                    x = new Axml(); x.pkg = pkg; bad(t.apk(x.build()));
                }
                for (String split : new String[] {"config zh", "config;zh", "", String.join("", Collections.nCopies(256, "a"))}) {
                    x = new Axml(); x.split = split; bad(t.apk(x.build()));
                }
            }
        });
        test("apkcheck bad chunk offsets and attribute indexes", () -> {
            try (Temp t = new Temp()) {
                Axml x = new Axml(); byte[] b = x.build(); put32(b, 12, 0); bad(t.apk(b));
                b = x.build(); put16(b, 10, 7); bad(t.apk(b));
                b = x.build(); put32(b, 12, Integer.MAX_VALUE); bad(t.apk(b));
                b = x.build(); put32(b, 36, Integer.MAX_VALUE); bad(t.apk(b)); // first pool offset
                b = x.build(); put32(b, 28, Integer.MAX_VALUE); bad(t.apk(b)); // stringsStart
                b = x.build(); put32(b, 16, Integer.MAX_VALUE); bad(t.apk(b)); // stringCount
                b = x.build(); put32(b, x.rootOffset + 40, Integer.MAX_VALUE); bad(t.apk(b)); // attribute name
                b = x.build(); put32(b, x.rootOffset + 36, Integer.MAX_VALUE); bad(t.apk(b)); // attribute namespace
                b = x.build(); put32(b, x.rootOffset + 44, Integer.MAX_VALUE); bad(t.apk(b)); // raw value
                b = x.build(); put32(b, x.rootOffset + 52, Integer.MAX_VALUE); bad(t.apk(b)); // typed string
                b = x.build(); put16(b, x.rootOffset + 26, 19); bad(t.apk(b)); // attributeSize
                b = x.build(); put16(b, x.rootOffset + 28, 65535); bad(t.apk(b)); // attributeCount
                b = x.build(); put16(b, x.rootOffset + 48, 7); bad(t.apk(b)); // typedValue.size
                b = x.build(); put16(b, x.rootOffset + 24, 65535); bad(t.apk(b)); // attributeStart
                b = x.build(); put32(b, b.length - 4, 0); bad(t.apk(b)); // mismatched end name
                b = x.build(); bad(t.apk(Arrays.copyOf(b, b.length - 1)));
                b = x.build(); put32(b, 4, b.length - 1); bad(t.apk(b));
                b = x.build(); put32(b, x.rootOffset + 12, Integer.MAX_VALUE); bad(t.apk(b)); // comment index
                b = x.build(); put32(b, x.sdkOffset + 4, 0); bad(t.apk(b));
                x.utf8 = false; b = x.build(); put32(b, 36, -1); bad(t.apk(b));
                // Corrupt a used UTF-8 terminator, then a length byte.
                x = new Axml(); b = x.build(); int data = 8 + get32(b, 28); b[data + 2 + x.pkg.length()] = 1; bad(t.apk(b));
                b = x.build(); b[data] = 127; bad(t.apk(b));
                x.padding = "unused"; b = x.build();
                int count = get32(b, 16), last = 8 + get32(b, 28) + get32(b, 36 + (count - 1) * 4);
                b[last + 1] = 127; bad(t.apk(b)); // unused pool strings need valid lengths too
                x = new Axml(); x.sdkType = 3; x.sdkText = null; bad(t.apk(x.build()));
            }
        });
        test("apkcheck InstallText success failures raw and session IDs", () -> {
            InstallText.Outcome o = InstallText.parse(0, "Success\n", "");
            check(o.success, "success rejected"); equal(null, o.code); equal("Installed.", o.message(false)); equal("安装成功。", o.message(true));
            check(InstallText.parse(0, "notice\nSuccess: streamed\n", null).success, "success line missed");
            check(!InstallText.parse(1, "Success\n", null).success, "nonzero exit accepted");
            equal(null, InstallText.parse(1, "Success\n", null).code);
            String older = "Failure [INSTALL_FAILED_OLDER_SDK: Requires newer sdk version #35 (current version is #34)]";
            o = InstallText.parse(1, older, ""); equal("INSTALL_FAILED_OLDER_SDK", o.code);
            check(o.message(true).contains("INSTALL_FAILED_OLDER_SDK"), "code missing");
            o = InstallText.parse(1, "Failure [INSTALL_FAILED_NO_MATCHING_ABIS: Failed to extract native libraries, res=-113]", "");
            equal("INSTALL_FAILED_NO_MATCHING_ABIS", o.code);
            o = InstallText.parse(255, "", "Error: java.lang.SecurityException ..."); equal(null, o.code);
            check(o.message(true).contains("Error: java.lang.SecurityException ..."), "raw diagnostic lost");
            o = InstallText.parse(1, "Failure [INSTALL_FAILED_FOO_BAR: unknown reason]", "");
            equal("INSTALL_FAILED_FOO_BAR", o.code); check(o.message(false).contains(o.raw), "unknown raw lost");
            o = InstallText.parse(1, " \u0000bad\u001b[31m\r\n\ttext ", " err\u007f\u0085 ");
            equal("bad[31m\n\ttext \n err", o.raw);
            String longText = String.join("", Collections.nCopies(InstallText.RAW_MAX + 50, "x"));
            equal(InstallText.RAW_MAX, InstallText.parse(1, longText, "").raw.length());
            equal("hello\nworld", InstallText.parse(1, "hello", "world").raw);
            check(InstallText.parse(17, null, null).message(false).contains("17"), "empty exit code missing");
            equal("INSTALL_FAILED_FIRST", InstallText.parse(1, "INSTALL_FAILED_FIRST Failure [INSTALL_FAILED_SECOND]", "").code);
            equal("OTHER_CODE", InstallText.parse(1, "Failure [OTHER_CODE]", "").code);
            equal(1234, InstallText.sessionId("Success: created install session [1234]"));
            equal(-1, InstallText.sessionId("Success: created install session [99999999999]"));
            equal(-1, InstallText.sessionId("garbage")); equal(-1, InstallText.sessionId(null));
        });
        test("apkcheck InstallText translation table", () -> {
            String[] failed = {"OLDER_SDK", "NO_MATCHING_ABIS", "UPDATE_INCOMPATIBLE", "VERSION_DOWNGRADE", "ALREADY_EXISTS",
                    "INSUFFICIENT_STORAGE", "INVALID_APK", "MISSING_SPLIT", "MISSING_SHARED_LIBRARY", "DEPRECATED_SDK_VERSION",
                    "TEST_ONLY", "DUPLICATE_PERMISSION", "CONFLICTING_PROVIDER", "SHARED_USER_INCOMPATIBLE", "ABORTED"};
            List<String> codes = new ArrayList<String>();
            for (String suffix : failed) codes.add("INSTALL_FAILED_" + suffix);
            for (String suffix : new String[] {"NO_CERTIFICATES", "NOT_APK", "MANIFEST_MALFORMED", "INCONSISTENT_CERTIFICATES"})
                codes.add("INSTALL_PARSE_FAILED_" + suffix);
            for (String code : codes) {
                InstallText.Outcome o = InstallText.parse(1, "Failure [" + code + ": detail]", "");
                equal(code, o.code);
                for (boolean zh : new boolean[] {true, false}) {
                    String msg = o.message(zh); check(msg.contains(code) && !msg.contains("detail"), "missing translation " + code);
                    check(msg.startsWith(zh ? "安装失败：" : "Install failed: "), "failure prefix missing");
                }
                equal(code, InstallText.parse(1, code, null).code);
            }
            String msg = InstallText.parse(1, "INSTALL_FAILED_UPDATE_INCOMPATIBLE", "").message(false);
            check(msg.contains("different signature") && msg.contains("uninstall") && msg.contains("guest"), "signature advice missing");
            check(InstallText.parse(1, "INSTALL_FAILED_MISSING_SPLIT", "").message(false).contains("all splits together"), "split advice missing");
        });
    }
}
