package com.jacksonlin.labs.appos;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Checks guest compatibility offline, without loading Android framework classes. */
final class ApkCheck {
    static final int GUEST_SDK = 34;
    static final String GUEST_ABI = "arm64-v8a";
    static final long MANIFEST_MAX = 4L << 20;
    private static final String ANDROID = "http://schemas.android.com/apk/res/android";

    /** Rejects unreadable ZIPs and oversized, malformed or illegally named manifests. */
    static final class BadApk extends IOException {
        BadApk(String why) { super(why); }
    }

    static final class Apk {
        final String packageName, split;
        final long versionCode;
        final int minSdk;
        final String minSdkCodename;
        final boolean minSdkUnresolved;
        final SortedSet<String> abis;

        private Apk(Xml xml, SortedSet<String> abis) {
            packageName = xml.packageName; split = xml.split;
            versionCode = xml.low | (xml.major << 32);
            minSdk = xml.minSdk; minSdkCodename = xml.codename;
            minSdkUnresolved = xml.unresolved;
            this.abis = Collections.unmodifiableSortedSet(new TreeSet<String>(abis));
        }
    }

    static Apk read(File apk) throws IOException {
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry manifest = zip.getEntry("AndroidManifest.xml");
            if (manifest == null) throw new BadApk("Missing AndroidManifest.xml");
            if (manifest.getSize() > MANIFEST_MAX) throw new BadApk("Manifest too big");
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (InputStream in = zip.getInputStream(manifest)) {
                byte[] buffer = new byte[8192];
                long count = 0;
                int n;
                while ((n = in.read(buffer)) != -1) {
                    if (n == 0) { // Make progress even if an input implementation returns zero.
                        int b = in.read();
                        if (b == -1) break;
                        if (++count > MANIFEST_MAX) throw new BadApk("Manifest too big");
                        bytes.write(b);
                    } else {
                        count += n;
                        if (count > MANIFEST_MAX) throw new BadApk("Manifest too big");
                        bytes.write(buffer, 0, n);
                    }
                }
            }
            SortedSet<String> abis = new TreeSet<String>();
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                if (!name.startsWith("lib/")) continue;
                int slash = name.indexOf('/', 4);
                if (slash < 0 || name.indexOf('/', slash + 1) >= 0) continue;
                String abi = name.substring(4, slash), library = name.substring(slash + 1);
                if (abi.matches("[A-Za-z0-9_-]{1,32}") && !library.isEmpty()
                        && library.endsWith(".so")) abis.add(abi);
            }
            Xml xml = new Xml(bytes.toByteArray());
            xml.parse();
            return new Apk(xml, abis);
        } catch (BadApk e) {
            throw e;
        } catch (IOException | IllegalArgumentException | SecurityException e) {
            BadApk bad = new BadApk("Cannot read APK: " + e.getMessage());
            bad.initCause(e);
            throw bad;
        }
    }

    enum Problem { NONE, EMPTY, NO_BASE, MANY_BASES, MIXED_PACKAGES, MIXED_VERSIONS,
        DUPLICATE_SPLIT, NO_ARM64, MIN_SDK, MIN_SDK_PREVIEW }

    static final class Verdict {
        final Problem problem;
        final String packageName, detail;
        private Verdict(Problem problem, String packageName, String detail) {
            this.problem = problem; this.packageName = packageName; this.detail = detail;
        }
        boolean ok() { return problem == Problem.NONE; }
        String message(boolean chinese) {
            switch (problem) {
                case NONE: return "";
                case EMPTY: return chinese ? "请先选择要安装的 APK。" : "Choose APK files to install.";
                case NO_BASE: return chinese ? "只选择了拆分 APK，请同时选择 base.apk。"
                        : "Only split APKs were selected; select base.apk too.";
                case MANY_BASES: return chinese ? "选择了多个基础 APK，请选择同一个应用的一组拆分 APK。"
                        : "Multiple base APKs were selected; choose one app's set of splits.";
                case MIXED_PACKAGES: case MIXED_VERSIONS: case DUPLICATE_SPLIT:
                    return chinese ? "所选文件不是同一个应用同一版本的一组拆分 APK，请重新选择。"
                            : "The chosen files are not one app's set of splits at the same version; select them again.";
                case NO_ARM64: return chinese ? "客户机只运行 64 位应用：这个应用只带 " + detail
                        + " 的原生库，没有 arm64-v8a。" : "The guest runs 64-bit apps only: this app's native code is for "
                        + detail + ", not arm64-v8a.";
                case MIN_SDK: return chinese ? "这个应用要求 " + sdkName(detail, true)
                        + " 或更高，客户机是 Android 14（API 34）。" : "This app needs "
                        + sdkName(detail, false) + " or newer; the guest is Android 14 (API 34).";
                case MIN_SDK_PREVIEW: return chinese ? "这个应用要求预览版系统（" + detail
                        + "），客户机是 Android 14（API 34）。" : "This app needs a preview OS (" + detail
                        + "); the guest is Android 14 (API 34).";
                default: throw new AssertionError(problem);
            }
        }
        private static String sdkName(String sdk, boolean zh) {
            int api = Integer.parseInt(sdk);
            return api >= 35 && api <= 37 ? "Android " + (api - 20)
                    + (zh ? "（API " + sdk + "）" : " (API " + sdk + ")") : "API " + sdk;
        }
    }

    static Verdict judge(List<Apk> apks) {
        if (apks.isEmpty()) return new Verdict(Problem.EMPTY, null, null);
        Apk base = null;
        int bases = 0;
        for (Apk apk : apks) if (apk.split == null) { base = apk; bases++; }
        if (bases == 0) return new Verdict(Problem.NO_BASE, null, null);
        if (bases > 1) return new Verdict(Problem.MANY_BASES, null, null);
        String pkg = base.packageName;
        for (Apk apk : apks) if (!pkg.equals(apk.packageName))
            return new Verdict(Problem.MIXED_PACKAGES, pkg, null);
        for (Apk apk : apks) if (base.versionCode != apk.versionCode)
            return new Verdict(Problem.MIXED_VERSIONS, pkg, null);
        Set<String> splits = new HashSet<String>();
        for (Apk apk : apks) if (apk.split != null && !splits.add(apk.split))
            return new Verdict(Problem.DUPLICATE_SPLIT, pkg, null);
        for (Apk apk : apks) if (apk.minSdkCodename != null)
            return new Verdict(Problem.MIN_SDK_PREVIEW, pkg, apk.minSdkCodename);
        int sdk = 1;
        SortedSet<String> abis = new TreeSet<String>();
        for (Apk apk : apks) { sdk = Math.max(sdk, apk.minSdk); abis.addAll(apk.abis); }
        if (sdk > GUEST_SDK) return new Verdict(Problem.MIN_SDK, pkg, Integer.toString(sdk));
        if (!abis.isEmpty() && !abis.contains(GUEST_ABI))
            return new Verdict(Problem.NO_ARM64, pkg, String.join(",", abis));
        return new Verdict(Problem.NONE, pkg, null);
    }

    /** Bounds are checked before arithmetic or allocation; decoding has a shared work budget. */
    private static final class Xml {
        final byte[] b;
        int pool = -1, stringCount, strings, stringsEnd, map = -1, mapCount;
        boolean utf8, unresolved;
        long decodeBudget = MANIFEST_MAX * 8, low, major;
        int minSdk = 1;
        String packageName, split, codename;
        Xml(byte[] b) { this.b = b; }
        void require(boolean yes, String why) throws BadApk { if (!yes) throw new BadApk(why); }
        void range(long start, long count, int end) throws BadApk {
            require(start >= 0 && count >= 0 && start <= end && count <= end - start, "AXML out of bounds");
        }
        int u16(int p) throws BadApk {
            range(p, 2, b.length); return (b[p] & 255) | ((b[p + 1] & 255) << 8);
        }
        int i32(int p) throws BadApk {
            range(p, 4, b.length); return (b[p] & 255) | ((b[p + 1] & 255) << 8)
                    | ((b[p + 2] & 255) << 16) | ((b[p + 3] & 255) << 24);
        }
        long u32(int p) throws BadApk { return i32(p) & 0xffffffffL; }
        int chunkEnd(int p, int end) throws BadApk {
            range(p, 8, end);
            int header = u16(p + 2);
            long size = u32(p + 4);
            require(header >= 8 && size >= header, "Invalid AXML chunk size");
            range(p, size, end);
            return p + (int) size;
        }
        void pool(int p, int end) throws BadApk {
            require(pool == -1 && u16(p + 2) >= 28, "Invalid string pool");
            long count = u32(p + 8), styles = u32(p + 12);
            int header = u16(p + 2);
            range((long) p + header, (count + styles) * 4, end);
            long start = u32(p + 20), styleStart = u32(p + 24);
            require(start >= header + (count + styles) * 4, "Invalid string data offset");
            range(p, start, end);
            require(styleStart == 0 || (styleStart >= start && styleStart <= end - p), "Invalid styles offset");
            pool = p + header; stringCount = (int) count;
            strings = p + (int) start;
            stringsEnd = styleStart == 0 ? end : p + (int) styleStart;
            utf8 = (u32(p + 16) & 0x100) != 0;
            int[] pos = new int[1];
            for (int i = 0; i < stringCount; i++) {
                long offset = u32(pool + i * 4);
                require(offset < stringsEnd - strings, "Invalid string offset");
                pos[0] = strings + (int) offset;
                stringInfo(pos); // Validate lengths even for strings not used by an XML node.
            }
        }
        int length(int[] pos) throws BadApk {
            int p = pos[0], n;
            if (utf8) {
                range(p, 1, stringsEnd); n = b[p++] & 255;
                if ((n & 128) != 0) { range(p, 1, stringsEnd); n = ((n & 127) << 8) | (b[p++] & 255); }
            } else {
                range(p, 2, stringsEnd); n = u16(p); p += 2;
                if ((n & 0x8000) != 0) {
                    range(p, 2, stringsEnd); n = ((n & 0x7fff) << 16) | u16(p); p += 2;
                }
            }
            pos[0] = p;
            return n;
        }
        long stringInfo(int[] pos) throws BadApk {
            int chars = length(pos), bytes = utf8 ? length(pos) : 0;
            long size = utf8 ? bytes : (long) chars * 2;
            range(pos[0], size + (utf8 ? 1 : 2), stringsEnd);
            int stop = pos[0] + (int) size;
            require(b[stop] == 0 && (utf8 || b[stop + 1] == 0), "Unterminated string");
            return ((long) chars << 32) | size;
        }
        String string(int index) throws BadApk {
            if (index == -1) return null;
            require(pool >= 0 && index >= 0 && index < stringCount, "Invalid string index");
            int[] pos = {strings + (int) u32(pool + index * 4)};
            long info = stringInfo(pos);
            int chars = (int) (info >>> 32), size = (int) info;
            decodeBudget -= size;
            require(decodeBudget >= 0, "Excessive string decoding");
            try {
                String text = (utf8 ? StandardCharsets.UTF_8 : StandardCharsets.UTF_16LE).newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(b, pos[0], (int) size)).toString();
                require(text.length() == chars, "Invalid string length");
                return text;
            } catch (CharacterCodingException e) { throw new BadApk("Invalid string encoding"); }
        }
        String requiredString(int index) throws BadApk {
            String s = string(index); require(s != null, "Missing string index"); return s;
        }
        String typed(int p, int end, String raw) throws BadApk {
            range(p, 8, end);
            int size = u16(p);
            require(size >= 8 && b[p + 2] == 0, "Invalid typed value");
            range(p, size, end);
            if ((b[p + 3] & 255) != 3) return raw;
            int index = i32(p + 4);
            if (index != -1) return requiredString(index);
            require(raw != null, "Missing string value");
            return raw;
        }
        void parse() throws BadApk {
            int end = chunkEnd(0, b.length);
            // Trailing bytes after the document chunk are ignored, as the platform's parser does.
            require(u16(0) == 3, "Not binary XML");
            List<String> names = new ArrayList<String>(), namespaces = new ArrayList<String>();
            boolean root = false, closed = false;
            for (int p = u16(2); p < end;) {
                int next = chunkEnd(p, end), type = u16(p), header = u16(p + 2), ext = p + header;
                if (type == 1) pool(p, next);
                else if (type == 0x180) {
                    require(map == -1 && (next - ext) % 4 == 0, "Invalid resource map");
                    map = ext; mapCount = (next - ext) / 4;
                } else if (type >= 0x100 && type <= 0x104) {
                    require(header >= 16 && pool >= 0, "Invalid XML node");
                    string(i32(p + 12)); // Optional source comment is still an index.
                    if (type == 0x100 || type == 0x101) {
                        range(ext, 8, next); string(i32(ext)); requiredString(i32(ext + 4));
                    } else if (type == 0x102) {
                        range(ext, 20, next);
                        String ns = string(i32(ext)), name = requiredString(i32(ext + 4));
                        require(!closed, "Multiple XML roots");
                        int depth = names.size();
                        if (depth == 0) { require(!root && name.equals("manifest"), "Root is not manifest"); root = true; }
                        int start = u16(ext + 8), stride = u16(ext + 10), count = u16(ext + 12);
                        require(start >= 20 && stride >= 20, "Invalid attribute layout");
                        range((long) ext + start, (long) count * stride, next);
                        for (int a = 14; a <= 18; a += 2)
                            require(u16(ext + a) <= count, "Invalid special attribute index");
                        for (int i = 0; i < count; i++) {
                            int a = ext + start + i * stride, ni = i32(a + 4), raw = i32(a + 8);
                            String ans = string(i32(a)), aname = requiredString(ni), rawText = string(raw);
                            String value = typed(a + 12, a + stride, rawText);
                            int valueType = b[a + 15] & 255, data = i32(a + 16);
                            if (depth == 0 && i32(a) == -1 && (aname.equals("package") || aname.equals("split"))) {
                                require(value != null, "Missing manifest attribute value");
                                if (aname.equals("package")) packageName = value; else split = value;
                            }
                            int id = ni < mapCount ? i32(map + ni * 4) : 0;
                            // Resource IDs take precedence; fallback requires the Android namespace.
                            boolean fallback = id == 0 && ANDROID.equals(ans);
                            if (depth == 0 && (id == 0x0101021b || (fallback && aname.equals("versionCode"))))
                                low = number(valueType, data, value);
                            if (depth == 0 && (id == 0x01010576 || (fallback && aname.equals("versionCodeMajor"))))
                                major = number(valueType, data, value);
                            if (depth == 1 && name.equals("uses-sdk")
                                    && (id == 0x0101020c || (fallback && aname.equals("minSdkVersion"))))
                                sdk(valueType, data, value);
                        }
                        names.add(name); namespaces.add(ns);
                    } else if (type == 0x103) {
                        range(ext, 8, next);
                        String ns = string(i32(ext)), name = requiredString(i32(ext + 4));
                        require(!names.isEmpty(), "Unmatched end element");
                        int last = names.size() - 1;
                        require(name.equals(names.remove(last)) && java.util.Objects.equals(ns, namespaces.remove(last)),
                                "Mismatched end element");
                        if (names.isEmpty()) closed = true;
                    } else {
                        range(ext, 12, next); requiredString(i32(ext)); typed(ext + 4, next, null);
                        require(!names.isEmpty(), "CDATA outside root");
                    }
                }
                p = next;
            }
            require(root && closed && names.isEmpty(), "Incomplete XML");
            require(packageName != null && packageName.length() <= 255
                    && packageName.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"), "Illegal package name");
            require(split == null || split.matches("[A-Za-z0-9_.]{1,255}"), "Illegal split name");
        }
        long number(int type, int data, String value) throws BadApk {
            if (type == 0x10 || type == 0x11) return data & 0xffffffffL;
            require(type == 3 && value != null && value.matches("[0-9]+"), "Invalid integer value");
            try {
                long n = Long.parseLong(value);
                require(n <= 0xffffffffL, "Integer out of range"); return n;
            } catch (NumberFormatException e) { throw new BadApk("Integer out of range"); }
        }
        void sdk(int type, int data, String value) throws BadApk {
            if (type == 1 || type == 2 || type == 7) { unresolved = true; minSdk = 1; return; }
            if (type == 3 && value != null && !value.matches("[0-9]+")) {
                String clean = value.replaceAll("[^A-Za-z0-9_]", "");
                require(!clean.isEmpty(), "Empty SDK codename");
                codename = clean.substring(0, Math.min(32, clean.length())); return;
            }
            long n = number(type, data, value);
            require(n <= Integer.MAX_VALUE, "SDK out of range"); minSdk = (int) n;
        }
    }
}
