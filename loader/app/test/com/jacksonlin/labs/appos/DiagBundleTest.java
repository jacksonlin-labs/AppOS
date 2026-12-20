package com.jacksonlin.labs.appos;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class DiagBundleTest {
    private static final long CREATED = 1735689600000L;
    private static final String ID34 = Systems.DEFAULT_ID;
    private static final String TOMBS = "systems/" + ID34 + "/rw/data/tombstones";
    private static final List<String> ALL = Arrays.asList(DiagBundle.MANIFEST, DiagBundle.DEVICE,
            DiagBundle.SYSTEMS, DiagBundle.LOG, DiagBundle.LAST_RUN, DiagBundle.SELFCHECK, DiagBundle.TOMBSTONES);
    private static final String SECRET = "NEVER_EXPORT_EXTERNAL_SECRET";

    private static final class Fixture implements AutoCloseable {
        final Path root = Files.createTempDirectory(new File("loader/out").toPath(), "diagbundle-");
        final File files = root.resolve("files").toFile();
        final Path outside = root.resolve("outside");

        Fixture() throws Exception {
            Files.createDirectories(files.toPath());
            Files.createDirectories(outside);
            Files.write(outside.resolve("secret"), utf8(SECRET));
        }

        Path path(String name) { return files.toPath().resolve(name); }
        void put(String name, byte[] bytes) throws Exception {
            Files.createDirectories(path(name).getParent());
            Files.write(path(name), bytes);
        }
        void put(String name, String text) throws Exception { put(name, utf8(text)); }
        void tombs() throws Exception { Files.createDirectories(path(TOMBS)); }

        @Override public void close() throws Exception { remove(root); }
    }

    private static class OpenOutput extends ByteArrayOutputStream {
        boolean closed;
        @Override public void close() { closed = true; }
    }

    private static final class Bundle {
        final Map<String, byte[]> entries = new LinkedHashMap<>();
        final List<String> returned;
        Bundle(Fixture f, Map<String, String> device, long limit) throws Exception {
            this(f, device, Systems.DEFAULT_ID, limit);
        }
        Bundle(Fixture f, Map<String, String> device, String imageId, long limit) throws Exception {
            List<String> planned = DiagBundle.plan(f.files, imageId);
            OpenOutput out = new OpenOutput();
            returned = limit < 0
                    ? DiagBundle.write(f.files, device, null, imageId, CREATED, out, DiagBundle.MAX_LOG_BYTES)
                    : DiagBundle.write(f.files, device, null, imageId, CREATED, out, limit);
            check(!out.closed, "caller stream was closed");
            byte[] archive = out.toByteArray();
            // A finished archive must include an end-of-central-directory record.
            int end = archive.length - 22;
            check(end >= 0 && archive[end] == 0x50 && archive[end + 1] == 0x4b
                    && archive[end + 2] == 5 && archive[end + 3] == 6, "zip was not finished");
            try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(archive))) {
                ZipEntry entry;
                byte[] buffer = new byte[8192];
                while ((entry = zip.getNextEntry()) != null) {
                    check(ALL.contains(entry.getName()), "untrusted zip name " + entry.getName());
                    equal(CREATED, entry.getTime());
                    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    int count;
                    while ((count = zip.read(buffer)) != -1) bytes.write(buffer, 0, count);
                    check(!entries.containsKey(entry.getName()), "duplicate zip entry");
                    entries.put(entry.getName(), bytes.toByteArray());
                }
            }
            equal(planned, returned);
            equal(returned, new ArrayList<>(entries.keySet()));
            String manifest = text(DiagBundle.MANIFEST);
            check(manifest.startsWith("appos-diag 1\ncreated=2025-01-01T00:00:00Z\n"), manifest);
            List<String> lines = Arrays.asList(manifest.split("\n"));
            for (Map.Entry<String, byte[]> entry : entries.entrySet())
                check(lines.contains(entry.getKey() + " " + entry.getValue().length), "incorrect byte count: " + manifest);
            check(manifest.endsWith("no data was sent anywhere; this file was created on the device at the user's request\n"), manifest);
        }
        String text(String name) { return new String(entries.get(name), StandardCharsets.UTF_8); }
        void noSecret() {
            for (String name : returned) check(!text(name).contains(SECRET), "secret in " + name);
        }
    }

    static void run() {
        test("DiagBundle normal exact payloads order and manifest", () -> {
            try (Fixture f = new Fixture()) {
                byte[] log = new byte[] { 0, 1, -1, 10, 13, 65 };
                byte[] lastRun = utf8("{\"version\":1,\"image_id\":\"" + ID34 + "\"}\n");
                byte[] selfcheck = utf8("{\"ok\":true,\"device\":\"设备\"}\n");
                f.put(DiagBundle.LOG, log);
                f.put("systems/" + ID34 + "/" + DiagBundle.LAST_RUN, lastRun);
                f.put(DiagBundle.SELFCHECK, selfcheck);
                for (String name : Arrays.asList("c", "a", "b")) {
                    f.put(TOMBS + "/" + name, "not exported: " + name);
                    Files.setLastModifiedTime(f.path(TOMBS + "/" + name), FileTime.fromMillis(CREATED));
                }
                f.put("systems/" + ID34 + "/rw/data/private", SECRET);
                Map<String, String> device = new LinkedHashMap<>();
                device.put("z", "last"); device.put("a", "设备");
                Bundle b = new Bundle(f, device, -1);
                equal(ALL, b.returned);
                bytes(log, b.entries.get(DiagBundle.LOG));
                bytes(lastRun, b.entries.get(DiagBundle.LAST_RUN));
                bytes(selfcheck, b.entries.get(DiagBundle.SELFCHECK));
                bytes(utf8("a=设备\nz=last\n"), b.entries.get(DiagBundle.DEVICE));
                check(b.text(DiagBundle.SYSTEMS).contains(ID34 + "\t"), b.text(DiagBundle.SYSTEMS));
                StringBuilder expected = new StringBuilder();
                for (String name : Arrays.asList("a", "b", "c"))
                    expected.append(name).append("\t15\t2025-01-01T00:00:00Z\tfile\n");
                bytes(utf8(expected.toString()), b.entries.get(DiagBundle.TOMBSTONES));
                equal(10, b.text(DiagBundle.MANIFEST).split("\n").length);
                b.noSecret();
            }
        });
        test("DiagBundle absent files and tombstone directory", () -> {
            try (Fixture f = new Fixture()) {
                Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                equal(Arrays.asList(DiagBundle.MANIFEST, DiagBundle.DEVICE, DiagBundle.SYSTEMS, DiagBundle.TOMBSTONES), b.returned);
                bytes(utf8("none\n"), b.entries.get(DiagBundle.TOMBSTONES));
                equal("", b.text(DiagBundle.DEVICE));
                check(b.text(DiagBundle.SYSTEMS).contains("none\n"), b.text(DiagBundle.SYSTEMS));
                check(b.text(DiagBundle.MANIFEST).contains("missing"), "missing reason");
            }
        });
        test("DiagBundle systems.txt reports per-version usage, migrating marker, and legacy fallback tombstones", () -> {
            try (Fixture f = new Fixture()) {
                f.put("systems/.migrating", "m\n");
                f.put("guest/rw/data/tombstones/legacy_t", "ignored");
                Files.setLastModifiedTime(f.path("guest/rw/data/tombstones/legacy_t"), FileTime.fromMillis(CREATED));
                Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                String sys = b.text(DiagBundle.SYSTEMS);
                check(sys.contains("migrating=true\n"), sys);
                check(sys.contains("legacy_guest=present\n"), sys);
                check(b.text(DiagBundle.TOMBSTONES).startsWith("legacy_t\t"), b.text(DiagBundle.TOMBSTONES));
                b.noSecret();
            }
        });
        test("DiagBundle log retains counted tail across buffers", () -> {
            try (Fixture f = new Fixture()) {
                byte[] input = new byte[24031];
                for (int i = 0; i < input.length; i++) input[i] = (byte) (i % 251);
                f.put(DiagBundle.LOG, input);
                Bundle b = new Bundle(f, Collections.emptyMap(), 9000);
                bytes(Arrays.copyOfRange(input, input.length - 9000, input.length), b.entries.get(DiagBundle.LOG));
                check(b.text(DiagBundle.MANIFEST).contains("instance.log truncated: kept last 9000 bytes"), "tail truncation reason");
                Bundle small = new Bundle(f, Collections.emptyMap(), 5);
                bytes(Arrays.copyOfRange(input, input.length - 5, input.length), small.entries.get(DiagBundle.LOG));
            }
        });
        test("DiagBundle exact log cap and zero cap", () -> {
            try (Fixture f = new Fixture()) {
                f.put(DiagBundle.LOG, "12345");
                Bundle exact = new Bundle(f, Collections.emptyMap(), 5);
                equal("12345", exact.text(DiagBundle.LOG));
                check(!exact.text(DiagBundle.MANIFEST).contains("truncated"), "exact cap was truncated");
                Bundle zero = new Bundle(f, Collections.emptyMap(), 0);
                equal("", zero.text(DiagBundle.LOG));
                check(zero.text(DiagBundle.MANIFEST).contains("truncated"), "zero cap missing truncation");
            }
        });
        test("DiagBundle selfcheck keeps first MiB without altering bytes", () -> {
            try (Fixture f = new Fixture()) {
                byte[] input = new byte[(int) DiagBundle.MAX_SELFCHECK_BYTES + 123];
                for (int i = 0; i < input.length; i++) input[i] = (byte) (i % 239);
                f.put(DiagBundle.SELFCHECK, input);
                Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                bytes(Arrays.copyOf(input, (int) DiagBundle.MAX_SELFCHECK_BYTES), b.entries.get(DiagBundle.SELFCHECK));
                check(b.text(DiagBundle.MANIFEST).contains("selfcheck.json truncated: kept first 1048576 bytes"), "head truncation reason");
            }
        });
        test("DiagBundle hostile names stay bounded single lines", () -> {
            try (Fixture f = new Fixture()) {
                List<String> names = Arrays.asList("a\nb", "c\td", "e\\f", "g\u0001h", "i\rj", "k\u007fl",
                        "..\\x", repeat("\\", 80), repeat("x", 240));
                for (String name : names) f.put(TOMBS + "/" + name, SECRET);
                // Slash is a separator, never a legal basename. This sibling must not be listed.
                f.put(TOMBS + "/../x", SECRET);
                Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                String[] lines = b.text(DiagBundle.TOMBSTONES).split("\n");
                equal(names.size(), lines.length);
                for (String line : lines) {
                    String[] fields = line.split("\t", -1);
                    equal(4, fields.length);
                    check(fields[0].length() <= DiagBundle.MAX_NAME_CHARS, "long name");
                    for (char c : fields[0].toCharArray()) check(!Character.isISOControl(c), "raw control");
                    equal("file", fields[3]);
                    check(!fields[0].equals("x"), "traversal sibling listed");
                }
                String text = b.text(DiagBundle.TOMBSTONES);
                for (String escaped : Arrays.asList("a\\x0Ab", "c\\x09d", "e\\x5Cf", "g\\x01h", "i\\x0Dj", "k\\x7Fl"))
                    check(text.contains(escaped), "missing escape " + escaped);
                check(b.text(DiagBundle.MANIFEST).contains("name truncated"), "missing name truncation");
                b.noSecret();
            }
        });
        test("DiagBundle leaf links never export external content", () -> {
            try (Fixture f = new Fixture()) {
                f.tombs();
                Files.createSymbolicLink(f.path(DiagBundle.LOG), f.outside.resolve("secret"));
                Files.createSymbolicLink(f.path(DiagBundle.SELFCHECK), f.outside.resolve("secret"));
                Path link = f.path(TOMBS + "/secret-link");
                Files.createSymbolicLink(link, f.outside.resolve("secret"));
                Files.createSymbolicLink(f.path(TOMBS + "/dangling"), f.outside.resolve("absent"));
                Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                check(!b.returned.contains(DiagBundle.LOG) && !b.returned.contains(DiagBundle.SELFCHECK), "linked payload exported");
                String[] lines = b.text(DiagBundle.TOMBSTONES).split("\n");
                equal(2, lines.length);
                for (String line : lines) equal("link", line.split("\t")[3]);
                BasicFileAttributes attrs = Files.readAttributes(link, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                equal("secret-link\t" + attrs.size() + "\t" + attrs.lastModifiedTime().toInstant() + "\tlink", lines[1]);
                check(b.text(DiagBundle.MANIFEST).contains("instance.log omitted: link"), "missing link note");
                b.noSecret();
            }
        });
        for (final String level : Arrays.asList("systems", "systems/" + ID34, "systems/" + ID34 + "/rw",
                "systems/" + ID34 + "/rw/data", TOMBS)) {
            test("DiagBundle rejects directory link at " + level, () -> {
                try (Fixture f = new Fixture()) {
                    Path at = f.path(level);
                    Files.createDirectories(at.getParent());
                    Files.createSymbolicLink(at, f.outside);
                    Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                    equal("none\n", b.text(DiagBundle.TOMBSTONES));
                    check(b.text(DiagBundle.MANIFEST).contains(level + " omitted: link"), "directory link reason");
                    b.noSecret();
                }
            });
            test("DiagBundle rejects non-directory at " + level, () -> {
                try (Fixture f = new Fixture()) {
                    f.put(level, SECRET);
                    Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                    equal("none\n", b.text(DiagBundle.TOMBSTONES));
                    check(b.text(DiagBundle.MANIFEST).contains(level + " omitted: not a directory"), "directory type reason");
                    b.noSecret();
                }
            });
        }
        test("DiagBundle thousand tombstones sorted limited and counted", () -> {
            try (Fixture f = new Fixture()) {
                for (int i = 999; i >= 0; i--) f.put(TOMBS + "/" + String.format("t%04d", i), SECRET);
                Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                String[] lines = b.text(DiagBundle.TOMBSTONES).split("\n");
                equal(257, lines.length);
                for (int i = 0; i < 256; i++) equal(String.format("t%04d", i), lines[i].split("\t")[0]);
                equal("... 744 more not listed", lines[256]);
                check(b.text(DiagBundle.MANIFEST).contains("744 more not listed"), "missing omission note");
                b.noSecret();
            }
        });
        test("DiagBundle mode 000 directory does not throw or change permissions", () -> {
            try (Fixture f = new Fixture()) {
                f.put(TOMBS + "/hidden", SECRET);
                Files.setPosixFilePermissions(f.path(TOMBS), Collections.<PosixFilePermission>emptySet());
                Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                equal(Collections.emptySet(), Files.getPosixFilePermissions(f.path(TOMBS), LinkOption.NOFOLLOW_LINKS));
                equal("none\n", b.text(DiagBundle.TOMBSTONES));
                check(b.text(DiagBundle.MANIFEST).contains("not readable"), "missing unreadable note");
                b.noSecret();
            }
        });
        test("DiagBundle devices sorted escaped capped and recorded", () -> {
            try (Fixture f = new Fixture()) {
                Map<String, String> device = new LinkedHashMap<>();
                for (int i = 69; i >= 0; i--) device.put(String.format("k%02d", i), "value");
                device.put("a\n\r\t\\\u0001", "line\n\r\t\\\u0085");
                device.put("b", repeat("x", 520));
                device.put("c", repeat("\\", 129));
                Bundle b = new Bundle(f, device, -1);
                String[] lines = b.text(DiagBundle.DEVICE).split("\n");
                equal(64, lines.length);
                equal("a\\x0A\\x0D\\x09\\x5C\\x01=line\\x0A\\x0D\\x09\\x5C\\x85", lines[0]);
                equal("b=" + repeat("x", 512), lines[1]);
                equal("c=" + repeat("\\x5C", 128), lines[2]);
                equal("k60=value", lines[63]);
                check(b.text(DiagBundle.MANIFEST).contains("9 more entries omitted"), "missing device omission");
                check(b.text(DiagBundle.MANIFEST).contains("value truncated at entry 2"), "missing value truncation");
                check(b.text(DiagBundle.MANIFEST).contains("value truncated at entry 3"), "missing escaped truncation");
            }
        });
        test("DiagBundle directories excluded from log and selfcheck and typed in list", () -> {
            try (Fixture f = new Fixture()) {
                Files.createDirectories(f.path(DiagBundle.LOG));
                Files.createDirectories(f.path(DiagBundle.SELFCHECK));
                Files.createDirectories(f.path(TOMBS + "/directory"));
                Bundle b = new Bundle(f, Collections.emptyMap(), -1);
                check(!b.returned.contains(DiagBundle.LOG) && !b.returned.contains(DiagBundle.SELFCHECK), "directory payload");
                equal("dir", b.text(DiagBundle.TOMBSTONES).trim().split("\t")[3]);
            }
        });
        test("DiagBundle isolates per-version instance.log and legacy guest fallback", () -> {
            try (Fixture f = new Fixture()) {
                String id35 = "aosp35-arm64-r02";
                // Legacy global log + legacy guest tombstones + empty new root (simulates migration failing before rw move).
                f.put(DiagBundle.LOG, "legacy-14-log\n");
                f.put("guest/rw/data/tombstones/t14", "14");
                Files.createDirectories(f.path("systems/" + ID34));

                // Default id (Android 14) still falls back to legacy log and legacy guest/rw tombstones.
                Bundle b14Legacy = new Bundle(f, Collections.emptyMap(), ID34, -1);
                check(b14Legacy.returned.contains(DiagBundle.LOG), "14 legacy log");
                equal("legacy-14-log\n", b14Legacy.text(DiagBundle.LOG));
                check(b14Legacy.text(DiagBundle.SYSTEMS).contains("log_source=legacy:instance.log"), "14 legacy source");
                check(b14Legacy.text(DiagBundle.TOMBSTONES).startsWith("t14\t"), "14 legacy tombstones");

                // Unlaunched non-default id (Android 15) must NOT inherit legacy log or legacy guest/rw tombstones.
                Bundle b15Empty = new Bundle(f, Collections.emptyMap(), id35, -1);
                check(!b15Empty.returned.contains(DiagBundle.LOG), "15 must not include 14 legacy log");
                check(b15Empty.text(DiagBundle.SYSTEMS).contains("active=" + id35), "15 active id");
                check(b15Empty.text(DiagBundle.SYSTEMS).contains("log_source=none"), "15 log_source none");
                equal("none\n", b15Empty.text(DiagBundle.TOMBSTONES));

                // Once per-version logs exist, each id exports only its own console log and tombstones.
                f.put("systems/" + ID34 + "/" + DiagBundle.LOG, "v14-console\n");
                f.put("systems/" + id35 + "/" + DiagBundle.LOG, "v15-console\n");
                f.put("systems/" + id35 + "/rw/data/tombstones/t15", "15");
                Bundle b14 = new Bundle(f, Collections.emptyMap(), ID34, -1);
                equal("v14-console\n", b14.text(DiagBundle.LOG));
                check(b14.text(DiagBundle.SYSTEMS).contains("log_source=systems/" + ID34 + "/instance.log"), "14 per-id source");
                Bundle b15 = new Bundle(f, Collections.emptyMap(), id35, -1);
                equal("v15-console\n", b15.text(DiagBundle.LOG));
                check(b15.text(DiagBundle.SYSTEMS).contains("log_source=systems/" + id35 + "/instance.log"), "15 per-id source");
                check(b15.text(DiagBundle.TOMBSTONES).startsWith("t15\t"), "15 own tombstones");
            }
        });
        test("DiagBundle includes per-version last-run.json, bounds size, and rejects links", () -> {
            try (Fixture f = new Fixture()) {
                String id35 = "aosp35-arm64-r02";
                RunRecord rec14 = new RunRecord(RunRecord.SCHEMA_VERSION, ID34, BootStages.Outcome.COMPLETED,
                        BootStages.Stage.BOOT_COMPLETED, null, null, 1700000000000L, 24000L, 0, "0.2.0 (2)");
                RunRecord.write(f.files, rec14);
                Bundle b14 = new Bundle(f, Collections.emptyMap(), ID34, -1);
                check(b14.returned.contains(DiagBundle.LAST_RUN), "14 should include last-run.json");
                equal(rec14, RunRecord.parse(b14.entries.get(DiagBundle.LAST_RUN)));

                // Other version must not inherit Android 14's last-run.json.
                Bundle b15Missing = new Bundle(f, Collections.emptyMap(), id35, -1);
                check(!b15Missing.returned.contains(DiagBundle.LAST_RUN), "15 should omit absent last-run.json");

                // Oversized last-run.json is bounded to MAX_LAST_RUN_BYTES.
                byte[] huge = new byte[(int) DiagBundle.MAX_LAST_RUN_BYTES + 256];
                Arrays.fill(huge, (byte) 'a');
                f.put("systems/" + id35 + "/" + DiagBundle.LAST_RUN, huge);
                Bundle b15Huge = new Bundle(f, Collections.emptyMap(), id35, -1);
                equal((int) DiagBundle.MAX_LAST_RUN_BYTES, b15Huge.entries.get(DiagBundle.LAST_RUN).length);
                check(b15Huge.text(DiagBundle.MANIFEST).contains("last-run.json truncated"), "missing last-run truncation note");

                // Leaf symlink at last-run.json is omitted and never leaks outside secret.
                Files.delete(f.path("systems/" + id35 + "/" + DiagBundle.LAST_RUN));
                Files.createSymbolicLink(f.path("systems/" + id35 + "/" + DiagBundle.LAST_RUN), f.outside.resolve("secret"));
                Bundle b15Link = new Bundle(f, Collections.emptyMap(), id35, -1);
                check(!b15Link.returned.contains(DiagBundle.LAST_RUN), "linked last-run.json exported");
                check(b15Link.text(DiagBundle.MANIFEST).contains("last-run.json omitted: link"), "missing last-run link note");
                b15Link.noSecret();
            }
        });
        test("DiagBundle output errors propagate without closing caller", () -> {
            try (Fixture f = new Fixture()) {
                OpenOutput out = new OpenOutput() {
                    @Override public synchronized void write(byte[] b, int off, int len) {
                        throw new IllegalStateException("write failed");
                    }
                };
                throwsType(IllegalStateException.class, () -> DiagBundle.write(f.files, Collections.emptyMap(), CREATED, out));
                check(!out.closed, "failed export closed caller");
                throwsType(IOException.class, () -> DiagBundle.write(f.files, Collections.emptyMap(), CREATED,
                        new java.io.OutputStream() {
                            @Override public void write(int b) throws IOException { throw new IOException("full"); }
                        }));
            }
        });
    }

    private static byte[] utf8(String text) { return text.getBytes(StandardCharsets.UTF_8); }
    private static String repeat(String text, int count) {
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < count; i++) result.append(text);
        return result.toString();
    }
    private static void remove(Path path) throws Exception {
        if (Files.isSymbolicLink(path)) { Files.delete(path); return; }
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            // Restore mode before traversing, never chmod through a guest link.
            path.toFile().setReadable(true, true);
            path.toFile().setWritable(true, true);
            path.toFile().setExecutable(true, true);
            try (java.nio.file.DirectoryStream<Path> children = Files.newDirectoryStream(path)) {
                for (Path child : children) remove(child);
            }
        }
        Files.deleteIfExists(path);
    }
}
