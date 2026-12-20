package com.jacksonlin.labs.appos;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class SystemsTest {
    private static final String AOSP34 = "aosp34-arm64-r04";
    private static final String AOSP35 = "aosp35-arm64-r02";
    private static final String BUILD34 = "UE1A.230829.036.A1";
    private static final String BUILD35 = "AE3A.240806.019";

    static void run(File fixtures) {
        test("Systems id validation and paths", () -> {
            equal("systems/aosp34-arm64-r04", Systems.relativeRoot(AOSP34));
            check(Systems.isValidId(AOSP34), "valid 34");
            check(Systems.isValidId("aosp37.0-arm64-r06"), "valid dot");
            for (String bad : Arrays.asList(null, "", "../x", "a/b", "a..b", "AOSP34", "a b", ".hidden")) {
                check(!Systems.isValidId(bad), "should reject " + bad);
                throwsType(IllegalArgumentException.class, () -> Systems.validateId(bad));
            }
        });

        test("Systems storeState derives NONE, OK, and MISMATCH for verified and unverified entries", () -> {
            File tmp = Files.createTempDirectory("systems-test-").toFile();
            try {
                Catalog catalog = loadCatalog(fixtures);
                Catalog.Entry e34 = catalog.get(AOSP34);
                Catalog.Entry e35 = catalog.get(AOSP35);

                equal(Systems.StoreState.NONE, Systems.storeState(tmp, e34, null));
                equal(Systems.StoreState.NONE, Systems.storeState(tmp, e35, null));

                // Install valid format 3 store for Android 14 (verified).
                writeValidStore(tmp, AOSP34, "store-1", 3, BUILD34);
                equal("store-1", Systems.currentStore(tmp, AOSP34));
                equal(Systems.StoreState.OK, Systems.storeState(tmp, e34, null));
                // Runtime refusal marks current store mismatch, not another store.
                equal(Systems.StoreState.MISMATCH, Systems.storeState(tmp, e34, "store-1"));
                equal(Systems.StoreState.OK, Systems.storeState(tmp, e34, "store-2"));

                // Verified build mismatch is rejected.
                writeValidStore(tmp, AOSP34, "store-2", 3, "WRONG.BUILD");
                write(Systems.pointer(tmp, AOSP34), "store-2\n");
                equal(Systems.StoreState.MISMATCH, Systems.storeState(tmp, e34, null));

                // Format 2 store without layout.json is MISMATCH (triggers re-unpack).
                File s3 = new File(Systems.root(tmp, AOSP34), "store-3");
                String h2 = Systems.formatHeader(2, BUILD34);
                for (String idx : Systems.INDEXES) write(new File(s3, idx), h2 + "\n{}\n");
                write(Systems.pointer(tmp, AOSP34), "store-3\n");
                equal(Systems.StoreState.MISMATCH, Systems.storeState(tmp, e34, null));

                // Large index files (>256B) + real golden layout.json must validate as OK.
                File goldenLayout = new File(fixtures, "../../../../ukernel/unpack/golden/aosp34-layout.json");
                check(goldenLayout.isFile(), "golden aosp34-layout.json missing");
                File sLarge = new File(Systems.root(tmp, AOSP34), "store-4");
                String h3 = Systems.formatHeader(3, BUILD34);
                String body = repeat('x', 4096);
                for (String idx : Systems.INDEXES) write(new File(sLarge, idx), h3 + "\n{\"pad\":\"" + body + "\"}\n");
                Files.copy(goldenLayout.toPath(), new File(sLarge, Systems.LAYOUT_FILE).toPath());
                write(Systems.pointer(tmp, AOSP34), "store-4\n");
                equal(Systems.StoreState.OK, Systems.storeState(tmp, e34, null));

                // Unverified entry (no fixed buildId in catalog): valid format 3 + matching layout.json => OK.
                writeValidStore(tmp, AOSP35, "store-1", 3, BUILD35);
                equal(Systems.StoreState.OK, Systems.storeState(tmp, e35, null));

                // Unverified entry with header/layout buildId mismatch => MISMATCH.
                write(new File(new File(Systems.root(tmp, AOSP35), "store-1"), "apex.jsonl"),
                        Systems.formatHeader(3, "OTHER.BUILD") + "\n{}\n");
                equal(Systems.StoreState.MISMATCH, Systems.storeState(tmp, e35, null));
            } finally {
                deleteTree(tmp);
            }
        });

        test("Systems installedApps counts package dirs under the session dirs, not files or symlinks", () -> {
            File tmp = Files.createTempDirectory("systems-apps-").toFile();
            File outside = Files.createTempDirectory("systems-apps-out-").toFile();
            try {
                equal(0, Systems.installedApps(tmp, AOSP34));
                File app = new File(Systems.rw(tmp, AOSP34), "data/app");
                write(new File(app, "~~a==/com.example.one-x==/base.apk"), "1");
                write(new File(app, "~~a==/com.example.two-y==/base.apk"), "2");
                write(new File(app, "~~b==/com.example.three-z==/base.apk"), "3");
                write(new File(app, "~~b==/stray.txt"), "s");
                write(new File(app, "com.example.legacy-1/base.apk"), "4");
                write(new File(app, "loose.apk"), "5");
                Files.createSymbolicLink(new File(app, "~~c==").toPath(), outside.toPath());
                write(new File(outside, "com.example.out-q==/base.apk"), "6");
                equal(4, Systems.installedApps(tmp, AOSP34));
                equal(0, Systems.installedApps(tmp, AOSP35));
            } finally {
                deleteTree(tmp);
                deleteTree(outside);
            }
        });

        test("Systems usage counts store, rw, zip separately and ignores symlinks", () -> {
            File tmp = Files.createTempDirectory("systems-usage-").toFile();
            File outside = Files.createTempDirectory("systems-outside-").toFile();
            try {
                write(new File(outside, "big"), repeat('x', 5000));
                writeValidStore(tmp, AOSP34, "store-1", 3, BUILD34);
                write(new File(Systems.rw(tmp, AOSP34), "data/app.dat"), repeat('a', 100));
                write(new File(Systems.tmpfs(tmp, AOSP34), "ephemeral"), repeat('t', 999));
                write(Systems.zip(tmp, AOSP34), repeat('z', 250));
                write(Systems.zipPart(tmp, AOSP34), repeat('p', 50));
                // Symlink inside rw must not be followed for byte count.
                Files.createSymbolicLink(new File(Systems.rw(tmp, AOSP34), "link").toPath(), outside.toPath());
                // Another version's files must not bleed into AOSP34 usage.
                write(Systems.zip(tmp, AOSP35), repeat('q', 700));
                write(new File(Systems.rw(tmp, AOSP35), "data/other"), repeat('b', 400));

                Systems.Usage u34 = Systems.usage(tmp, AOSP34);
                equal(100L, u34.rwBytes);
                equal(300L, u34.zipBytes);
                check(u34.storeBytes > 0 && u34.storeBytes < 5000, "unexpected storeBytes " + u34.storeBytes);

                Systems.Usage u35 = Systems.usage(tmp, AOSP35);
                equal(0L, u35.storeBytes);
                equal(400L, u35.rwBytes);
                equal(700L, u35.zipBytes);

                Catalog catalog = loadCatalog(fixtures);
                List<Systems.Info> infos = Systems.inspectAll(tmp, catalog, null, null);
                check(infos.size() == catalog.all().size(), "inspectAll count");
                Systems.Info i34 = infos.get(0);
                equal(AOSP34, i34.entry.id);
                equal(Systems.StoreState.OK, i34.storeState);
                check(i34.hasKeptZip && i34.hasPartialZip, "zip flags");
            } finally {
                Files.deleteIfExists(new File(Systems.rw(tmp, AOSP34), "link").toPath());
                deleteTree(tmp);
                deleteTree(outside);
            }
        });
    }

    private static Catalog loadCatalog(File fixtures) throws Exception {
        byte[] bytes = Files.readAllBytes(new File(fixtures, "../../res/raw/images.json").toPath());
        return Catalog.parse(bytes);
    }

    private static void writeValidStore(File files, String id, String storeName, int format, String buildId)
            throws Exception {
        File dir = new File(Systems.root(files, id), storeName);
        String header = Systems.formatHeader(format, buildId);
        for (String idx : Systems.INDEXES) {
            write(new File(dir, idx), header + "\n{\"p\":\"/\"}\n");
        }
        write(new File(dir, Systems.LAYOUT_FILE),
                "{\n  \"format\": 1,\n  \"buildId\": \"" + buildId + "\"\n}\n");
        write(Systems.pointer(files, id), storeName + "\n");
    }

    private static void write(File f, String text) throws Exception {
        Files.createDirectories(f.getParentFile().toPath());
        Files.write(f.toPath(), text.getBytes(StandardCharsets.UTF_8));
    }

    private static String repeat(char c, int n) {
        char[] a = new char[n];
        Arrays.fill(a, c);
        return new String(a);
    }
}
