package com.jacksonlin.labs.appos;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class MigrateTest {
    private static final String AOSP34 = Systems.DEFAULT_ID;
    private static final String BUILD34 = "UE1A.230829.036.A1";

    private static final class LegacyFixture implements AutoCloseable {
        final File root;
        final File files;

        LegacyFixture() throws Exception {
            root = Files.createTempDirectory("migrate-test-").toFile();
            files = new File(root, "files");
            write("guest/rw/data/app/demo.apk", "user-app-bytes\n");
            write("guest/rw/metadata/m", "meta\n");
            write("guest/rw/vdc-encrypted", "1\n");
            String h2 = Systems.formatHeader(2, BUILD34);
            for (String idx : Systems.INDEXES) {
                write("guest/store-1/" + idx, h2 + "\n{\"p\":\"/\"}\n");
                write("guest/store-2/" + idx, h2 + "\n{\"p\":\"/\"}\n");
            }
            write("guest/store-1/blobs/ab/cd", "blob1");
            write("guest/store-2/blobs/ef/01", "blob2");
            write("guest/store.lock", "");
            write("guest/store.current", "store-2\n");
            write("guest/store.current.tmp", "store-1\n");
            write("guest/tmpfs/99/net/x", "ephemeral");
        }

        File path(String rel) { return new File(files, rel); }

        void write(String rel, String content) throws Exception {
            File f = path(rel);
            Files.createDirectories(f.getParentFile().toPath());
            Files.write(f.toPath(), content.getBytes(StandardCharsets.UTF_8));
        }

        String read(String rel) throws Exception {
            return new String(Files.readAllBytes(path(rel).toPath()), StandardCharsets.UTF_8);
        }

        boolean exists(String rel) {
            return Files.exists(path(rel).toPath(), LinkOption.NOFOLLOW_LINKS);
        }

        @Override public void close() throws Exception {
            deleteTree(root);
        }
    }

    /** Fake upgrader mimicking appos-unpack upgrade-layout (idempotent format 2 -> 3). */
    private static Migrate.Upgrader fakeUpgrader(final List<String> log, final boolean succeed) {
        return new Migrate.Upgrader() {
            @Override public boolean upgrade(String id, File storeDir) throws IOException {
                log.add("upgrade:" + id + ":" + storeDir.getName());
                if (!succeed) return false;
                File layout = new File(storeDir, Systems.LAYOUT_FILE);
                if (!layout.isFile()) {
                    Files.write(layout.toPath(),
                            ("{\"format\":1,\"buildId\":\"" + BUILD34 + "\"}\n").getBytes(StandardCharsets.UTF_8));
                    String h3 = Systems.formatHeader(3, BUILD34);
                    for (String idx : Systems.INDEXES) {
                        Files.write(new File(storeDir, idx).toPath(),
                                (h3 + "\n{\"p\":\"/\"}\n").getBytes(StandardCharsets.UTF_8));
                    }
                }
                return true;
            }
        };
    }

    static void run() {
        test("Migrate NOT_NEEDED on fresh install or already migrated layout", () -> {
            File tmp = Files.createTempDirectory("migrate-fresh-").toFile();
            try {
                check(!Migrate.needsMigration(tmp), "fresh should not need migration");
                Migrate.Result r = Migrate.run(tmp, fakeUpgrader(new ArrayList<>(), true));
                equal(Migrate.Status.NOT_NEEDED, r.status);
                check(!Files.exists(Systems.migratingMarker(tmp).toPath()), "marker created");
            } finally {
                deleteTree(tmp);
            }
        });

        test("Migrate happy path moves rw, stores, lock, upgrades format 2->3, moves pointer last, cleans guest", () -> {
            try (LegacyFixture f = new LegacyFixture()) {
                check(Migrate.needsMigration(f.files), "should need migration");
                final List<String> order = new ArrayList<>();
                Migrate.Mover recording = new Migrate.Mover() {
                    @Override public void move(File src, File dst) throws IOException {
                        order.add("move:" + src.getName());
                        // Verify pointer has not moved before stores/rw/lock.
                        if (!src.getName().equals(Systems.POINTER)) {
                            check(f.exists("guest/store.current"), "pointer moved too early");
                        }
                        Files.move(src.toPath(), dst.toPath());
                    }
                };
                Migrate.Result r = Migrate.run(f.files, recording, fakeUpgrader(order, true));
                equal(Migrate.Status.DONE, r.status);
                check(r.ok(), "ok");
                // Order: rw -> store-1 -> store-2 -> store.lock -> upgrade(store-2) -> store.current
                equal(Arrays.asList(
                        "move:rw", "move:store-1", "move:store-2", "move:store.lock",
                        "upgrade:" + AOSP34 + ":store-2", "move:store.current"), order);
                // Old guest/ and .migrating are gone.
                check(!f.exists("guest"), "legacy guest still exists");
                check(!f.exists("systems/.migrating"), "marker still exists");
                // Data intact and upgraded to format 3.
                equal("user-app-bytes\n", f.read("systems/" + AOSP34 + "/rw/data/app/demo.apk"));
                equal("blob2", f.read("systems/" + AOSP34 + "/store-2/blobs/ef/01"));
                equal("store-2", Systems.currentStore(f.files, AOSP34));
                equal(BUILD34, Systems.readLayoutBuildId(f.path("systems/" + AOSP34 + "/store-2")));
                // Re-running is idempotent NOT_NEEDED.
                check(!Migrate.needsMigration(f.files), "should not need migration again");
                equal(Migrate.Status.NOT_NEEDED, Migrate.run(f.files, fakeUpgrader(new ArrayList<>(), true)).status);
            }
        });

        test("Migrate interrupted at every move step leaves data intact and resumes idempotently", () -> {
            for (int failAt = 0; failAt < 5; failAt++) {
                final int stopAt = failAt;
                try (LegacyFixture f = new LegacyFixture()) {
                    final int[] count = {0};
                    Migrate.Mover failing = new Migrate.Mover() {
                        @Override public void move(File src, File dst) throws IOException {
                            if (count[0]++ == stopAt) throw new IOException("injected failure at " + src.getName());
                            Files.move(src.toPath(), dst.toPath());
                        }
                    };
                    Migrate.Result first = Migrate.run(f.files, failing, fakeUpgrader(new ArrayList<>(), true));
                    equal(Migrate.Status.FAILED, first.status);
                    check(!first.ok(), "expected failure at step " + stopAt);
                    // Marker remains; nothing deleted; pointer still at guest/store.current.
                    check(f.exists("systems/.migrating"), "marker missing after fail " + stopAt);
                    check(f.exists("guest/store.current"), "pointer lost at fail " + stopAt);
                    check(Migrate.needsMigration(f.files), "needsMigration after fail " + stopAt);

                    // Retry succeeds cleanly and preserves all user data.
                    List<String> retryLog = new ArrayList<>();
                    Migrate.Result second = Migrate.run(f.files, fakeUpgrader(retryLog, true));
                    equal(Migrate.Status.DONE, second.status);
                    check(!f.exists("guest"), "guest left after retry " + stopAt);
                    check(!f.exists("systems/.migrating"), "marker left after retry " + stopAt);
                    equal("user-app-bytes\n", f.read("systems/" + AOSP34 + "/rw/data/app/demo.apk"));
                    equal("store-2", Systems.currentStore(f.files, AOSP34));
                    equal(BUILD34, Systems.readLayoutBuildId(f.path("systems/" + AOSP34 + "/store-2")));
                }
            }
        });

        test("Migrate step 6 upgrade failure keeps format 2, preserves rw, returns DONE_NEED_REUNPACK", () -> {
            try (LegacyFixture f = new LegacyFixture()) {
                List<String> log = new ArrayList<>();
                Migrate.Result r = Migrate.run(f.files, fakeUpgrader(log, false));
                equal(Migrate.Status.DONE_NEED_REUNPACK, r.status);
                check(r.ok(), "should not block app");
                check(!f.exists("guest"), "guest removed");
                check(!f.exists("systems/.migrating"), "marker removed");
                equal("user-app-bytes\n", f.read("systems/" + AOSP34 + "/rw/data/app/demo.apk"));
                equal("store-2", Systems.currentStore(f.files, AOSP34));
                // Store remains format 2 (no layout.json), so Systems detects MISMATCH -> re-unpack.
                equal(null, Systems.readLayoutBuildId(f.path("systems/" + AOSP34 + "/store-2")));
                check(f.read("systems/" + AOSP34 + "/store-2/index.jsonl").startsWith("{\"format\":2,"), "kept format 2");
            }
        });

        test("Migrate refuses conflict when both legacy and target exist without deleting either", () -> {
            try (LegacyFixture f = new LegacyFixture()) {
                f.write("systems/" + AOSP34 + "/rw/data/existing", "keep-target\n");
                Migrate.Result r = Migrate.run(f.files, fakeUpgrader(new ArrayList<>(), true));
                equal(Migrate.Status.FAILED, r.status);
                equal("rw", r.failedStep);
                check(f.exists("systems/.migrating"), "marker kept");
                equal("user-app-bytes\n", f.read("guest/rw/data/app/demo.apk"));
                equal("keep-target\n", f.read("systems/" + AOSP34 + "/rw/data/existing"));
            }
        });

        test("Migrate refuses symlink guest root without touching target", () -> {
            File tmp = Files.createTempDirectory("migrate-sym-").toFile();
            File outside = Files.createTempDirectory("migrate-out-").toFile();
            try {
                Files.write(new File(outside, "keep").toPath(), "safe".getBytes(StandardCharsets.UTF_8));
                Files.createSymbolicLink(new File(tmp, "guest").toPath(), outside.toPath());
                check(Migrate.needsMigration(tmp), "symlink guest detected");
                Migrate.Result r = Migrate.run(tmp, fakeUpgrader(new ArrayList<>(), true));
                equal(Migrate.Status.FAILED, r.status);
                equal("preflight", r.failedStep);
                equal("safe", new String(Files.readAllBytes(new File(outside, "keep").toPath()), StandardCharsets.UTF_8));
            } finally {
                Files.deleteIfExists(new File(tmp, "guest").toPath());
                deleteTree(tmp);
                deleteTree(outside);
            }
        });

        test("Migrate consent license_id conversion preserves legacy acceptance", () -> {
            equal("android-sdk-license", Migrate.resolveConsentLicenseId(null, "aosp34-arm64-r04", 12345L));
            equal("custom-license", Migrate.resolveConsentLicenseId("custom-license", "aosp34-arm64-r04", 12345L));
            equal(null, Migrate.resolveConsentLicenseId(null, "aosp34-arm64-r04", 0L));
            equal(null, Migrate.resolveConsentLicenseId(null, null, 12345L));
        });
    }
}
