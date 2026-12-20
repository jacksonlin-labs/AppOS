package com.jacksonlin.labs.appos;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;

/**
 * M9-05 (docs/iterations/01-镜像库主界面/01-方案.md D5, §3.1 ①–⑧):
 * one-time, idempotent, non-destructive migration of legacy {@code files/guest/}
 * data into {@code files/systems/aosp34-arm64-r04/}.
 *
 * Order (01-方案 §3.1):
 *   ① Trigger if {@code files/guest/} contains {@code rw/}, {@code store.current}, or any
 *     {@code store-<n>}, OR if {@code files/systems/.migrating} exists.
 *   ② Write {@code files/systems/.migrating} marker.
 *   ③ Move {@code guest/rw} → {@code systems/aosp34-arm64-r04/rw}.
 *   ④ Move each {@code guest/store-<n>} (numeric order) → {@code systems/aosp34-arm64-r04/store-<n>}.
 *   ⑤ Move {@code guest/store.lock} → {@code systems/aosp34-arm64-r04/store.lock}.
 *   ⑥ Upgrade the moved format-2 store in place via {@code appos-unpack upgrade-layout
 *     --id aosp34-arm64-r04 --store <moved store dir>}. Failure here keeps format 2
 *     (and routes to "re-unpack needed") without deleting any data.
 *   ⑦ Move {@code guest/store.current} → {@code systems/aosp34-arm64-r04/store.current} LAST.
 *   ⑧ Remove {@code guest/tmpfs} / {@code guest/store.current.tmp}, remove empty {@code guest/},
 *     and delete {@code files/systems/.migrating}.
 *
 * Safety invariants:
 * - Every move is an atomic same-filesystem rename (no copy, no delete on failure).
 * - If a step was already completed before a crash (src absent, dst present), it is skipped.
 * - If both src and dst exist, migration stops immediately with FAILED without deleting either.
 * - Any failure before completion keeps {@code files/systems/.migrating} and leaves all data intact.
 * - Legacy {@code files/guest/} detection must be retained for at least two releases.
 */
final class Migrate {
    enum Status { NOT_NEEDED, DONE, DONE_NEED_REUNPACK, FAILED }

    interface Mover {
        void move(File src, File dst) throws IOException;
    }

    interface Upgrader {
        /** Upgrades {@code storeDir} for {@code id} in place to format 3; true on exit 0. */
        boolean upgrade(String id, File storeDir) throws IOException;
    }

    static final Mover DEFAULT_MOVER = new Mover() {
        @Override public void move(File src, File dst) throws IOException {
            Files.move(src.toPath(), dst.toPath());
        }
    };

    static final class Result {
        final Status status;
        final String failedStep;
        final String error;

        private Result(Status status, String failedStep, String error) {
            this.status = status;
            this.failedStep = failedStep;
            this.error = error;
        }

        boolean ok() { return status != Status.FAILED; }
    }

    private Migrate() {}

    /** ① Returns true when legacy {@code files/guest/} data or an interrupted marker is present. */
    static boolean needsMigration(File files) {
        if (files == null) return false;
        if (existsNoFollow(Systems.migratingMarker(files))) return true;
        File guest = Systems.legacyGuestDir(files);
        if (!existsNoFollow(guest)) return false;
        if (Files.isSymbolicLink(guest.toPath())) return true; // let run() reject explicitly
        if (!Systems.isRealDirectory(guest.toPath())) return false;
        if (existsNoFollow(new File(guest, Systems.RW))) return true;
        if (existsNoFollow(new File(guest, Systems.POINTER))) return true;
        return !Systems.listStores(guest).isEmpty();
    }

    static Result run(File files, Upgrader upgrader) {
        return run(files, DEFAULT_MOVER, upgrader);
    }

    static Result run(File files, Mover mover, Upgrader upgrader) {
        if (!needsMigration(files)) {
            return new Result(Status.NOT_NEEDED, null, null);
        }

        File guest = Systems.legacyGuestDir(files);
        File systems = Systems.systemsDir(files);
        File target = Systems.root(files, Systems.DEFAULT_ID);
        File marker = Systems.migratingMarker(files);

        // Refuse symlinks on critical roots before touching anything.
        if (Files.isSymbolicLink(guest.toPath())) {
            return fail("preflight", "guest is a symlink");
        }
        if (Files.isSymbolicLink(systems.toPath())) {
            return fail("preflight", "systems is a symlink");
        }
        if (Files.isSymbolicLink(target.toPath())) {
            return fail("preflight", "systems/" + Systems.DEFAULT_ID + " is a symlink");
        }
        if (Files.isSymbolicLink(marker.toPath())) {
            return fail("preflight", "systems/.migrating is a symlink");
        }

        // ② Create target directory and durable .migrating marker.
        try {
            if (!systems.exists() && !systems.mkdirs()) {
                return fail("marker", "cannot create " + systems.getName());
            }
            if (!Systems.isRealDirectory(systems.toPath())) {
                return fail("marker", "systems is not a directory");
            }
            if (!target.exists() && !target.mkdirs()) {
                return fail("marker", "cannot create systems/" + Systems.DEFAULT_ID);
            }
            if (!Systems.isRealDirectory(target.toPath())) {
                return fail("marker", "systems/" + Systems.DEFAULT_ID + " is not a directory");
            }
            if (!existsNoFollow(marker)) {
                writeMarker(marker);
            }
        } catch (IOException error) {
            return fail("marker", message(error));
        }

        // ③ Move guest/rw -> systems/aosp34-arm64-r04/rw.
        Result step = moveOne("rw", new File(guest, Systems.RW), new File(target, Systems.RW), mover);
        if (step != null) return step;

        // ④ Move each guest/store-<n> -> systems/aosp34-arm64-r04/store-<n>.
        List<File> stores = Systems.listStores(guest);
        for (File store : stores) {
            step = moveOne(store.getName(), store, new File(target, store.getName()), mover);
            if (step != null) return step;
        }

        // ⑤ Move guest/store.lock -> systems/aosp34-arm64-r04/store.lock.
        step = moveOne(Systems.LOCK, new File(guest, Systems.LOCK), new File(target, Systems.LOCK), mover);
        if (step != null) return step;

        // ⑥ Upgrade current store in place from format 2 to format 3 (idempotent).
        // Pointer is still at guest/store.current on a fresh run, or already at target/store.current
        // when resuming after step ⑦. Failure does NOT abort migration: store remains format 2 and
        // falls back to the existing "re-unpack needed" flow while preserving rw/.
        boolean upgradeFailed = false;
        String currentName = Systems.currentStore(guest);
        if (currentName == null) currentName = Systems.currentStore(target);
        if (currentName != null) {
            File movedStore = new File(target, currentName);
            if (Systems.isRealDirectory(movedStore.toPath())) {
                if (upgrader == null) {
                    upgradeFailed = true;
                } else {
                    try {
                        if (!upgrader.upgrade(Systems.DEFAULT_ID, movedStore)) {
                            upgradeFailed = true;
                        }
                    } catch (IOException error) {
                        upgradeFailed = true;
                    }
                }
            }
        }

        // ⑦ Move guest/store.current LAST.
        step = moveOne(Systems.POINTER, new File(guest, Systems.POINTER), new File(target, Systems.POINTER), mover);
        if (step != null) return step;

        // ⑧ Clean ephemeral guest/tmpfs and guest/store.current.tmp, remove empty guest/, delete marker.
        try {
            File tmpfs = new File(guest, Systems.TMPFS);
            if (existsNoFollow(tmpfs)) DataWipe.TREE.delete(tmpfs);
            File ptrTmp = new File(guest, Systems.POINTER_TMP);
            if (existsNoFollow(ptrTmp)) DataWipe.TREE.delete(ptrTmp);
            if (Systems.isRealDirectory(guest.toPath())) {
                String[] remaining = guest.list();
                if (remaining != null && remaining.length == 0) {
                    Files.deleteIfExists(guest.toPath());
                }
            }
            // Only remove .migrating once no migratable entries remain under guest/.
            if (hasMigratableEntries(guest)) {
                return fail("cleanup", "migratable entries still present in guest/");
            }
            Files.deleteIfExists(marker.toPath());
        } catch (IOException error) {
            return fail("cleanup", message(error));
        }

        return new Result(upgradeFailed ? Status.DONE_NEED_REUNPACK : Status.DONE, null, null);
    }

    /** Pure Java consent migration helper (D6): converts legacy descriptor_id to license_id. */
    static String resolveConsentLicenseId(String existingLicenseId, String legacyDescriptorId, long acceptedAtMs) {
        if (existingLicenseId != null && !existingLicenseId.isEmpty()) return existingLicenseId;
        if (acceptedAtMs > 0 && legacyDescriptorId != null && !legacyDescriptorId.isEmpty()) {
            return "android-sdk-license";
        }
        return null;
    }

    private static boolean hasMigratableEntries(File guest) {
        if (!Systems.isRealDirectory(guest.toPath())) return false;
        if (existsNoFollow(new File(guest, Systems.RW))) return true;
        if (existsNoFollow(new File(guest, Systems.POINTER))) return true;
        return !Systems.listStores(guest).isEmpty();
    }

    private static Result moveOne(String step, File src, File dst, Mover mover) {
        boolean srcExists = existsNoFollow(src);
        boolean dstExists = existsNoFollow(dst);
        if (!srcExists) {
            return null; // absent or already moved in an earlier attempt (idempotent)
        }
        if (Files.isSymbolicLink(src.toPath()) || Files.isSymbolicLink(dst.toPath())) {
            return fail(step, "refusing symlink at " + step);
        }
        if (dstExists) {
            return fail(step, "both legacy and target exist: " + step);
        }
        try {
            mover.move(src, dst);
        } catch (IOException error) {
            return fail(step, message(error));
        }
        return null;
    }

    private static void writeMarker(File marker) throws IOException {
        File tmp = new File(marker.getParentFile(), marker.getName() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(("appos-migrate-1\nstarted=" + System.currentTimeMillis() + "\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        }
        Files.move(tmp.toPath(), marker.toPath());
    }

    private static boolean existsNoFollow(File path) {
        return Files.exists(path.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    private static Result fail(String step, String error) {
        return new Result(Status.FAILED, step, error == null ? step : error);
    }

    private static String message(IOException error) {
        String msg = error.getMessage();
        return (msg == null || msg.isEmpty()) ? error.getClass().getSimpleName() : msg;
    }
}
