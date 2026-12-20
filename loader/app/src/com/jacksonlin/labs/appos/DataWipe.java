package com.jacksonlin.labs.appos;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * M5-14 / M9-05 data actions (docs/12 §14.9, §7.5; docs/iterations/01-镜像库主界面/01-方案.md D4, D13):
 * Pure Java; callers must stop the guest and image jobs before deleting.
 *
 * - RESET_GUEST (per id): deletes only {@code systems/<id>/rw}.
 * - DELETE_IMAGE (per id): removes pointers first, then numbered stores (ascending),
 *   {@code rw}, {@code systems/<id>}, and {@code image/<id>.zip*} (zip, partial, state),
 *   never touching other versions or legacy {@code guest/}.
 * - CLEAR_ALL: safely clears every version under {@code systems/} (and {@code .migrating}),
 *   legacy {@code guest/} (legacy {@code guest/store} before pointers), {@code image},
 *   {@code selfcheck.json}, {@code instance.log}, and {@code diag}.
 *
 * A failed deletion stops the sequence; retrying also cleans up interrupted work.
 */
final class DataWipe {
    enum Action { RESET_GUEST, DELETE_IMAGE, CLEAR_ALL }

    interface Deleter { void delete(File path) throws IOException; }

    static final Deleter TREE = new Deleter() {
        @Override public void delete(File path) throws IOException {
            if (!exists(path)) return;
            if (!Files.isSymbolicLink(path.toPath()) && path.isDirectory()) {
                path.setReadable(true, true);
                path.setWritable(true, true);
                path.setExecutable(true, true);
                File[] children = path.listFiles();
                if (children == null) {
                    if (!exists(path)) return;
                    throw new IOException("Cannot list " + path);
                }
                for (File child : children) delete(child);
            }
            try {
                Files.deleteIfExists(path.toPath());
            } catch (IOException error) {
                throw new IOException("Cannot delete " + path + ": " + error.getMessage(), error);
            }
        }
    };

    static List<File> plan(File files, Action action) {
        return plan(files, action, Systems.DEFAULT_ID);
    }

    static List<File> plan(File files, Action action, String id) {
        List<File> paths = new ArrayList<>();
        if (action == Action.RESET_GUEST) {
            Systems.validateId(id);
            paths.add(Systems.rw(files, id));
            return paths;
        }
        if (action == Action.DELETE_IMAGE) {
            Systems.validateId(id);
            appendSystemDelete(paths, Systems.root(files, id));
            paths.add(Systems.zipPartStateTmp(files, id));
            paths.add(Systems.zipPartState(files, id));
            paths.add(Systems.zipPart(files, id));
            paths.add(Systems.zip(files, id));
            return paths;
        }
        // CLEAR_ALL: all per-version directories under systems/, legacy guest/, image/, app files.
        for (String sid : Systems.diskIds(files)) {
            appendSystemDelete(paths, Systems.root(files, sid));
        }
        paths.add(Systems.migratingMarker(files));
        paths.add(Systems.systemsDir(files));

        // Legacy files/guest/ cleanup (retain recognition per M9-05 hard constraint).
        File legacyGuest = Systems.legacyGuestDir(files);
        paths.add(new File(legacyGuest, "store"));
        paths.add(new File(legacyGuest, Systems.POINTER_TMP));
        paths.add(new File(legacyGuest, Systems.POINTER));
        paths.addAll(Systems.listStores(legacyGuest));
        paths.add(new File(legacyGuest, Systems.RW));
        paths.add(legacyGuest);

        paths.add(Systems.imageDir(files));
        paths.add(new File(files, "selfcheck.json"));
        paths.add(new File(files, "instance.log"));
        paths.add(new File(files, "diag"));
        return paths;
    }

    private static void appendSystemDelete(List<File> paths, File sysRoot) {
        paths.add(new File(sysRoot, Systems.POINTER_TMP));
        paths.add(new File(sysRoot, Systems.POINTER));
        paths.addAll(Systems.listStores(sysRoot));
        paths.add(new File(sysRoot, Systems.RW));
        paths.add(sysRoot);
    }

    static final class Result {
        final List<String> deleted;
        final String failed;
        final String error;

        private Result(List<String> deleted, String failed, String error) {
            this.deleted = Collections.unmodifiableList(new ArrayList<>(deleted));
            this.failed = failed;
            this.error = error;
        }

        boolean ok() { return failed == null; }
    }

    static Result run(File files, Action action) {
        return run(files, action, Systems.DEFAULT_ID, TREE);
    }

    static Result run(File files, Action action, String id) {
        return run(files, action, id, TREE);
    }

    static Result run(File files, Action action, Deleter deleter) {
        return run(files, action, Systems.DEFAULT_ID, deleter);
    }

    static Result run(File files, Action action, String id, Deleter deleter) {
        List<String> deleted = new ArrayList<>();
        for (File path : plan(files, action, id)) {
            boolean existed = exists(path);
            try {
                deleter.delete(path);
            } catch (IOException error) {
                return new Result(deleted, relative(files, path), error.getMessage());
            }
            if (existed && !exists(path)) deleted.add(relative(files, path));
        }
        return new Result(deleted, null, null);
    }

    private static boolean exists(File path) {
        return Files.exists(path.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    static String relative(File files, File path) {
        return files.toPath().relativize(path.toPath()).toString().replace(File.separatorChar, '/');
    }
}
