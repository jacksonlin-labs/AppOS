package com.jacksonlin.labs.appos;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class DataWipeTest {
    private static final String ID34 = Systems.DEFAULT_ID;
    private static final String ID35 = "aosp35-arm64-r02";
    private static final String P34 = "systems/" + ID34;
    private static final String P35 = "systems/" + ID35;

    private static final List<String> DELETE_34 = Arrays.asList(
            P34 + "/store.current.tmp",
            P34 + "/store.current",
            P34 + "/store-1",
            P34 + "/store-2",
            P34 + "/rw",
            P34,
            "image/" + ID34 + ".zip.part.state.tmp",
            "image/" + ID34 + ".zip.part.state",
            "image/" + ID34 + ".zip.part",
            "image/" + ID34 + ".zip"
    );

    private static final List<String> ALL = Arrays.asList(
            P34 + "/store.current.tmp", P34 + "/store.current", P34 + "/store-1", P34 + "/store-2", P34 + "/rw", P34,
            P35 + "/store.current.tmp", P35 + "/store.current", P35 + "/store-1", P35 + "/rw", P35,
            "systems/.migrating", "systems",
            "guest/store", "guest/store.current.tmp", "guest/store.current", "guest/store-1", "guest/rw", "guest",
            "image", "selfcheck.json", "instance.log", "diag"
    );

    private static final class Fixture implements AutoCloseable {
        final File root;
        final File files;
        final File outside;

        Fixture() throws Exception {
            root = Files.createTempDirectory("datawipe-files-").toFile();
            files = new File(root, "files");
            outside = Files.createTempDirectory("datawipe-outside-").toFile();
            try {
                write(new File(outside, "keep"), "outside\n");
                // Version 34 (default)
                for (String store : Arrays.asList("store-2", "store-1")) {
                    write(path(P34 + "/" + store + "/index.jsonl"), store + " index\n");
                    write(path(P34 + "/" + store + "/blobs/ab/blob"), store + " blob\n");
                }
                write(path(P34 + "/store.current"), "store-2\n");
                write(path(P34 + "/store.current.tmp"), "store-1\n");
                for (String name : Arrays.asList(
                        P34 + "/store.lock", P34 + "/tmpfs/1/a",
                        P34 + "/rw/data/app/x.apk", P34 + "/rw/metadata/m", P34 + "/rw/vdc-encrypted",
                        "image/" + ID34 + ".zip.part.state.tmp", "image/" + ID34 + ".zip.part.state",
                        "image/" + ID34 + ".zip.part", "image/" + ID34 + ".zip"))
                    write(path(name), name + "\n");
                Files.createSymbolicLink(path(P34 + "/rw/link").toPath(), outside.toPath());
                Files.setPosixFilePermissions(path(P34 + "/rw/data").toPath(),
                        Collections.<PosixFilePermission>emptySet());

                // Version 35 (sibling version; must stay untouched by 34's RESET/DELETE)
                write(path(P35 + "/store-1/index.jsonl"), "35 index\n");
                write(path(P35 + "/store.current"), "store-1\n");
                write(path(P35 + "/store.current.tmp"), "store-1\n");
                write(path(P35 + "/rw/data/keep35"), "35 data\n");
                write(path("image/" + ID35 + ".zip"), "35 zip\n");
                write(path("image/" + ID35 + ".zip.part"), "35 part\n");

                // Legacy guest/ & marker & app files
                write(path("systems/.migrating"), "m\n");
                write(path("guest/store-1/index.jsonl"), "legacy\n");
                write(path("guest/store.current"), "store-1\n");
                write(path("guest/store.current.tmp"), "store-1\n");
                Files.createSymbolicLink(path("guest/store").toPath(), new File("store-1").toPath());
                write(path("guest/rw/data/old"), "old\n");
                for (String name : Arrays.asList("image/tmp/m",
                        "selfcheck.json", "instance.log", "diag/d", "release-smoke/boot.json", "results.jsonl"))
                    write(path(name), name + "\n");
            } catch (Exception error) {
                close();
                throw error;
            }
        }

        File path(String name) { return new File(files, name); }

        void outsideIntact() throws Exception {
            equal("outside\n", read(new File(outside, "keep")));
        }

        @Override public void close() throws Exception {
            restoreAndUnlink(root);
            deleteTree(root);
            deleteTree(outside);
        }
    }

    static void run() {
        for (final DataWipe.Action action : DataWipe.Action.values()) {
            test("DataWipe " + action + " plan order", () -> {
                try (Fixture f = new Fixture()) {
                    equal(expected(action), names(f.files, DataWipe.plan(f.files, action, ID34)));
                }
            });
        }

        test("DataWipe RESET_GUEST per id deletes only that version's rw", () -> {
            try (Fixture f = new Fixture()) {
                DataWipe.Result result = DataWipe.run(f.files, DataWipe.Action.RESET_GUEST, ID34);
                success(result);
                equal(Collections.singletonList(P34 + "/rw"), result.deleted);
                check(!exists(f.path(P34 + "/rw")), "34 rw remains");
                for (String keep : Arrays.asList(
                        P34 + "/store-1", P34 + "/store-2", P34 + "/store.current",
                        "image/" + ID34 + ".zip", P35 + "/rw/data/keep35", P35 + "/store-1",
                        "guest/rw/data/old", "selfcheck.json", "release-smoke/boot.json", "results.jsonl"))
                    check(exists(f.path(keep)), keep + " removed");
                f.outsideIntact();
            }
        });

        test("DataWipe DELETE_IMAGE per id removes entire version dir and its zip/part only", () -> {
            try (Fixture f = new Fixture()) {
                DataWipe.Result result = DataWipe.run(f.files, DataWipe.Action.DELETE_IMAGE, ID34);
                success(result);
                equal(DELETE_34, result.deleted);
                for (String gone : DELETE_34) check(!exists(f.path(gone)), gone + " remains");
                // Sibling version 35, legacy guest, shared image/tmp, and app files are untouched.
                for (String keep : Arrays.asList(
                        P35 + "/store-1/index.jsonl", P35 + "/store.current", P35 + "/rw/data/keep35",
                        "image/" + ID35 + ".zip", "image/" + ID35 + ".zip.part",
                        "guest/store-1/index.jsonl", "guest/rw/data/old",
                        "selfcheck.json", "instance.log", "diag/d", "release-smoke/boot.json", "results.jsonl"))
                    check(exists(f.path(keep)), keep + " removed");
                f.outsideIntact();
            }
        });

        test("DataWipe CLEAR_ALL clears systems, legacy guest, image, and app files while keeping unrelated files", () -> {
            try (Fixture f = new Fixture()) {
                DataWipe.Result result = DataWipe.run(f.files, DataWipe.Action.CLEAR_ALL);
                success(result);
                equal(ALL, result.deleted);
                List<String> remaining = new ArrayList<>(Arrays.asList(f.files.list()));
                Collections.sort(remaining);
                equal(Arrays.asList("release-smoke", "results.jsonl"), remaining);
                equal("release-smoke/boot.json\n", read(f.path("release-smoke/boot.json")));
                equal("results.jsonl\n", read(f.path("results.jsonl")));
                f.outsideIntact();
            }
        });

        test("DataWipe TREE unlinks dangling links and leaves link target mode unchanged", () -> {
            try (Fixture f = new Fixture()) {
                File dangling = f.path("dangling");
                Files.createSymbolicLink(dangling.toPath(), f.path("missing").toPath());
                check(!dangling.exists() && exists(dangling), "fixture link must dangle");
                DataWipe.TREE.delete(dangling);
                check(!exists(dangling), "dangling link remains");
                Files.setPosixFilePermissions(f.outside.toPath(),
                        Collections.<PosixFilePermission>emptySet());
                try {
                    DataWipe.TREE.delete(f.path(P34 + "/rw/link"));
                    equal(Collections.emptySet(), Files.getPosixFilePermissions(f.outside.toPath()));
                } finally { restore(f.outside); }
                f.outsideIntact();
            }
        });

        for (final DataWipe.Action action : DataWipe.Action.values()) {
            test("DataWipe " + action + " is idempotent and accepts missing root", () -> {
                try (Fixture f = new Fixture()) {
                    success(DataWipe.run(f.files, action, ID34));
                    DataWipe.Result again = DataWipe.run(f.files, action, ID34);
                    success(again);
                    equal(Collections.emptyList(), again.deleted);
                    File missing = new File(f.root, "missing");
                    DataWipe.Result empty = DataWipe.run(missing, action, ID34);
                    success(empty);
                    equal(Collections.emptyList(), empty.deleted);
                    check(!exists(missing), "missing root created");
                    f.outsideIntact();
                }
            });
        }

        for (final DataWipe.Action action : Arrays.asList(DataWipe.Action.DELETE_IMAGE, DataWipe.Action.CLEAR_ALL)) {
            for (int k = 0; k < expected(action).size(); k++) {
                final int failAt = k;
                test("DataWipe " + action + " stops and retries failure at " + expected(action).get(k), () -> {
                    try (Fixture f = new Fixture(); Fixture reference = new Fixture()) {
                        List<File> plan = DataWipe.plan(f.files, action, ID34);
                        List<String> called = new ArrayList<>();
                        DataWipe.Result result = DataWipe.run(f.files, action, ID34, path -> {
                            String name = names(f.files, Collections.singletonList(path)).get(0);
                            called.add(name);
                            if (called.size() - 1 == failAt) throw new IOException("injected " + name);
                            DataWipe.TREE.delete(path);
                        });
                        check(!result.ok(), "injected failure accepted");
                        String failed = expected(action).get(failAt);
                        equal(failed, result.failed);
                        equal("injected " + failed, result.error);
                        equal(expected(action).subList(0, failAt), result.deleted);
                        equal(expected(action).subList(0, failAt + 1), called);
                        for (int i = failAt; i < plan.size(); i++)
                            check(exists(plan.get(i)), "later path removed: " + plan.get(i));
                        if (exists(f.path(P34 + "/store.current"))) {
                            equal("store-2\n", read(f.path(P34 + "/store.current")));
                            check(Files.isDirectory(f.path(P34 + "/store-2").toPath()), "store-2 intact");
                        }
                        f.outsideIntact();
                        success(DataWipe.run(f.files, action, ID34));
                        success(DataWipe.run(reference.files, action, ID34));
                        restore(f.files); restore(reference.files);
                        equal(snapshot(reference.files), snapshot(f.files));
                        f.outsideIntact(); reference.outsideIntact();
                    }
                });
            }
        }

        test("DataWipe per-version RESET_GUEST and DELETE_IMAGE isolate other installed versions", () -> {
            try (Fixture f = new Fixture()) {
                // Resetting ID35 deletes only ID35's rw, leaving ID34 store + rw + zip and ID35 store intact.
                success(DataWipe.run(f.files, DataWipe.Action.RESET_GUEST, ID35));
                check(!exists(f.path(P35 + "/rw")), "ID35 rw removed");
                check(exists(f.path(P35 + "/store-1/index.jsonl")), "ID35 store kept");
                check(exists(f.path(P34 + "/rw/metadata/m")), "ID34 rw intact");
                check(exists(f.path(P34 + "/store-2/index.jsonl")), "ID34 store intact");
                check(exists(f.path("image/" + ID34 + ".zip")), "ID34 zip intact");
                // Deleting ID35 removes systems/<ID35> and image/<ID35>.zip*, leaving ID34 untouched.
                success(DataWipe.run(f.files, DataWipe.Action.DELETE_IMAGE, ID35));
                check(!exists(f.path(P35)), "ID35 root removed");
                check(!exists(f.path("image/" + ID35 + ".zip")), "ID35 zip removed");
                check(exists(f.path(P34 + "/store.current")), "ID34 pointer intact");
                check(exists(f.path(P34 + "/rw/metadata/m")), "ID34 rw intact after deleting ID35");
                check(exists(f.path("image/" + ID34 + ".zip")), "ID34 zip intact after deleting ID35");
                f.outsideIntact();
            }
        });

        test("DataWipe DELETE_IMAGE cleans leftover zip/part when no store was installed", () -> {
            try (Fixture f = new Fixture()) {
                // Remove systems/<ID35> so only image/<ID35>.zip* remain (cancelled unpack scenario).
                DataWipe.TREE.delete(f.path(P35));
                check(!exists(f.path(P35)), "ID35 has no store");
                check(exists(f.path("image/" + ID35 + ".zip")), "ID35 leftover zip present");
                success(DataWipe.run(f.files, DataWipe.Action.DELETE_IMAGE, ID35));
                check(!exists(f.path("image/" + ID35 + ".zip")), "ID35 leftover zip deleted");
                check(!exists(f.path("image/" + ID35 + ".zip.part")), "ID35 leftover part deleted");
                check(exists(f.path(P34 + "/store.current")), "ID34 intact");
                check(exists(f.path("image/" + ID34 + ".zip")), "ID34 zip intact");
                f.outsideIntact();
            }
        });
    }

    private static List<String> expected(DataWipe.Action action) {
        if (action == DataWipe.Action.RESET_GUEST) return Collections.singletonList(P34 + "/rw");
        return action == DataWipe.Action.DELETE_IMAGE ? DELETE_34 : ALL;
    }

    private static void success(DataWipe.Result result) {
        check(result.ok(), "failed at " + result.failed + ": " + result.error);
        equal(null, result.failed); equal(null, result.error);
    }

    private static List<String> names(File root, List<File> paths) {
        List<String> names = new ArrayList<>();
        for (File path : paths)
            names.add(root.toPath().relativize(path.toPath()).toString().replace(File.separatorChar, '/'));
        return names;
    }

    private static boolean exists(File file) {
        return Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    private static void write(File file, String text) throws IOException {
        Files.createDirectories(file.getParentFile().toPath());
        Files.write(file.toPath(), text.getBytes(StandardCharsets.UTF_8));
    }

    private static String read(File file) throws IOException {
        return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
    }

    private static void restore(File file) throws Exception {
        if (Files.isSymbolicLink(file.toPath()) || !file.isDirectory()) return;
        check(file.setReadable(true, true), "restore read " + file);
        check(file.setWritable(true, true), "restore write " + file);
        check(file.setExecutable(true, true), "restore execute " + file);
        File[] children = file.listFiles();
        check(children != null, "cannot list " + file);
        for (File child : children) restore(child);
    }

    private static void restoreAndUnlink(File file) throws Exception {
        if (Files.isSymbolicLink(file.toPath())) { Files.deleteIfExists(file.toPath()); return; }
        restore(file);
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            check(children != null, "cannot list " + file);
            for (File child : children) restoreAndUnlink(child);
        }
    }

    private static List<String> snapshot(File root) throws Exception {
        List<String> entries = new ArrayList<>();
        snapshot(root, root, entries);
        Collections.sort(entries);
        return entries;
    }

    private static void snapshot(File root, File file, List<String> entries) throws Exception {
        String name = names(root, Collections.singletonList(file)).get(0);
        if (Files.isSymbolicLink(file.toPath())) entries.add("link " + name);
        else if (file.isDirectory()) {
            entries.add("dir " + name);
            File[] children = file.listFiles();
            check(children != null, "cannot list " + file);
            for (File child : children) snapshot(root, child, entries);
        } else entries.add("file " + name + " " + read(file));
    }
}
