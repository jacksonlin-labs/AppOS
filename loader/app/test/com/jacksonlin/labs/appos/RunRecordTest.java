package com.jacksonlin.labs.appos;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class RunRecordTest {
    private static final String ID34 = Systems.DEFAULT_ID;
    private static final String ID35 = "aosp35-arm64-r02";

    static void run() {
        test("RunRecord JSON round-trip covers all five reasons and normal outcomes", () -> {
            RunRecord[] samples = new RunRecord[] {
                    RunRecord.forUnpackUnsupported(ID35, 79, 1735689600000L, "0.2.0 (2)"),
                    new RunRecord(1, ID34, BootStages.Outcome.FAILED, BootStages.Stage.LOADING_IMAGE,
                            BootStages.Reason.STORE_MISMATCH, 126, 1735689600100L, 40L, 0, "0.2.0 (2)"),
                    new RunRecord(1, ID35, BootStages.Outcome.FAILED, BootStages.Stage.STARTING_INIT,
                            BootStages.Reason.EXITED_EARLY, 2, 1735689600200L, 450L, 0, "0.2.0 (2)"),
                    new RunRecord(1, ID35, BootStages.Outcome.FAILED, BootStages.Stage.STARTING_SERVICES,
                            BootStages.Reason.STALLED, null, 1735689600300L, 305_000L, 1, "0.2.0 (2)"),
                    new RunRecord(1, ID35, BootStages.Outcome.FAILED, BootStages.Stage.STARTING_SERVICES,
                            BootStages.Reason.CRASHED, 9, 1735689600400L, 270_000L, 54, "0.2.0 (2)"),
                    new RunRecord(1, ID34, BootStages.Outcome.COMPLETED, BootStages.Stage.BOOT_COMPLETED,
                            null, null, 1735689600500L, 24_017L, 0, "0.2.0 (2)"),
                    new RunRecord(1, ID34, BootStages.Outcome.USER_SHUTDOWN, BootStages.Stage.BOOT_COMPLETED,
                            null, 0, 1735689600600L, 95_000L, 0, "0.2.0 (2)")
            };
            for (RunRecord rec : samples) {
                byte[] encoded = rec.toJsonBytes();
                check(encoded[encoded.length - 1] == '\n', "encoded record must end with newline");
                RunRecord parsed = RunRecord.parse(encoded);
                equal(rec, parsed);
            }
        });

        test("RunRecord writes atomically, reads back, and clears stale unpack_unsupported", () -> {
            Path root = Files.createTempDirectory(new File("loader/out").toPath(), "runrecord-");
            try {
                File files = root.resolve("files").toFile();
                Files.createDirectories(files.toPath());
                equal(null, RunRecord.read(files, ID35));

                RunRecord r1 = RunRecord.forUnpackUnsupported(ID35, 79, 1735689600000L, "0.2.0 (2)");
                RunRecord.write(files, r1);
                check(!new File(Systems.root(files, ID35), RunRecord.TMP_FILENAME).exists(),
                        "temp file must not remain after atomic write");
                equal(r1, RunRecord.read(files, ID35));

                RunRecord.deleteIfUnpackUnsupported(files, ID35);
                equal(null, RunRecord.read(files, ID35));

                // Completed record must NOT be deleted by deleteIfUnpackUnsupported.
                RunRecord r2 = new RunRecord(1, ID34, BootStages.Outcome.COMPLETED, BootStages.Stage.BOOT_COMPLETED,
                        null, null, 1735689601000L, 22_000L, 0, "0.2.0 (2)");
                RunRecord.write(files, r2);
                RunRecord.deleteIfUnpackUnsupported(files, ID34);
                equal(r2, RunRecord.read(files, ID34));

                // Overwriting replaces atomically.
                RunRecord r3 = new RunRecord(1, ID34, BootStages.Outcome.USER_SHUTDOWN, BootStages.Stage.BOOT_COMPLETED,
                        null, 0, 1735689605000L, 60_000L, 0, "0.2.0 (2)");
                RunRecord.write(files, r3);
                equal(r3, RunRecord.read(files, ID34));
            } finally {
                remove(root);
            }
        });

        test("RunRecord rejects symlinks, bad ids, and malformed JSON", () -> {
            Path root = Files.createTempDirectory(new File("loader/out").toPath(), "runrecord-sec-");
            try {
                File files = root.resolve("files").toFile();
                Path outside = root.resolve("outside");
                Files.createDirectories(files.toPath());
                Files.createDirectories(outside);
                Files.write(outside.resolve("target.json"),
                        RunRecord.forUnpackUnsupported(ID34, 79, 1000L, "0.2.0").toJsonBytes());

                // Leaf symlink rejected on read and write.
                Files.createDirectories(Systems.root(files, ID34).toPath());
                Path linkFile = RunRecord.file(files, ID34).toPath();
                Files.createSymbolicLink(linkFile, outside.resolve("target.json"));
                equal(null, RunRecord.read(files, ID34));
                throwsType(IOException.class, () -> RunRecord.write(files,
                        RunRecord.forUnpackUnsupported(ID34, 79, 2000L, "0.2.0")));

                // Directory symlink at systems/<id> rejected on read and write.
                Path id35Link = Systems.root(files, ID35).toPath();
                Files.createSymbolicLink(id35Link, outside);
                equal(null, RunRecord.read(files, ID35));
                throwsType(IOException.class, () -> RunRecord.write(files,
                        RunRecord.forUnpackUnsupported(ID35, 79, 2000L, "0.2.0")));

                // Invalid image id rejected.
                throwsType(IllegalArgumentException.class, () ->
                        RunRecord.forUnpackUnsupported("../escape", 79, 1000L, "0.2.0"));
                equal(null, RunRecord.read(files, "../escape"));

                // Malformed JSON payloads rejected.
                throwsType(IOException.class, () -> RunRecord.parse(new byte[0]));
                throwsType(IOException.class, () -> RunRecord.parse("not json".getBytes(StandardCharsets.UTF_8)));
                throwsType(IOException.class, () -> RunRecord.parse("[]".getBytes(StandardCharsets.UTF_8)));
                throwsType(IOException.class, () -> RunRecord.parse(
                        "{\"version\":99,\"image_id\":\"aosp34-arm64-r04\",\"outcome\":\"completed\",\"stage\":\"boot_completed\",\"timestamp_ms\":1,\"app_version\":\"0.2.0\"}"
                                .getBytes(StandardCharsets.UTF_8)));
                throwsType(IOException.class, () -> RunRecord.parse(
                        "{\"version\":1,\"image_id\":\"aosp34-arm64-r04\",\"outcome\":\"failed\",\"stage\":\"boot_completed\",\"reason\":\"bogus\",\"timestamp_ms\":1,\"app_version\":\"0.2.0\"}"
                                .getBytes(StandardCharsets.UTF_8)));
                byte[] oversized = new byte[RunRecord.MAX_BYTES + 1];
                Arrays.fill(oversized, (byte) ' ');
                throwsType(IOException.class, () -> RunRecord.parse(oversized));

                // Control characters in appVersion are sanitized.
                RunRecord clean = RunRecord.forUnpackUnsupported(ID34, 79, 1000L, "0.2.0\n\r\t(2)");
                equal("0.2.0(2)", clean.appVersion);
            } finally {
                remove(root);
            }
        });
    }

    private static void remove(Path path) throws Exception {
        if (!Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return;
        if (!Files.isSymbolicLink(path) && Files.isDirectory(path)) {
            try (java.nio.file.DirectoryStream<Path> ds = Files.newDirectoryStream(path)) {
                for (Path child : ds) remove(child);
            }
        }
        Files.deleteIfExists(path);
    }
}
