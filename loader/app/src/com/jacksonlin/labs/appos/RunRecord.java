package com.jacksonlin.labs.appos;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * M9-07 (01-方案 D10): structured per-version run record persisted at
 * {@code files/systems/<id>/last-run.json} and included in {@link DiagBundle}.
 *
 * <p>Pure Java using {@link Ctl.Json} so it runs under {@code jvmtest.sh}. Reads and writes
 * reject symlinks on every path component below {@code filesDir} and replace the file
 * atomically via a synced sibling temp file.
 */
final class RunRecord {
    static final String FILENAME = "last-run.json";
    static final String TMP_FILENAME = "last-run.json.tmp";
    static final int SCHEMA_VERSION = 1;
    static final int MAX_BYTES = 64 * 1024;
    static final int MAX_APP_VERSION_CHARS = 128;

    final int version;
    final String imageId;
    final BootStages.Outcome outcome;
    final BootStages.Stage stage;
    final BootStages.Reason reason;
    final Integer exitCode;
    final long timestampMs;
    final long elapsedMs;
    final int zygoteRestarts;
    final String appVersion;

    RunRecord(int version, String imageId, BootStages.Outcome outcome, BootStages.Stage stage,
            BootStages.Reason reason, Integer exitCode, long timestampMs, long elapsedMs,
            int zygoteRestarts, String appVersion) {
        if (version != SCHEMA_VERSION) throw new IllegalArgumentException("unsupported version: " + version);
        this.version = version;
        this.imageId = Systems.validateId(imageId);
        this.outcome = Objects.requireNonNull(outcome, "outcome");
        this.stage = Objects.requireNonNull(stage, "stage");
        this.reason = reason;
        this.exitCode = exitCode;
        this.timestampMs = Math.max(0L, timestampMs);
        this.elapsedMs = Math.max(0L, elapsedMs);
        this.zygoteRestarts = Math.max(0, zygoteRestarts);
        this.appVersion = sanitizeAppVersion(appVersion);
    }

    /** Creates a record for an unpacker exit-79 unsupported-layout refusal (01-方案 D10). */
    static RunRecord forUnpackUnsupported(String imageId, int exitCode, long timestampMs, String appVersion) {
        return new RunRecord(SCHEMA_VERSION, imageId, BootStages.Outcome.FAILED, BootStages.Stage.NONE,
                BootStages.Reason.UNPACK_UNSUPPORTED, Integer.valueOf(exitCode), timestampMs, 0L, 0, appVersion);
    }

    /** Reconstructs an immutable {@link BootStages.Snapshot} for restoring the run-error UI after process death. */
    BootStages.Snapshot toSnapshot() {
        boolean booted = stage == BootStages.Stage.BOOT_COMPLETED;
        boolean stalled = reason == BootStages.Reason.STALLED;
        boolean started = elapsedMs > 0L || stage != BootStages.Stage.NONE;
        boolean ctlAttached = stage.number >= BootStages.Stage.LOADING_IMAGE.number;
        return new BootStages.Snapshot(0L, stage, started, ctlAttached, booted, stalled, true,
                outcome, reason, exitCode, 0L, 0L, elapsedMs, zygoteRestarts);
    }

    /** Per-version path: {@code files/systems/<id>/last-run.json}. */
    static File file(File files, String imageId) {
        return new File(Systems.root(files, imageId), FILENAME);
    }

    /** Encodes this record as a single compact UTF-8 JSON line terminated by {@code '\n'}. */
    byte[] toJsonBytes() {
        LinkedHashMap<String, Object> obj = new LinkedHashMap<>();
        obj.put("version", Integer.valueOf(version));
        obj.put("image_id", imageId);
        obj.put("outcome", outcome.id);
        obj.put("stage", stage.id);
        obj.put("stage_number", Integer.valueOf(stage.number));
        obj.put("reason", reason == null ? Ctl.Json.NULL : reason.code);
        obj.put("exit_code", exitCode == null ? Ctl.Json.NULL : exitCode);
        obj.put("timestamp_ms", Long.valueOf(timestampMs));
        obj.put("elapsed_ms", Long.valueOf(elapsedMs));
        obj.put("zygote_restarts", Integer.valueOf(zygoteRestarts));
        obj.put("app_version", appVersion);
        byte[] json = Ctl.Json.encode(obj);
        byte[] out = new byte[json.length + 1];
        System.arraycopy(json, 0, out, 0, json.length);
        out[json.length] = '\n';
        return out;
    }

    /** Parses a JSON payload produced by {@link #toJsonBytes()}. */
    @SuppressWarnings("unchecked")
    static RunRecord parse(byte[] raw) throws IOException {
        if (raw == null || raw.length == 0) throw new IOException("empty last-run.json");
        if (raw.length > MAX_BYTES) throw new IOException("last-run.json exceeds " + MAX_BYTES + " bytes");
        int start = 0;
        int end = raw.length;
        // Ctl.Json skips spaces/tabs only; strip leading/trailing line breaks before parsing.
        while (start < end && (raw[start] == '\n' || raw[start] == '\r')) start++;
        while (end > start && (raw[end - 1] == '\n' || raw[end - 1] == '\r')) end--;
        if (start >= end) throw new IOException("blank last-run.json");
        Object parsed;
        try {
            parsed = Ctl.Json.parse(raw, start, end - start);
        } catch (Ctl.FrameException error) {
            throw new IOException("invalid last-run.json: " + error.getMessage(), error);
        }
        if (!(parsed instanceof Map)) throw new IOException("last-run.json root must be an object");
        Map<String, Object> obj = (Map<String, Object>) parsed;
        long ver = requireLong(obj, "version");
        if (ver != SCHEMA_VERSION) throw new IOException("unsupported last-run.json version " + ver);
        String id = requireString(obj, "image_id");
        if (!Systems.isValidId(id)) throw new IOException("invalid image_id");
        BootStages.Outcome outcome = BootStages.Outcome.fromId(requireString(obj, "outcome"));
        if (outcome == null) throw new IOException("invalid outcome");
        BootStages.Stage stage = BootStages.Stage.fromId(requireString(obj, "stage"));
        if (stage == null) throw new IOException("invalid stage");
        Object stageNumObj = obj.get("stage_number");
        if (stageNumObj != null && stageNumObj != Ctl.Json.NULL) {
            if (!(stageNumObj instanceof Long) || ((Long) stageNumObj).intValue() != stage.number) {
                throw new IOException("stage_number mismatch");
            }
        }
        BootStages.Reason reason = null;
        Object reasonObj = obj.get("reason");
        if (reasonObj != null && reasonObj != Ctl.Json.NULL) {
            if (!(reasonObj instanceof String)) throw new IOException("reason must be string or null");
            reason = BootStages.Reason.fromCode((String) reasonObj);
            if (reason == null) throw new IOException("unknown reason");
        }
        Integer exitCode = null;
        Object exitObj = obj.get("exit_code");
        if (exitObj != null && exitObj != Ctl.Json.NULL) {
            if (!(exitObj instanceof Long)) throw new IOException("exit_code must be integer or null");
            long v = (Long) exitObj;
            if (v < Integer.MIN_VALUE || v > Integer.MAX_VALUE) throw new IOException("exit_code out of range");
            exitCode = Integer.valueOf((int) v);
        }
        long timestampMs = requireLong(obj, "timestamp_ms");
        long elapsedMs = optLong(obj, "elapsed_ms", 0L);
        long restarts = optLong(obj, "zygote_restarts", 0L);
        if (timestampMs < 0 || elapsedMs < 0 || restarts < 0 || restarts > Integer.MAX_VALUE) {
            throw new IOException("negative or out-of-range metric");
        }
        String appVersion = requireString(obj, "app_version");
        return new RunRecord(SCHEMA_VERSION, id, outcome, stage, reason, exitCode,
                timestampMs, elapsedMs, (int) restarts, appVersion);
    }

    /** Atomically writes {@code files/systems/<id>/last-run.json}, rejecting symlinks. */
    static void write(File files, RunRecord record) throws IOException {
        Objects.requireNonNull(files, "files");
        Objects.requireNonNull(record, "record");
        Path systemsDir = ensureRealDir(Systems.systemsDir(files).toPath());
        Path idDir = ensureRealDir(systemsDir.resolve(record.imageId));
        Path target = idDir.resolve(FILENAME);
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            BasicFileAttributes attrs = Files.readAttributes(target, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (!attrs.isRegularFile()) {
                throw new IOException("refusing to overwrite non-regular " + FILENAME);
            }
        }
        Path tmp = idDir.resolve(TMP_FILENAME);
        Files.deleteIfExists(tmp);
        byte[] payload = record.toJsonBytes();
        try (FileChannel channel = FileChannel.open(tmp,
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer buf = ByteBuffer.wrap(payload);
            while (buf.hasRemaining()) channel.write(buf);
            channel.force(true);
        }
        try {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException fallback) {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** Reads {@code files/systems/<id>/last-run.json}, returning null if absent, linked, or invalid. */
    static RunRecord read(File files, String imageId) {
        if (files == null || !Systems.isValidId(imageId)) return null;
        Path systemsDir = Systems.systemsDir(files).toPath();
        Path idDir = Systems.root(files, imageId).toPath();
        if (!Systems.isRealDirectory(systemsDir) || !Systems.isRealDirectory(idDir)) return null;
        Path target = idDir.resolve(FILENAME);
        if (!Systems.isRealRegularFile(target)) return null;
        try (SeekableByteChannel channel = Files.newByteChannel(target,
                StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteBuffer chunk = ByteBuffer.allocate(4096);
            int total = 0;
            while (true) {
                chunk.clear();
                int n = channel.read(chunk);
                if (n < 0) break;
                if (n == 0) continue;
                total += n;
                if (total > MAX_BYTES) return null;
                out.write(chunk.array(), 0, n);
            }
            return parse(out.toByteArray());
        } catch (IOException | SecurityException ignored) {
            return null;
        }
    }

    /** Removes a stale {@code unpack_unsupported} record after a subsequent unpack succeeds. */
    static void deleteIfUnpackUnsupported(File files, String imageId) {
        RunRecord existing = read(files, imageId);
        if (existing == null || existing.reason != BootStages.Reason.UNPACK_UNSUPPORTED) return;
        Path target = file(files, imageId).toPath();
        if (!Systems.isRealRegularFile(target)) return;
        try {
            Files.deleteIfExists(target);
        } catch (IOException ignored) {
        }
    }

    private static Path ensureRealDir(Path dir) throws IOException {
        if (Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            BasicFileAttributes attrs = Files.readAttributes(dir, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (!attrs.isDirectory()) {
                throw new IOException("refusing non-directory path: " + dir.getFileName());
            }
            return dir;
        }
        Files.createDirectory(dir);
        return dir;
    }

    private static String sanitizeAppVersion(String raw) {
        if (raw == null) return "unknown";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < raw.length() && out.length() < MAX_APP_VERSION_CHARS; i++) {
            char c = raw.charAt(i);
            if (c >= 0x20 && c != 0x7f) out.append(c);
        }
        String trimmed = out.toString().trim();
        return trimmed.isEmpty() ? "unknown" : trimmed;
    }

    private static String requireString(Map<String, Object> obj, String key) throws IOException {
        Object v = obj.get(key);
        if (!(v instanceof String)) throw new IOException("missing or non-string " + key);
        return (String) v;
    }

    private static long requireLong(Map<String, Object> obj, String key) throws IOException {
        Object v = obj.get(key);
        if (!(v instanceof Long)) throw new IOException("missing or non-integer " + key);
        return (Long) v;
    }

    private static long optLong(Map<String, Object> obj, String key, long dflt) throws IOException {
        Object v = obj.get(key);
        if (v == null || v == Ctl.Json.NULL) return dflt;
        if (!(v instanceof Long)) throw new IOException("non-integer " + key);
        return (Long) v;
    }

    @Override public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof RunRecord)) return false;
        RunRecord that = (RunRecord) o;
        return version == that.version
                && timestampMs == that.timestampMs
                && elapsedMs == that.elapsedMs
                && zygoteRestarts == that.zygoteRestarts
                && Objects.equals(imageId, that.imageId)
                && outcome == that.outcome
                && stage == that.stage
                && reason == that.reason
                && Objects.equals(exitCode, that.exitCode)
                && Objects.equals(appVersion, that.appVersion);
    }

    @Override public int hashCode() {
        return Objects.hash(version, imageId, outcome, stage, reason, exitCode,
                timestampMs, elapsedMs, zygoteRestarts, appVersion);
    }

    @Override public String toString() {
        return new String(toJsonBytes(), StandardCharsets.UTF_8).trim();
    }
}
