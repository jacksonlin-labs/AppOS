package com.jacksonlin.labs.appos;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Local, bounded diagnostic export. Guest data is never used as an archive path. */
final class DiagBundle {
    static final long MAX_LOG_BYTES = 16L << 20;
    static final long MAX_LAST_RUN_BYTES = RunRecord.MAX_BYTES;
    static final long MAX_SELFCHECK_BYTES = 1L << 20;
    static final int MAX_TOMBSTONES = 256;
    static final int MAX_NAME_CHARS = 200;
    static final int MAX_DEVICE_ENTRIES = 64, MAX_DEVICE_VALUE_CHARS = 512;
    static final String MANIFEST = "manifest.txt", DEVICE = "device.txt", SYSTEMS = "systems.txt",
            LOG = "instance.log", LAST_RUN = RunRecord.FILENAME, SELFCHECK = "selfcheck.json",
            TOMBSTONES = "tombstones.txt";
    private static final String NOTICE = "no data was sent anywhere; this file was created on the device at the user's request\n";

    static List<String> plan(File files) {
        return plan(files, Systems.DEFAULT_ID);
    }

    static List<String> plan(File files, String imageId) {
        String targetId = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        List<String> names = new ArrayList<>();
        names.add(MANIFEST);
        names.add(DEVICE);
        names.add(SYSTEMS);
        Path logPath = consoleLogPath(files, targetId);
        if (logPath != null) {
            Path systemsDir = Systems.systemsDir(files).toPath();
            Path idRoot = Systems.root(files, targetId).toPath();
            boolean logDirLinked = logPath.equals(Systems.instanceLog(files, targetId).toPath())
                    && (Files.isSymbolicLink(systemsDir) || Files.isSymbolicLink(idRoot));
            if (!logDirLinked) {
                BasicFileAttributes attrs = attributes(logPath, LOG, new ArrayList<String>());
                if (attrs != null && attrs.isRegularFile()) names.add(LOG);
            }
        }
        Path systemsDir = Systems.systemsDir(files).toPath();
        Path idRoot = Systems.root(files, targetId).toPath();
        if (!Files.isSymbolicLink(systemsDir) && !Files.isSymbolicLink(idRoot)) {
            BasicFileAttributes lr = attributes(RunRecord.file(files, targetId).toPath(),
                    LAST_RUN, new ArrayList<String>());
            if (lr != null && lr.isRegularFile()) names.add(LAST_RUN);
        }
        BasicFileAttributes sc = attributes(new File(files, SELFCHECK).toPath(), SELFCHECK, new ArrayList<String>());
        if (sc != null && sc.isRegularFile()) names.add(SELFCHECK);
        names.add(TOMBSTONES);
        return names;
    }

    /** Per-version console log: systems/<id>/instance.log, falling back to legacy files/instance.log
     * ONLY for the default Android 14 id when the per-version log does not exist yet. */
    static Path consoleLogPath(File files, String targetId) {
        Path systemsDir = Systems.systemsDir(files).toPath();
        Path idRoot = Systems.root(files, targetId).toPath();
        if (Files.isSymbolicLink(systemsDir) || Files.isSymbolicLink(idRoot)) {
            return Systems.instanceLog(files, targetId).toPath();
        }
        Path perVersion = Systems.instanceLog(files, targetId).toPath();
        if (Files.exists(perVersion, LinkOption.NOFOLLOW_LINKS)) {
            return perVersion;
        }
        if (Systems.DEFAULT_ID.equals(targetId)) {
            Path legacy = new File(files, LOG).toPath();
            if (Files.exists(legacy, LinkOption.NOFOLLOW_LINKS)) {
                return legacy;
            }
        }
        return null;
    }

    private static String consoleLogSource(File files, String targetId) {
        Path path = consoleLogPath(files, targetId);
        if (path == null) return "none";
        if (path.equals(Systems.instanceLog(files, targetId).toPath())) {
            return Systems.relativeRoot(targetId) + "/" + LOG;
        }
        return "legacy:" + LOG;
    }

    static List<String> write(File files, Map<String, String> device, long createdMillis,
            OutputStream out) throws IOException {
        return write(files, device, null, Systems.DEFAULT_ID, createdMillis, out, MAX_LOG_BYTES);
    }

    static List<String> write(File files, Map<String, String> device, long createdMillis,
            OutputStream out, long maxLogBytes) throws IOException {
        return write(files, device, null, Systems.DEFAULT_ID, createdMillis, out, maxLogBytes);
    }

    static List<String> write(File files, Map<String, String> device, Catalog catalog, String imageId,
            long createdMillis, OutputStream out, long maxLogBytes) throws IOException {
        if (maxLogBytes < 0 || maxLogBytes > MAX_LOG_BYTES)
            throw new IllegalArgumentException("maxLogBytes must be between 0 and MAX_LOG_BYTES");
        String targetId = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        List<String> notes = new ArrayList<>();
        // Stage bounded payloads so the first entry can report actual byte counts.
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put(MANIFEST, new byte[0]);
        entries.put(DEVICE, deviceText(device, notes));
        entries.put(SYSTEMS, systemsText(files, catalog, targetId));
        Path logPath = consoleLogPath(files, targetId);
        if (logPath == null) {
            notes.add(LOG + " omitted: missing");
        } else {
            Path systemsDir = Systems.systemsDir(files).toPath();
            Path idRoot = Systems.root(files, targetId).toPath();
            if (logPath.equals(Systems.instanceLog(files, targetId).toPath())
                    && (Files.isSymbolicLink(systemsDir) || Files.isSymbolicLink(idRoot))) {
                notes.add(LOG + " omitted: link");
            } else {
                BasicFileAttributes attrs = attributes(logPath, LOG, notes);
                if (attrs != null) {
                    if (!attrs.isRegularFile()) {
                        notes.add(LOG + " omitted: " + (attrs.isSymbolicLink() ? "link" : "not a regular file"));
                    } else {
                        try {
                            entries.put(LOG, readBounded(logPath, (int) maxLogBytes, true, LOG, notes));
                        } catch (IOException | SecurityException error) {
                            entries.put(LOG, new byte[0]);
                            notes.add(LOG + " not readable; exported empty");
                        }
                    }
                }
            }
        }
        Path systemsDirForLastRun = Systems.systemsDir(files).toPath();
        Path idRootForLastRun = Systems.root(files, targetId).toPath();
        if (Files.isSymbolicLink(systemsDirForLastRun) || Files.isSymbolicLink(idRootForLastRun)) {
            notes.add(LAST_RUN + " omitted: link");
        } else {
            Path lrPath = RunRecord.file(files, targetId).toPath();
            BasicFileAttributes lrAttrs = attributes(lrPath, LAST_RUN, notes);
            if (lrAttrs != null) {
                if (!lrAttrs.isRegularFile()) {
                    notes.add(LAST_RUN + " omitted: " + (lrAttrs.isSymbolicLink() ? "link" : "not a regular file"));
                } else {
                    try {
                        entries.put(LAST_RUN, readBounded(lrPath, (int) MAX_LAST_RUN_BYTES, false, LAST_RUN, notes));
                    } catch (IOException | SecurityException error) {
                        entries.put(LAST_RUN, new byte[0]);
                        notes.add(LAST_RUN + " not readable; exported empty");
                    }
                }
            }
        }
        Path scPath = new File(files, SELFCHECK).toPath();
        BasicFileAttributes scAttrs = attributes(scPath, SELFCHECK, notes);
        if (scAttrs != null) {
            if (!scAttrs.isRegularFile()) {
                notes.add(SELFCHECK + " omitted: " + (scAttrs.isSymbolicLink() ? "link" : "not a regular file"));
            } else {
                try {
                    entries.put(SELFCHECK, readBounded(scPath, (int) MAX_SELFCHECK_BYTES, false, SELFCHECK, notes));
                } catch (IOException | SecurityException error) {
                    entries.put(SELFCHECK, new byte[0]);
                    notes.add(SELFCHECK + " not readable; exported empty");
                }
            }
        }
        entries.put(TOMBSTONES, tombstones(files.toPath(), targetId, notes));
        byte[] manifest = manifest(entries, notes, createdMillis, 0);
        // Its own size is self-referential; only the decimal digit count can change.
        while (true) {
            byte[] next = manifest(entries, notes, createdMillis, manifest.length);
            if (next.length == manifest.length) { manifest = next; break; }
            manifest = next;
        }
        entries.put(MANIFEST, manifest);
        // close() releases the deflater; the wrapper keeps the caller's stream open.
        try (ZipOutputStream zip = new ZipOutputStream(new OutputStream() {
            @Override public void write(int b) throws IOException { out.write(b); }
            @Override public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); }
            @Override public void flush() throws IOException { out.flush(); }
            @Override public void close() throws IOException { out.flush(); }
        })) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                ZipEntry ze = new ZipEntry(entry.getKey());
                ze.setTime(createdMillis);
                zip.putNextEntry(ze);
                zip.write(entry.getValue());
                zip.closeEntry();
            }
            zip.finish();
        }
        return new ArrayList<>(entries.keySet());
    }

    /** M9-05: per-version id, store state, current store, and byte usage (never follows symlinks). */
    private static byte[] systemsText(File files, Catalog catalog, String activeId) {
        StringBuilder text = new StringBuilder();
        text.append("active=").append(clean(activeId, 64)).append('\n');
        text.append("log_source=").append(clean(consoleLogSource(files, activeId), 128)).append('\n');
        if (Files.exists(Systems.migratingMarker(files).toPath(), LinkOption.NOFOLLOW_LINKS)) {
            text.append("migrating=true\n");
        }
        if (Files.exists(Systems.legacyGuestDir(files).toPath(), LinkOption.NOFOLLOW_LINKS)) {
            text.append("legacy_guest=present\n");
        }
        List<String> ids = Systems.allPresentIds(files, catalog);
        if (ids.isEmpty()) {
            text.append("none\n");
            return utf8(text.toString());
        }
        for (String id : ids) {
            String state;
            String cur = Systems.currentStore(files, id);
            Catalog.Entry entry = null;
            if (catalog != null) {
                try { entry = catalog.get(id); } catch (IllegalArgumentException ignored) {}
            }
            if (entry != null) {
                state = Systems.storeState(files, entry, null).name().toLowerCase(java.util.Locale.ROOT);
            } else if (cur == null) {
                state = "none";
            } else {
                File storeDir = new File(Systems.root(files, id), cur);
                state = Systems.readLayoutBuildId(storeDir) != null ? "ok" : "mismatch";
            }
            Systems.Usage u = Systems.usage(files, id);
            text.append(clean(id, 64))
                    .append("\tstate=").append(state)
                    .append("\tstore=").append(cur == null ? "none" : clean(cur, 32))
                    .append("\tstore_bytes=").append(u.storeBytes)
                    .append("\trw_bytes=").append(u.rwBytes)
                    .append("\tzip_bytes=").append(u.zipBytes)
                    .append('\n');
        }
        return utf8(text.toString());
    }

    private static BasicFileAttributes attributes(Path path, String label, List<String> notes) {
        try {
            return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException error) {
            notes.add(label + " omitted: missing");
        } catch (IOException | SecurityException error) {
            notes.add(label + " not readable");
        }
        return null;
    }

    private static byte[] readBounded(Path path, int limit, boolean tail, String name,
            List<String> notes) throws IOException {
        // NOFOLLOW also covers replacing the leaf with a link between stat and open.
        try (SeekableByteChannel channel = Files.newByteChannel(path,
                StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            byte[] retained = new byte[limit];
            ByteBuffer chunk = ByteBuffer.allocate(8192);
            int used = 0, cursor = 0;
            boolean truncated = false;
            while (true) {
                chunk.clear();
                if (!tail) chunk.limit(Math.min(chunk.capacity(), limit - used + 1));
                int count = channel.read(chunk);
                if (count < 0) break;
                if (count == 0) continue;
                byte[] bytes = chunk.array();
                if (!tail) {
                    int keep = Math.min(count, limit - used);
                    System.arraycopy(bytes, 0, retained, used, keep);
                    used += keep;
                    if (keep < count) { truncated = true; break; }
                } else {
                    if (count > limit - used) truncated = true;
                    if (limit > 0) {
                        if (count >= limit) {
                            System.arraycopy(bytes, count - limit, retained, 0, limit);
                            cursor = 0;
                        } else {
                            int first = Math.min(count, limit - cursor);
                            System.arraycopy(bytes, 0, retained, cursor, first);
                            System.arraycopy(bytes, first, retained, 0, count - first);
                            cursor = (cursor + count) % limit;
                        }
                    }
                    used = (int) Math.min((long) limit, (long) used + count);
                }
            }
            if (truncated) notes.add(name + " truncated: kept " + (tail ? "last " : "first ") + used + " bytes");
            byte[] result = new byte[used];
            int start = tail && used == limit ? cursor : 0;
            int first = Math.min(used, limit - start);
            System.arraycopy(retained, start, result, 0, first);
            System.arraycopy(retained, 0, result, first, used - first);
            return result;
        }
    }

    private static byte[] deviceText(Map<String, String> device, List<String> notes) {
        List<String> keys = new ArrayList<>(device.keySet());
        Collections.sort(keys);
        StringBuilder text = new StringBuilder();
        int count = Math.min(keys.size(), MAX_DEVICE_ENTRIES);
        for (int i = 0; i < count; i++) {
            String key = keys.get(i);
            String value = clean(device.get(key), MAX_DEVICE_VALUE_CHARS);
            if (cleanLengthExceeds(device.get(key), MAX_DEVICE_VALUE_CHARS))
                notes.add(DEVICE + " value truncated at entry " + (i + 1));
            text.append(clean(key, Integer.MAX_VALUE)).append('=').append(value).append('\n');
        }
        if (keys.size() > count) notes.add(DEVICE + " " + (keys.size() - count) + " more entries omitted");
        return utf8(text.toString());
    }

    /**
     * The guest's tombstone directory, listed by name, size, time and type, never read.
     *
     * M6-13 (CR M6-16-1) / M9-05: walks {@code systems/<id>/rw/data/tombstones} one level at
     * a time without following links; if {@code systems/<id>} does not exist yet and legacy
     * {@code guest/} is present (e.g. migration failed), falls back to {@code guest/rw/data/tombstones}.
     */
    private static byte[] tombstones(Path files, String imageId, List<String> notes) {
        return tombstones(files, imageId, notes, isArt() ? new FdDirs() : new PathDirs());
    }

    static byte[] tombstones(Path files, List<String> notes, Dirs dirs) {
        return tombstones(files, Systems.DEFAULT_ID, notes, dirs);
    }

    static byte[] tombstones(Path files, String imageId, List<String> notes, Dirs dirs) {
        String id = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        String[] parts = new String[] { Systems.DIR, id, Systems.RW, "data", "tombstones" };
        // Fallback to legacy guest/rw ONLY for the default Android 14 id, when systems/<id>/rw
        // has not been moved yet (even if systems/<id>/ dir already exists) and guest/rw exists.
        Path systemsDir = files.resolve(Systems.DIR);
        Path idDir = systemsDir.resolve(id);
        boolean newPathSafe = !Files.isSymbolicLink(systemsDir)
                && !Files.isSymbolicLink(idDir)
                && !Files.exists(idDir.resolve(Systems.RW), LinkOption.NOFOLLOW_LINKS);
        if (Systems.DEFAULT_ID.equals(id) && newPathSafe
                && Files.exists(files.resolve(Systems.LEGACY_GUEST).resolve(Systems.RW), LinkOption.NOFOLLOW_LINKS)) {
            parts = new String[] { Systems.LEGACY_GUEST, Systems.RW, "data", "tombstones" };
        }
        List<Object> held = new ArrayList<>();
        try {
            Object dir;
            try {
                dir = dirs.open(null, files.toString());
            } catch (Refused refused) {
                notes.add("files " + refused.getMessage());
                return utf8("none\n");
            }
            held.add(dir);
            String label = "";
            for (String part : parts) {
                label += (label.isEmpty() ? "" : "/") + part;
                try {
                    dir = dirs.open(dir, part);
                } catch (Refused refused) {
                    notes.add(label + " " + refused.getMessage());
                    return utf8("none\n");
                }
                held.add(dir);
            }
            List<String> names;
            try {
                names = dirs.list(dir);
            } catch (IOException | RuntimeException error) {
                notes.add(label + " not readable");
                return utf8("none\n");
            }
            Collections.sort(names);
            StringBuilder text = new StringBuilder();
            int count = Math.min(names.size(), MAX_TOMBSTONES);
            for (int i = 0; i < count; i++) {
                String name = names.get(i);
                String safeName = clean(name, MAX_NAME_CHARS);
                if (cleanLengthExceeds(name, MAX_NAME_CHARS)) notes.add(TOMBSTONES + " name truncated at row " + (i + 1));
                Entry entry;
                try {
                    entry = dirs.lstat(dir, name);
                } catch (NoSuchFileException error) {
                    notes.add(TOMBSTONES + " row " + (i + 1) + " omitted: missing");
                    continue;
                } catch (IOException | RuntimeException error) {
                    notes.add(TOMBSTONES + " row " + (i + 1) + " not readable");
                    continue;
                }
                text.append(safeName).append('\t').append(entry.size).append('\t')
                        .append(entry.mtime).append('\t').append(entry.type).append('\n');
            }
            if (names.size() > count) {
                String omitted = "... " + (names.size() - count) + " more not listed";
                text.append(omitted).append('\n');
                notes.add(TOMBSTONES + " " + omitted);
            }
            return utf8(text.toString());
        } finally {
            for (Object dir : held) dirs.close(dir);
        }
    }

    private static boolean isArt() {
        return System.getProperty("java.vm.name", "").startsWith("Dalvik");
    }

    /** Why a level was not opened: its message is the manifest note ("omitted: link", ...). */
    static final class Refused extends Exception {
        Refused(String reason) { super(reason); }
    }

    static final class Entry {
        final long size;
        final Instant mtime;
        final String type;
        Entry(long size, Instant mtime, String type) { this.size = size; this.mtime = mtime; this.type = type; }
    }

    /** One directory level at a time; a handle is whatever the walk opened. */
    interface Dirs {
        /** name in dir (an absolute path when dir is null), not followed, checked to be a directory. */
        Object open(Object dir, String name) throws Refused;
        List<String> list(Object dir) throws IOException;
        /** name in dir, not followed. */
        Entry lstat(Object dir, String name) throws IOException;
        void close(Object dir);
    }

    /** ART: each level an fd opened relative to the one before through /proc/self/fd/<n>. */
    static final class FdDirs implements Dirs {
        private static String at(Object dir, String name) {
            return dir == null ? name : "/proc/self/fd/" + ((android.os.ParcelFileDescriptor) dir).getFd() + "/" + name;
        }

        @Override public Object open(Object dir, String name) throws Refused {
            java.io.FileDescriptor fd;
            try {
                // O_NONBLOCK: a FIFO in a level's place must not hold the open.
                fd = android.system.Os.open(at(dir, name), android.system.OsConstants.O_RDONLY
                        | android.system.OsConstants.O_NOFOLLOW | android.system.OsConstants.O_NONBLOCK
                        | android.system.OsConstants.O_CLOEXEC, 0);
            } catch (android.system.ErrnoException error) {
                if (error.errno == android.system.OsConstants.ENOENT) throw new Refused("omitted: missing");
                if (error.errno == android.system.OsConstants.ELOOP) throw new Refused("omitted: link");
                if (error.errno == android.system.OsConstants.ENOTDIR) throw new Refused("omitted: not a directory");
                throw new Refused("not readable");
            }
            try {
                if (!android.system.OsConstants.S_ISDIR(android.system.Os.fstat(fd).st_mode))
                    throw new Refused("omitted: not a directory");
                return android.os.ParcelFileDescriptor.dup(fd);
            } catch (android.system.ErrnoException | IOException error) {
                throw new Refused("not readable");
            } finally {
                try { android.system.Os.close(fd); } catch (android.system.ErrnoException ignored) { }
            }
        }

        @Override public List<String> list(Object dir) throws IOException {
            List<String> names = new ArrayList<>();
            // The magic link resolves to the directory the fd holds, wherever it now is.
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(
                    java.nio.file.Paths.get("/proc/self/fd/" + ((android.os.ParcelFileDescriptor) dir).getFd()))) {
                for (Path path : stream) names.add(path.getFileName().toString());
            } catch (DirectoryIteratorException error) {
                throw error.getCause();
            }
            return names;
        }

        @Override public Entry lstat(Object dir, String name) throws IOException {
            android.system.StructStat st;
            try {
                st = android.system.Os.lstat(at(dir, name));
            } catch (android.system.ErrnoException error) {
                if (error.errno == android.system.OsConstants.ENOENT) throw new NoSuchFileException(name);
                throw new IOException(error);
            }
            int mode = st.st_mode;
            String type = android.system.OsConstants.S_ISLNK(mode) ? "link"
                    : android.system.OsConstants.S_ISREG(mode) ? "file"
                    : android.system.OsConstants.S_ISDIR(mode) ? "dir" : "other";
            return new Entry(st.st_size, Instant.ofEpochSecond(st.st_mtim.tv_sec, st.st_mtim.tv_nsec), type);
        }

        @Override public void close(Object dir) {
            try { ((android.os.ParcelFileDescriptor) dir).close(); } catch (IOException ignored) { }
        }
    }

    /** The host JVM (jvmtest): the same walk on paths, each level checked without following. */
    static final class PathDirs implements Dirs {
        @Override public Object open(Object dir, String name) throws Refused {
            Path path = dir == null ? java.nio.file.Paths.get(name) : ((Path) dir).resolve(name);
            BasicFileAttributes attrs;
            try {
                attrs = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            } catch (NoSuchFileException error) {
                throw new Refused("omitted: missing");
            } catch (IOException | SecurityException error) {
                throw new Refused("not readable");
            }
            if (attrs.isSymbolicLink()) throw new Refused("omitted: link");
            if (!attrs.isDirectory()) throw new Refused("omitted: not a directory");
            if (!readableDirectory(path)) throw new Refused("not readable");
            return path;
        }

        @Override public List<String> list(Object dir) throws IOException {
            List<String> names = new ArrayList<>();
            try (DirectoryStream<Path> stream = Files.newDirectoryStream((Path) dir)) {
                for (Path path : stream) names.add(path.getFileName().toString());
            } catch (DirectoryIteratorException error) {
                throw error.getCause();
            }
            return names;
        }

        @Override public Entry lstat(Object dir, String name) throws IOException {
            BasicFileAttributes attrs = Files.readAttributes(((Path) dir).resolve(name),
                    BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            String type = attrs.isSymbolicLink() ? "link" : attrs.isRegularFile() ? "file"
                    : attrs.isDirectory() ? "dir" : "other";
            return new Entry(attrs.size(), attrs.lastModifiedTime().toInstant(), type);
        }

        @Override public void close(Object dir) { }
    }

    private static boolean readableDirectory(Path path) {
        try {
            @SuppressWarnings("unchecked")
            Set<PosixFilePermission> perms = (Set<PosixFilePermission>) Files.readAttributes(path,
                    "posix:permissions", LinkOption.NOFOLLOW_LINKS).get("permissions");
            return perms.contains(PosixFilePermission.OWNER_READ) || perms.contains(PosixFilePermission.GROUP_READ)
                    || perms.contains(PosixFilePermission.OTHERS_READ);
        } catch (UnsupportedOperationException error) {
            return true; // The actual directory open still checks access on non-POSIX providers.
        } catch (IOException | SecurityException error) {
            return false;
        }
    }

    private static boolean cleanLengthExceeds(String text, int limit) {
        long length = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            length += Character.isISOControl(c) || c == '\\' ? 4 : 1;
            if (length > limit) return true;
        }
        return false;
    }

    private static String clean(String text, int limit) {
        StringBuilder result = new StringBuilder();
        final String hex = "0123456789ABCDEF";
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean escape = Character.isISOControl(c) || c == '\\';
            if (result.length() + (escape ? 4 : 1) > limit) break;
            if (escape) result.append("\\x").append(hex.charAt(c >>> 4)).append(hex.charAt(c & 15));
            else result.append(c);
        }
        return result.toString();
    }

    private static byte[] manifest(Map<String, byte[]> entries, List<String> notes, long created, int ownSize) {
        StringBuilder text = new StringBuilder("appos-diag 1\ncreated=").append(Instant.ofEpochMilli(created)).append('\n');
        for (Map.Entry<String, byte[]> entry : entries.entrySet())
            text.append(entry.getKey()).append(' ').append(entry.getKey().equals(MANIFEST)
                    ? ownSize : entry.getValue().length).append('\n');
        for (String note : notes) text.append(note).append('\n');
        return utf8(text.append(NOTICE).toString());
    }

    private static byte[] utf8(String text) { return text.getBytes(StandardCharsets.UTF_8); }
}
