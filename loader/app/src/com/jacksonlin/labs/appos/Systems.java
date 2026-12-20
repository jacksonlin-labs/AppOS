package com.jacksonlin.labs.appos;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * M9-05 (docs/iterations/01-镜像库主界面/01-方案.md D4, §3.1, §4.1):
 * multi-version storage layout under {@code files/systems/<id>/} and pure-disk
 * derivation of per-version install state and disk usage. Pure Java (jvmtest).
 *
 * Layout per image id:
 *   files/systems/<id>/store-<n>/      unpacked store (format 3, with layout.json)
 *   files/systems/<id>/store.current   "store-<n>\n" pointer (<= 32 bytes)
 *   files/systems/<id>/store.lock      flock file
 *   files/systems/<id>/rw/             guest /data, /metadata, vdc-encrypted
 *   files/systems/<id>/tmpfs/          per-instance runtime files
 *   files/image/<id>.zip(.part)        downloaded / kept zip and partial state
 */
final class Systems {
    static final String DIR = "systems";
    static final String LEGACY_GUEST = "guest";
    static final String MIGRATING = ".migrating";
    static final String POINTER = "store.current";
    static final String POINTER_TMP = "store.current.tmp";
    static final String LOCK = "store.lock";
    static final String RW = "rw";
    static final String TMPFS = "tmpfs";
    static final String INSTANCE_LOG = "instance.log";
    static final String LAYOUT_FILE = "layout.json";
    static final String DEFAULT_ID = Catalog.DEFAULT_ID;
    static final String[] INDEXES = {"index.jsonl", "apex.jsonl", "ramdisk.jsonl"};
    private static final int LAYOUT_MAX_BYTES = 256 * 1024;
    private static final int POINTER_MAX_BYTES = 32;
    private static final int HEADER_MAX_BYTES = 256;

    enum StoreState { NONE, OK, MISMATCH }

    static final class Usage {
        final long storeBytes;
        final long rwBytes;
        final long zipBytes;

        Usage(long storeBytes, long rwBytes, long zipBytes) {
            this.storeBytes = storeBytes;
            this.rwBytes = rwBytes;
            this.zipBytes = zipBytes;
        }

        long totalBytes() { return storeBytes + rwBytes + zipBytes; }
    }

    static final class Info {
        final Catalog.Entry entry;
        final StoreState storeState;
        final String currentStore;
        final boolean hasKeptZip;
        final boolean hasPartialZip;
        final Usage usage;

        Info(Catalog.Entry entry, StoreState storeState, String currentStore,
             boolean hasKeptZip, boolean hasPartialZip, Usage usage) {
            this.entry = entry;
            this.storeState = storeState;
            this.currentStore = currentStore;
            this.hasKeptZip = hasKeptZip;
            this.hasPartialZip = hasPartialZip;
            this.usage = usage;
        }

        boolean hasAnyData() {
            return storeState != StoreState.NONE || currentStore != null
                    || hasKeptZip || hasPartialZip || usage.totalBytes() > 0;
        }
    }

    private Systems() {}

    static boolean isValidId(String id) {
        return id != null && id.matches("[a-z0-9][a-z0-9.-]{0,63}") && !id.contains("..");
    }

    static String validateId(String id) {
        if (!isValidId(id)) throw new IllegalArgumentException("invalid system id: " + id);
        return id;
    }

    static boolean isStoreDirName(String name) {
        return name != null && name.matches("store-[1-9][0-9]{0,8}");
    }

    static int storeNumber(String name) {
        return Integer.parseInt(name.substring("store-".length()));
    }

    static File systemsDir(File files) { return new File(files, DIR); }
    static File legacyGuestDir(File files) { return new File(files, LEGACY_GUEST); }
    static File migratingMarker(File files) { return new File(systemsDir(files), MIGRATING); }
    static String relativeRoot(String id) { return DIR + "/" + validateId(id); }
    static File root(File files, String id) { return new File(systemsDir(files), validateId(id)); }
    static File rw(File files, String id) { return new File(root(files, id), RW); }
    static File tmpfs(File files, String id) { return new File(root(files, id), TMPFS); }
    static File instanceLog(File files, String id) { return new File(root(files, id), INSTANCE_LOG); }
    static File pointer(File files, String id) { return new File(root(files, id), POINTER); }
    static File imageDir(File files) { return new File(files, "image"); }
    static File zip(File files, String id) { return new File(imageDir(files), validateId(id) + ".zip"); }
    static File zipPart(File files, String id) { return new File(imageDir(files), validateId(id) + ".zip.part"); }
    static File zipPartState(File files, String id) { return new File(imageDir(files), validateId(id) + ".zip.part.state"); }
    static File zipPartStateTmp(File files, String id) { return new File(imageDir(files), validateId(id) + ".zip.part.state.tmp"); }

    /** Sorted valid system directory ids present under {@code files/systems/}, skipping symlinks. */
    static List<String> diskIds(File files) {
        Path dir = systemsDir(files).toPath();
        List<String> ids = new ArrayList<>();
        if (!isRealDirectory(dir)) return ids;
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path child : stream) {
                String name = child.getFileName().toString();
                if (isValidId(name) && isRealDirectory(child)) ids.add(name);
            }
        } catch (IOException | DirectoryIteratorException ignored) {
            return ids;
        }
        Collections.sort(ids);
        return ids;
    }

    /** Sorted store-<n> directories or files directly under {@code rootDir} (no symlink following). */
    static List<File> listStores(File rootDir) {
        List<File> stores = new ArrayList<>();
        if (rootDir == null || !isRealDirectory(rootDir.toPath())) return stores;
        File[] children = rootDir.listFiles();
        if (children == null) return stores;
        for (File child : children) {
            Path p = child.toPath();
            if (isStoreDirName(child.getName())
                    && (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)
                    || Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))) {
                stores.add(child);
            }
        }
        Collections.sort(stores, new Comparator<File>() {
            @Override public int compare(File a, File b) {
                return Integer.compare(storeNumber(a.getName()), storeNumber(b.getName()));
            }
        });
        return stores;
    }

    /** The store name in {@code rootDir/store.current} ("store-<n>\n"), or null if absent/invalid/symlink. */
    static String currentStore(File rootDir) {
        if (rootDir == null || !isRealDirectory(rootDir.toPath())) return null;
        byte[] bytes = readNoFollow(new File(rootDir, POINTER).toPath(), POINTER_MAX_BYTES);
        if (bytes == null || bytes.length < 8 || bytes.length > POINTER_MAX_BYTES) return null;
        if (bytes[bytes.length - 1] != '\n') return null;
        String name = new String(bytes, 0, bytes.length - 1, StandardCharsets.US_ASCII);
        return isStoreDirName(name) ? name : null;
    }

    static String currentStore(File files, String id) {
        return currentStore(root(files, id));
    }

    /** First line of each core index in {@code storeDir}, or null entries when unreadable/missing. */
    static String[] storeHeadersForDir(File storeDir) {
        if (storeDir == null || !isRealDirectory(storeDir.toPath())) return null;
        String[] out = new String[INDEXES.length];
        for (int i = 0; i < INDEXES.length; i++) {
            out[i] = readFirstLineNoFollow(new File(storeDir, INDEXES[i]).toPath(), HEADER_MAX_BYTES);
        }
        return out;
    }

    static String[] storeHeaders(File files, String id) {
        String cur = currentStore(files, id);
        if (cur == null) return null;
        return storeHeadersForDir(new File(root(files, id), cur));
    }

    /** Canonical format-<n> index header line: {"format":3,"build":"..."}. */
    static String formatHeader(int storeFormat, String buildId) {
        if (buildId == null || buildId.isEmpty()) throw new IllegalArgumentException("buildId");
        return "{\"format\":" + storeFormat + ",\"build\":" + quoteJson(buildId) + "}";
    }

    /** Expected header for verified catalog entries; null for entries without a fixed buildId. */
    static String expectedHeader(Catalog.Entry entry) {
        return entry.buildId == null ? null : formatHeader(entry.storeFormat, entry.buildId);
    }

    /**
     * Parses {@code storeDir/layout.json} (format 1, <= 256 KiB, non-symlink) and returns its
     * {@code buildId}, or null if missing/invalid.
     */
    static String readLayoutBuildId(File storeDir) {
        if (storeDir == null || !isRealDirectory(storeDir.toPath())) return null;
        byte[] raw = readNoFollow(new File(storeDir, LAYOUT_FILE).toPath(), LAYOUT_MAX_BYTES);
        if (raw == null || raw.length == 0 || raw.length > LAYOUT_MAX_BYTES) return null;
        try {
            byte[] normalized = normalizeJsonWhitespace(raw);
            Object parsed = Ctl.Json.parse(normalized, 0, normalized.length);
            if (!(parsed instanceof Map)) return null;
            Map<?, ?> obj = (Map<?, ?>) parsed;
            Object fmt = obj.get("format");
            if (!(fmt instanceof Long) || ((Long) fmt).longValue() != 1L) return null;
            Object build = obj.get("buildId");
            if (!(build instanceof String)) return null;
            String buildId = (String) build;
            if (!buildId.matches("[A-Za-z0-9._-]{1,128}")) return null;
            return buildId;
        } catch (IOException error) {
            return null;
        }
    }

    /** Derives store readiness strictly from disk (and optional runtime refusal for the current store). */
    static StoreState storeState(File files, Catalog.Entry entry, String refusedStoreName) {
        String cur = currentStore(files, entry.id);
        if (cur == null) return StoreState.NONE;
        if (refusedStoreName != null && refusedStoreName.equals(cur)) return StoreState.MISMATCH;
        File storeDir = new File(root(files, entry.id), cur);
        if (!isRealDirectory(storeDir.toPath())) return StoreState.MISMATCH;
        String layoutBuild = readLayoutBuildId(storeDir);
        if (layoutBuild == null) return StoreState.MISMATCH;
        if (entry.buildId != null && !entry.buildId.equals(layoutBuild)) return StoreState.MISMATCH;
        String wantHeader = formatHeader(entry.storeFormat, layoutBuild);
        String[] headers = storeHeadersForDir(storeDir);
        if (headers == null) return StoreState.MISMATCH;
        for (String h : headers) {
            if (!wantHeader.equals(h)) return StoreState.MISMATCH;
        }
        return StoreState.OK;
    }

    /** Computes per-version disk usage without following symlinks. */
    static Usage usage(File files, String id) {
        validateId(id);
        File rootDir = root(files, id);
        long storeBytes = 0;
        long rwBytes = 0;
        if (isRealDirectory(rootDir.toPath())) {
            File[] children = rootDir.listFiles();
            if (children != null) {
                for (File child : children) {
                    if (RW.equals(child.getName())) {
                        rwBytes += treeBytes(child.toPath());
                    } else if (!TMPFS.equals(child.getName()) && !INSTANCE_LOG.equals(child.getName())) {
                        storeBytes += treeBytes(child.toPath());
                    }
                }
            }
        }
        long zipBytes = fileBytes(zip(files, id).toPath())
                + fileBytes(zipPart(files, id).toPath())
                + fileBytes(zipPartState(files, id).toPath())
                + fileBytes(zipPartStateTmp(files, id).toPath());
        return new Usage(storeBytes, rwBytes, zipBytes);
    }

    /** M10-02: the apps the user installed in the guest (its /data/app), for the home screen's
     * card: each package directory, under the install session's {@code ~~…} directory or not. */
    static int installedApps(File files, String id) {
        File app = new File(new File(rw(files, id), "data"), "app");
        if (!isRealDirectory(app.toPath())) return 0;
        int n = 0;
        File[] children = app.listFiles();
        if (children == null) return 0;
        for (File child : children) {
            if (!isRealDirectory(child.toPath())) continue;
            if (!child.getName().startsWith("~~")) {
                n++;
                continue;
            }
            File[] packages = child.listFiles();
            if (packages == null) continue;
            for (File p : packages) if (isRealDirectory(p.toPath())) n++;
        }
        return n;
    }

    static Info inspect(File files, Catalog.Entry entry, String refusedStoreName) {
        String cur = currentStore(files, entry.id);
        StoreState state = storeState(files, entry, refusedStoreName);
        boolean kept = isRealRegularFile(zip(files, entry.id).toPath());
        boolean part = isRealRegularFile(zipPart(files, entry.id).toPath());
        return new Info(entry, state, cur, kept, part, usage(files, entry.id));
    }

    static List<Info> inspectAll(File files, Catalog catalog, String refusedId, String refusedStore) {
        List<Info> list = new ArrayList<>();
        for (Catalog.Entry entry : catalog.all()) {
            String refused = entry.id.equals(refusedId) ? refusedStore : null;
            list.add(inspect(files, entry, refused));
        }
        return Collections.unmodifiableList(list);
    }

    /** Lists all ids either known in catalog (with any disk presence) or present under files/systems/. */
    static List<String> allPresentIds(File files, Catalog catalog) {
        Set<String> ids = new LinkedHashSet<>();
        if (catalog != null) {
            for (Catalog.Entry e : catalog.all()) {
                if (isRealDirectory(root(files, e.id).toPath())
                        || isRealRegularFile(zip(files, e.id).toPath())
                        || isRealRegularFile(zipPart(files, e.id).toPath())) {
                    ids.add(e.id);
                }
            }
        }
        ids.addAll(diskIds(files));
        return new ArrayList<>(ids);
    }

    static boolean isRealDirectory(Path path) {
        try {
            BasicFileAttributes a = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return a.isDirectory() && !a.isSymbolicLink();
        } catch (IOException error) {
            return false;
        }
    }

    static boolean isRealRegularFile(Path path) {
        try {
            BasicFileAttributes a = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return a.isRegularFile() && !a.isSymbolicLink();
        } catch (IOException error) {
            return false;
        }
    }

    static long fileBytes(Path path) {
        try {
            BasicFileAttributes a = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return a.isRegularFile() ? a.size() : 0;
        } catch (IOException error) {
            return 0;
        }
    }

    static long treeBytes(Path root) {
        BasicFileAttributes a;
        try {
            a = Files.readAttributes(root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException error) {
            return 0;
        }
        if (a.isSymbolicLink()) return 0;
        if (a.isRegularFile()) return a.size();
        if (!a.isDirectory()) return 0;
        long total = 0;
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
            for (Path child : stream) total += treeBytes(child);
        } catch (IOException | DirectoryIteratorException ignored) {
            return total;
        }
        return total;
    }

    private static String readFirstLineNoFollow(Path path, int maxLineBytes) {
        try {
            BasicFileAttributes a = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!a.isRegularFile() || a.isSymbolicLink()) return null;
            try (SeekableByteChannel ch = Files.newByteChannel(path,
                    StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer buf = ByteBuffer.allocate(maxLineBytes + 1);
                while (buf.hasRemaining()) {
                    int n = ch.read(buf);
                    if (n < 0) break;
                    if (n == 0) continue;
                }
                int len = buf.position();
                byte[] bytes = buf.array();
                int end = 0;
                while (end < len && bytes[end] != '\n') end++;
                if (end >= len || end > maxLineBytes) return null;
                return new String(bytes, 0, end, StandardCharsets.UTF_8);
            }
        } catch (IOException error) {
            return null;
        }
    }

    private static byte[] readNoFollow(Path path, int maxBytes) {
        try {
            BasicFileAttributes a = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!a.isRegularFile() || a.isSymbolicLink()) return null;
            try (SeekableByteChannel ch = Files.newByteChannel(path,
                    StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                ByteBuffer buf = ByteBuffer.allocate(4096);
                while (out.size() <= maxBytes) {
                    buf.clear();
                    int limit = Math.min(buf.capacity(), maxBytes + 1 - out.size());
                    buf.limit(limit);
                    int n = ch.read(buf);
                    if (n < 0) break;
                    if (n == 0) continue;
                    out.write(buf.array(), 0, n);
                }
                if (out.size() > maxBytes) return null;
                return out.toByteArray();
            }
        } catch (IOException error) {
            return null;
        }
    }

    private static byte[] normalizeJsonWhitespace(byte[] raw) {
        byte[] json = raw.clone();
        boolean quoted = false;
        for (int i = 0; i < json.length; i++) {
            byte c = json[i];
            if (quoted && c == '\\') i++;
            else if (c == '"') quoted = !quoted;
            else if (!quoted && (c == '\r' || c == '\n' || c == '\t')) json[i] = ' ';
        }
        return json;
    }

    private static String quoteJson(String text) {
        StringBuilder sb = new StringBuilder(text.length() + 2);
        sb.append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\') sb.append('\\').append(c);
            else if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
            else sb.append(c);
        }
        sb.append('"');
        return sb.toString();
    }
}
