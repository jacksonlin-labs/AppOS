package com.jacksonlin.labs.appos;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The bundled image descriptor. Its schema matches ukernel/unpack/src/descriptor.rs. */
final class Catalog {
    static final String DEFAULT_ID = "aosp34-arm64-r04";
    static final int MAX_BYTES = 64 * 1024;
    private static final String OFFICIAL = "https://dl.google.com/android/repository/";
    private static final List<String> KEYS = Arrays.asList(
            "id", "api", "release", "abi", "url", "size", "sha1", "license", "manifest",
            "status", "storeFormat", "sha256", "buildId", "indexes", "verifiedOn", "issue",
            "members");
    private static final List<String> INDEXES = Arrays.asList(
            "index.jsonl", "apex.jsonl", "ramdisk.jsonl", "kernel.jsonl");
    private static final List<String> MEMBERS = Arrays.asList(
            "build.prop", "ramdisk.img", "system.img", "kernel-ranchu");

    enum Status { VERIFIED, ADAPTING, UNTESTED }

    static final class Entry {
        final String id, release, abi, url, sha1, license, manifest;
        final int api, storeFormat;
        final long size;
        final Status status;
        final String sha256, buildId, issue;
        final Map<String, String> indexes;
        final List<String> verifiedOn;

        private Entry(Map<?, ?> fields) throws IOException {
            for (Object key : fields.keySet()) require(KEYS.contains(key), String.valueOf(key));
            id = string(fields, "id", true);
            require(id.matches("[a-z0-9][a-z0-9.-]{0,63}"), "id");
            api = (int) number(fields, "api", 1, 1000);
            release = string(fields, "release", true);
            abi = string(fields, "abi", true);
            require(abi.equals("arm64-v8a"), "abi");
            url = string(fields, "url", true);
            require(official(url, ".zip"), "url");
            size = number(fields, "size", 1, 8L * 1024 * 1024 * 1024);
            sha1 = string(fields, "sha1", true);
            require(sha1.matches("[0-9a-f]{40}"), "sha1");
            license = string(fields, "license", true);
            require(license.matches("[a-z0-9][a-z0-9-]{0,63}"), "license");
            manifest = string(fields, "manifest", true);
            require(official(manifest, ".xml"), "manifest");
            switch (string(fields, "status", true)) {
                case "verified": status = Status.VERIFIED; break;
                case "adapting": status = Status.ADAPTING; break;
                case "untested": status = Status.UNTESTED; break;
                default: throw new IOException("descriptor: status");
            }
            List<String> members = strings(fields, "members", false);
            if (members != null) {
                require(members.size() == MEMBERS.size(), "members");
                for (int i = 0; i < MEMBERS.size(); i++)
                    require(members.get(i).equals(abi + "/" + MEMBERS.get(i)), "members");
            }
            storeFormat = (int) number(fields, "storeFormat", 3, 3);
            boolean verified = status == Status.VERIFIED;
            sha256 = string(fields, "sha256", verified);
            require(sha256 == null || sha256.matches("[0-9a-f]{64}"), "sha256");
            buildId = string(fields, "buildId", verified);
            require(buildId == null || buildId.matches("[A-Za-z0-9._-]{1,64}"), "buildId");
            indexes = verified || fields.containsKey("indexes") ? readIndexes(fields.get("indexes")) : null;
            verifiedOn = strings(fields, "verifiedOn", verified);
            issue = string(fields, "issue", status == Status.ADAPTING);
            require(issue == null || issue.startsWith("https://"), "issue");
        }
    }

    private final List<Entry> entries;
    private final Map<String, Entry> byId;

    private Catalog(Map<String, Entry> byId) {
        this.byId = Collections.unmodifiableMap(byId);
        entries = Collections.unmodifiableList(new ArrayList<>(byId.values()));
    }

    static Catalog parse(byte[] bytes) throws IOException {
        require(bytes.length <= MAX_BYTES, "exceeds MAX_BYTES");
        // Ctl.Json also parses single-line frames. Normalize JSON whitespace between
        // tokens while leaving raw line breaks inside strings for the parser to reject.
        byte[] json = bytes.clone();
        boolean quoted = false;
        for (int i = 0; i < json.length; i++) {
            byte c = json[i];
            if (quoted && c == '\\') i++;
            else if (c == '"') quoted = !quoted;
            else if (!quoted && (c == '\r' || c == '\n')) json[i] = ' ';
        }
        Object value = Ctl.Json.parse(json, 0, json.length);
        require(value instanceof List, "expected array");
        List<?> values = (List<?>) value;
        require(!values.isEmpty() && values.size() <= 64, "expected 1..=64 entries");
        Map<String, Entry> entries = new LinkedHashMap<>();
        for (Object item : values) {
            require(item instanceof Map, "entry must be object");
            Entry entry = new Entry((Map<?, ?>) item);
            require(entries.put(entry.id, entry) == null, "duplicate id " + entry.id);
        }
        return new Catalog(entries);
    }

    List<Entry> all() { return entries; }

    Entry get(String id) {
        Entry entry = byId.get(id);
        if (entry == null) throw new IllegalArgumentException("descriptor: unknown id " + id);
        return entry;
    }

    Entry byDefault() { return get(DEFAULT_ID); }

    private static void require(boolean valid, String field) throws IOException {
        if (!valid) throw new IOException("descriptor: " + field);
    }

    private static String string(Map<?, ?> fields, String name, boolean required) throws IOException {
        if (!required && !fields.containsKey(name)) return null;
        Object value = fields.get(name);
        require(value instanceof String, name);
        return (String) value;
    }

    private static long number(Map<?, ?> fields, String name, long min, long max) throws IOException {
        Object value = fields.get(name);
        require(value instanceof Long, name);
        long number = (Long) value;
        require(number >= min && number <= max, name);
        return number;
    }

    private static List<String> strings(Map<?, ?> fields, String name, boolean required) throws IOException {
        if (!required && !fields.containsKey(name)) return null;
        Object value = fields.get(name);
        require(value instanceof List, name);
        List<String> strings = new ArrayList<>();
        for (Object item : (List<?>) value) {
            require(item instanceof String, name);
            strings.add((String) item);
        }
        return Collections.unmodifiableList(strings);
    }

    private static Map<String, String> readIndexes(Object value) throws IOException {
        require(value instanceof Map, "indexes");
        Map<?, ?> fields = (Map<?, ?>) value;
        require(fields.size() == INDEXES.size(), "indexes");
        Map<String, String> indexes = new LinkedHashMap<>();
        for (String file : INDEXES) {
            Object digest = fields.get(file);
            require(digest instanceof String && ((String) digest).matches("[0-9a-f]{64}"), "indexes");
            indexes.put(file, (String) digest);
        }
        return Collections.unmodifiableMap(indexes);
    }

    private static boolean official(String url, String suffix) {
        if (url.length() > 512 || !url.startsWith(OFFICIAL) || !url.endsWith(suffix)) return false;
        String path = url.substring(OFFICIAL.length());
        return !path.contains("..") && !path.contains("//") && path.matches("[A-Za-z0-9._/-]*");
    }
}
