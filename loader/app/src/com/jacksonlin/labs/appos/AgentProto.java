package com.jacksonlin.labs.appos;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * Pure logic for pipe:appos.agent v1, without I/O or Android imports. The pipe has no
 * authentication: any guest process can impersonate the agent. Hosts whitelist guest
 * messages, re-encode validated messages canonically, and disconnect on the first BAD.
 *
 * <p>Wire specification, both directions: u32 little-endian length N followed by N
 * payload bytes, 1 <= N <= MSG_MAX (1024). Arbitrary chunking, including split prefixes,
 * is allowed. GuestReader buffers at most 4 + MSG_MAX bytes; any BAD poisons it forever.
 * Error reasons never contain payload text. Payload is strict UTF-8 without raw LF
 * (0x0a), CR (0x0d), or NUL; exactly one JSON object, no duplicate keys, container depth
 * <= 4. Exact key sets and JSON types are required. Integers have no fraction/exponent.
 *
 * <p>Guest -> host whitelist, in canonical key order:
 * {"type":"hello","version":V}, integer V in 1..2147483647;
 * {"type":"net-state","registered":B,"validated":B}, JSON booleans.
 * Host -> guest, in canonical key order:
 * {"type":"net","up":true,"metered":B,"mtu":M}, integer M in 1280..65535;
 * {"type":"net","up":false};
 * {"type":"probe","http":S1,"https":S2}. Each string is empty (delete the setting,
 * use the image default), or <= 512 UTF-8 bytes beginning with http:// (S1) or https://
 * (S2). After the scheme allow only ASCII 0x21..0x7e, excluding quote and backslash;
 * the host before the first slash must be nonempty.
 * {"type":"scan","path":P}; {"type":"delete","path":P}; {"type":"scan-all"}.
 * P is a volume-relative UTF-8 path of 1..768 bytes, without empty, dot or dot-dot
 * components. Its first component is a 1..5 digit ASCII user id, without leading zeroes
 * except "0". Characters below 0x20, DEL, quote and backslash are forbidden; other
 * UTF-8 and spaces are allowed. Unknown types, missing/extra keys,
 * or wrong JSON types are BAD. Canonical encoding uses the listed key orders without
 * whitespace and includes the length prefix, with no newline. Host payloads must also
 * fit MSG_MAX. Shared normative bytes: loader/app/test/fixtures/agent/samples.txt.
 */
final class AgentProto {
    private AgentProto() {}

    static final String PIPE = "appos.agent";
    static final int MSG_MAX = 1024, URL_MAX = 512, MEDIA_PATH_MAX = 768;

    enum Bad { LENGTH, UTF8, CONTROL, JSON, SCHEMA }

    /** Reason-only exception: safe for one-line logs. */
    static final class ProtocolException extends Exception {
        final Bad reason;
        ProtocolException(Bad reason) { super(reason.name()); this.reason = reason; }
    }

    static final class GuestMsg {
        enum Kind { HELLO, NET_STATE }
        final Kind kind;
        final int version;
        final boolean registered, validated;
        private GuestMsg(Kind kind, int version, boolean registered, boolean validated) {
            this.kind = kind; this.version = version;
            this.registered = registered; this.validated = validated;
        }
        static GuestMsg hello(int version) { return new GuestMsg(Kind.HELLO, version, false, false); }
        static GuestMsg netState(boolean registered, boolean validated) {
            return new GuestMsg(Kind.NET_STATE, 0, registered, validated);
        }
    }

    static final class HostMsg {
        enum Kind { NET_UP, NET_DOWN, PROBE, SCAN, DELETE, SCAN_ALL }
        final Kind kind;
        final boolean metered;
        final int mtu;
        final String http, https, path;
        private HostMsg(Kind kind, boolean metered, int mtu, String http, String https, String path) {
            this.kind = kind; this.metered = metered; this.mtu = mtu;
            this.http = http; this.https = https; this.path = path;
        }
    }

    static final class GuestReader {
        private final byte[] buffer = new byte[4 + MSG_MAX];
        private int have, length;
        private boolean poisoned;
        boolean poisoned() { return poisoned; }

        void push(byte[] data, int off, int len, List<Object> out) {
            if (off < 0 || len < 0 || off > data.length - len) throw new IndexOutOfBoundsException();
            int end = off + len;
            while (off < end && !poisoned) {
                int target = have < 4 ? 4 : 4 + length;
                int take = Math.min(target - have, end - off);
                System.arraycopy(data, off, buffer, have, take);
                off += take; have += take;
                if (have < 4) continue;
                if (length == 0) {
                    long n = (buffer[0] & 255L) | (buffer[1] & 255L) << 8
                            | (buffer[2] & 255L) << 16 | (buffer[3] & 255L) << 24;
                    if (n == 0 || n > MSG_MAX) {
                        poisoned = true; out.add(Bad.LENGTH); return;
                    }
                    length = (int) n;
                }
                if (have == 4 + length) {
                    try { out.add(decodeGuestPayload(buffer, 4, length)); }
                    catch (ProtocolException error) { poisoned = true; out.add(error.reason); }
                    have = 0; length = 0;
                }
            }
        }
    }

    private static ProtocolException bad(Bad reason) { return new ProtocolException(reason); }

    private static Map<?, ?> object(byte[] payload, int off, int len) throws ProtocolException {
        if (len == 0 || len > MSG_MAX) throw bad(Bad.LENGTH);
        try {
            StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(payload, off, len));
        } catch (CharacterCodingException error) { throw bad(Bad.UTF8); }
        for (int i = off; i < off + len; i++) {
            if (payload[i] == 0 || payload[i] == 10 || payload[i] == 13) throw bad(Bad.CONTROL);
        }
        // Limit nesting before the shared JSON parser (which otherwise allows depth 16).
        int depth = 0;
        boolean quoted = false, escaped = false;
        for (int i = off; i < off + len; i++) {
            byte b = payload[i];
            if (quoted) {
                if (escaped) escaped = false;
                else if (b == '\\') escaped = true;
                else if (b == '"') quoted = false;
            } else {
                if (b == '"') quoted = true;
                else if (b == '{' || b == '[') { if (++depth > 4) throw bad(Bad.JSON); }
                else if (b == '}' || b == ']') depth = Math.max(0, depth - 1);
            }
        }
        Object value;
        try { value = Ctl.Json.parse(payload, off, len); }
        catch (Ctl.FrameException error) { throw bad(Bad.JSON); }
        if (!(value instanceof Map)) throw bad(Bad.JSON);
        return (Map<?, ?>) value;
    }

    private static boolean keys(Map<?, ?> v, String... names) {
        if (v.size() != names.length) return false;
        for (String name : names) if (!v.containsKey(name)) return false;
        return true;
    }

    static GuestMsg decodeGuestPayload(byte[] payload) throws ProtocolException {
        return decodeGuestPayload(payload, 0, payload.length);
    }

    private static GuestMsg decodeGuestPayload(byte[] payload, int off, int len) throws ProtocolException {
        Map<?, ?> v = object(payload, off, len);
        if ("hello".equals(v.get("type")) && keys(v, "type", "version")) {
            Object version = v.get("version");
            if (version instanceof Long && (Long) version >= 1 && (Long) version <= Integer.MAX_VALUE)
                return GuestMsg.hello(((Long) version).intValue());
        } else if ("net-state".equals(v.get("type")) && keys(v, "type", "registered", "validated")) {
            if (v.get("registered") instanceof Boolean && v.get("validated") instanceof Boolean)
                return GuestMsg.netState((Boolean) v.get("registered"), (Boolean) v.get("validated"));
        }
        throw bad(Bad.SCHEMA);
    }

    private static byte[] frame(String json) {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        if (body.length > MSG_MAX) return null;
        byte[] out = new byte[4 + body.length];
        for (int i = 0; i < 4; i++) out[i] = (byte) (body.length >>> (8 * i));
        System.arraycopy(body, 0, out, 4, body.length);
        return out;
    }

    /** Caller supplies a validated message; an invalid version throws. */
    static byte[] encodeGuest(GuestMsg m) {
        if (m.kind == GuestMsg.Kind.HELLO) {
            if (m.version < 1) throw new IllegalArgumentException("invalid version");
            return frame("{\"type\":\"hello\",\"version\":" + m.version + "}");
        }
        return frame("{\"type\":\"net-state\",\"registered\":" + m.registered
                + ",\"validated\":" + m.validated + "}");
    }

    static boolean probeUrlOk(boolean https, String s) {
        if (s == null) return false;
        if (s.isEmpty()) return true;
        String scheme = https ? "https://" : "http://";
        // Only ASCII can pass, so the character limit equals the UTF-8 byte limit.
        if (s.length() > URL_MAX || !s.startsWith(scheme) || s.length() == scheme.length()
                || s.charAt(scheme.length()) == '/') return false;
        for (int i = scheme.length(); i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x21 || c > 0x7e || c == '"' || c == '\\') return false;
        }
        return true;
    }

    /** A volume-relative media path whose canonical JSON needs no escaping. */
    static boolean mediaPathOk(String p) {
        if (p == null || p.isEmpty() || p.getBytes(StandardCharsets.UTF_8).length > MEDIA_PATH_MAX) return false;
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c < 0x20 || c == 0x7f || c == '"' || c == '\\') return false;
            // Java strings must represent valid UTF-8, just like Rust's str.
            if (Character.isHighSurrogate(c)) {
                if (++i >= p.length() || !Character.isLowSurrogate(p.charAt(i))) return false;
            } else if (Character.isLowSurrogate(c)) return false;
        }
        String[] parts = p.split("/", -1);
        String user = parts[0];
        if (user.isEmpty() || user.length() > 5 || (user.length() > 1 && user.charAt(0) == '0')) return false;
        for (int i = 0; i < user.length(); i++)
            if (user.charAt(i) < '0' || user.charAt(i) > '9') return false;
        for (String part : parts)
            if (part.isEmpty() || part.equals(".") || part.equals("..")) return false;
        return true;
    }

    static byte[] encodeScan(String path) {
        if (!mediaPathOk(path)) return null;
        return frame("{\"type\":\"scan\",\"path\":\"" + path + "\"}");
    }
    static byte[] encodeDelete(String path) {
        if (!mediaPathOk(path)) return null;
        return frame("{\"type\":\"delete\",\"path\":\"" + path + "\"}");
    }
    static byte[] encodeScanAll() { return frame("{\"type\":\"scan-all\"}"); }

    static byte[] encodeNetUp(boolean metered, int mtu) {
        if (mtu < 1280 || mtu > 65535) return null;
        return frame("{\"type\":\"net\",\"up\":true,\"metered\":" + metered + ",\"mtu\":" + mtu + "}");
    }
    static byte[] encodeNetDown() { return frame("{\"type\":\"net\",\"up\":false}"); }
    static byte[] encodeProbe(String http, String https) {
        if (!probeUrlOk(false, http) || !probeUrlOk(true, https)) return null;
        return frame("{\"type\":\"probe\",\"http\":\"" + http + "\",\"https\":\"" + https + "\"}");
    }

    static HostMsg decodeHostPayload(byte[] payload) throws ProtocolException {
        Map<?, ?> v = object(payload, 0, payload.length);
        if ("net".equals(v.get("type"))) {
            if (Boolean.FALSE.equals(v.get("up")) && keys(v, "type", "up"))
                return new HostMsg(HostMsg.Kind.NET_DOWN, false, 0, null, null, null);
            if (Boolean.TRUE.equals(v.get("up")) && keys(v, "type", "up", "metered", "mtu")) {
                Object mtu = v.get("mtu"), metered = v.get("metered");
                if (metered instanceof Boolean && mtu instanceof Long && (Long) mtu >= 1280 && (Long) mtu <= 65535)
                    return new HostMsg(HostMsg.Kind.NET_UP, (Boolean) metered, ((Long) mtu).intValue(), null, null, null);
            }
        } else if ("probe".equals(v.get("type")) && keys(v, "type", "http", "https")) {
            Object http = v.get("http"), https = v.get("https");
            if (http instanceof String && https instanceof String
                    && probeUrlOk(false, (String) http) && probeUrlOk(true, (String) https))
                return new HostMsg(HostMsg.Kind.PROBE, false, 0, (String) http, (String) https, null);
        } else if (("scan".equals(v.get("type")) || "delete".equals(v.get("type"))) && keys(v, "type", "path")) {
            Object path = v.get("path");
            if (path instanceof String && mediaPathOk((String) path))
                return new HostMsg("scan".equals(v.get("type")) ? HostMsg.Kind.SCAN : HostMsg.Kind.DELETE,
                        false, 0, null, null, (String) path);
        } else if ("scan-all".equals(v.get("type")) && keys(v, "type")) {
            return new HostMsg(HostMsg.Kind.SCAN_ALL, false, 0, null, null, null);
        }
        throw bad(Bad.SCHEMA);
    }
}
