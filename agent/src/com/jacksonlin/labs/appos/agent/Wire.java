package com.jacksonlin.labs.appos.agent;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The agent's side of `pipe:appos.agent` messages v1 (docs/12 §5.2). The normative definition
 * and the host's strict checker are appos_proto::agent / the App's AgentProto; this is the
 * guest's copy, kept small:
 *
 * <p>Frame: u32 little-endian length N (1..MSG_MAX), then N bytes of one JSON object on one
 * line, UTF-8. The agent sends only {"type":"hello","version":V} and
 * {"type":"net-state","registered":B,"validated":B}, in canonical form (keys in this order, no
 * whitespace): anything else would make the host hang up. It receives
 * {"type":"net","up":true,"metered":B,"mtu":M}, {"type":"net","up":false} and
 * {"type":"probe","http":S,"https":S}, {"type":"scan","path":P},
 * {"type":"delete","path":P} and {"type":"scan-all"}. Media paths are volume-relative,
 * 1..768 UTF-8 bytes, starting with a 1..5 digit ASCII user id (no leading zeroes except
 * "0"), without empty, dot or dot-dot components, controls below 0x20, DEL, quote or
 * backslash. Other UTF-8 and spaces are allowed.
 */
final class Wire {
    private Wire() {}

    static final int MSG_MAX = 1024;
    static final int MEDIA_PATH_MAX = 768;

    static byte[] frame(String json) {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[4 + body.length];
        int n = body.length;
        out[0] = (byte) n;
        out[1] = (byte) (n >>> 8);
        out[2] = (byte) (n >>> 16);
        out[3] = (byte) (n >>> 24);
        System.arraycopy(body, 0, out, 4, n);
        return out;
    }

    static byte[] hello(int version) {
        return frame("{\"type\":\"hello\",\"version\":" + version + "}");
    }

    static byte[] netState(boolean registered, boolean validated) {
        return frame("{\"type\":\"net-state\",\"registered\":" + registered + ",\"validated\":" + validated + "}");
    }

    /** One message from the host. */
    static final class HostMsg {
        enum Kind { NET_UP, NET_DOWN, PROBE, SCAN, DELETE, SCAN_ALL }
        final Kind kind;
        final boolean metered;
        final int mtu;
        final String http;
        final String https;
        final String path;
        private HostMsg(Kind kind, boolean metered, int mtu, String http, String https, String path) {
            this.kind = kind;
            this.metered = metered;
            this.mtu = mtu;
            this.http = http;
            this.https = https;
            this.path = path;
        }
    }

    /** A payload from the host; null when it is not a supported message. */
    static HostMsg parse(byte[] payload) {
        Map<String, Object> o;
        try {
            o = new Parser(new String(payload, StandardCharsets.UTF_8)).object();
        } catch (RuntimeException bad) {
            return null;
        }
        Object type = o.get("type");
        if ("net".equals(type)) {
            Object up = o.get("up");
            if (Boolean.FALSE.equals(up) && o.size() == 2) return new HostMsg(HostMsg.Kind.NET_DOWN, false, 0, null, null, null);
            Object metered = o.get("metered");
            Object mtu = o.get("mtu");
            if (Boolean.TRUE.equals(up) && metered instanceof Boolean && mtu instanceof Long && o.size() == 4) {
                long m = (Long) mtu;
                if (m < 1280 || m > 65535) return null;
                return new HostMsg(HostMsg.Kind.NET_UP, (Boolean) metered, (int) m, null, null, null);
            }
            return null;
        }
        if ("probe".equals(type)) {
            Object http = o.get("http");
            Object https = o.get("https");
            if (!(http instanceof String) || !(https instanceof String) || o.size() != 3) return null;
            if (!urlOk((String) http, "http://") || !urlOk((String) https, "https://")) return null;
            return new HostMsg(HostMsg.Kind.PROBE, false, 0, (String) http, (String) https, null);
        }
        if ("scan".equals(type) || "delete".equals(type)) {
            Object path = o.get("path");
            if (!(path instanceof String) || o.size() != 2 || !mediaPathOk((String) path)) return null;
            return new HostMsg("scan".equals(type) ? HostMsg.Kind.SCAN : HostMsg.Kind.DELETE,
                    false, 0, null, null, (String) path);
        }
        if ("scan-all".equals(type) && o.size() == 1)
            return new HostMsg(HostMsg.Kind.SCAN_ALL, false, 0, null, null, null);
        return null;
    }

    /** "" (the image's default) or scheme + a non-empty host part of printable ASCII. */
    static boolean urlOk(String s, String scheme) {
        if (s.isEmpty()) return true;
        if (s.length() > 512 || !s.startsWith(scheme) || s.length() == scheme.length()) return false;
        if (s.charAt(scheme.length()) == '/') return false;
        for (int i = 0; i < s.length(); i++) {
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

    /** A flat JSON object: string, boolean and integer values only. */
    private static final class Parser {
        private final String s;
        private int at;
        Parser(String s) { this.s = s; }

        Map<String, Object> object() {
            Map<String, Object> out = new LinkedHashMap<String, Object>();
            expect('{');
            if (peek() == '}') { at++; return end(out); }
            while (true) {
                String key = string();
                expect(':');
                if (out.put(key, value()) != null) throw new IllegalArgumentException("duplicate");
                char c = next();
                if (c == '}') return end(out);
                if (c != ',') throw new IllegalArgumentException("comma");
            }
        }

        private Map<String, Object> end(Map<String, Object> out) {
            if (at != s.length()) throw new IllegalArgumentException("trailing");
            return out;
        }

        private Object value() {
            char c = peek();
            if (c == '"') return string();
            if (s.startsWith("true", at)) { at += 4; return Boolean.TRUE; }
            if (s.startsWith("false", at)) { at += 5; return Boolean.FALSE; }
            int start = at;
            if (c == '-') at++;
            while (at < s.length() && Character.isDigit(s.charAt(at)) && at - start < 12) at++;
            if (at == start || (at == start + 1 && c == '-')) throw new IllegalArgumentException("value");
            return Long.parseLong(s.substring(start, at));
        }

        private String string() {
            expect('"');
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = next();
                if (c == '"') return b.toString();
                if (c < 0x20) throw new IllegalArgumentException("control");
                if (c != '\\') { b.append(c); continue; }
                char e = next();
                switch (e) {
                    case '"': case '\\': case '/': b.append(e); break;
                    case 'n': b.append('\n'); break;
                    case 't': b.append('\t'); break;
                    case 'r': b.append('\r'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'u':
                        if (at + 4 > s.length()) throw new IllegalArgumentException("escape");
                        b.append((char) Integer.parseInt(s.substring(at, at + 4), 16));
                        at += 4;
                        break;
                    default: throw new IllegalArgumentException("escape");
                }
            }
        }

        private char peek() {
            if (at >= s.length()) throw new IllegalArgumentException("end");
            return s.charAt(at);
        }
        private char next() { char c = peek(); at++; return c; }
        private void expect(char c) { if (next() != c) throw new IllegalArgumentException("expected " + c); }
    }
}
