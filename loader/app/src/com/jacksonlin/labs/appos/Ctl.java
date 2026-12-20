package com.jacksonlin.labs.appos;

import java.io.EOFException;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Control channel from docs/12 §6.2, independent of the Android transport.
 * loader/app/test/fixtures/ctl/samples.txt is the normative byte specification,
 * shared with ukernel/proto/src/ctl.rs.
 *
 * <p>The frame layer and Session above use no Android class (the JVM tests run them); the
 * Android transport at the end (LocalServerSocket, SO_PEERCRED, SCM_RIGHTS through
 * LocalSocket) and the release-smoke walk do. The service is treated as a peer of this uid,
 * but what comes back on the streams it hands out (the guest's adbd, a guest pipe) is the
 * guest's and untrusted.
 */
final class Ctl {
    private Ctl() {}

    static final int FRAME_MAX = 65536, DEPTH_MAX = 16;
    static final long ID_MAX = (1L << 53) - 1;

    enum ErrorClass {
        SHORT, LENGTH, NEWLINE, UTF8, JSON, OBJECT, DEPTH, ID, KIND, FD;
        String word() { return name().toLowerCase(java.util.Locale.ROOT); }
    }

    static final class FrameException extends IOException {
        final ErrorClass cls;
        FrameException(ErrorClass cls, String detail) { super(cls.word() + ": " + detail); this.cls = cls; }
    }

    static final class Json {
        static final Object NULL = new Object();
        private final String text;
        private int at;
        private Json(String text) { this.text = text; }

        static Object parse(byte[] utf8, int off, int len) throws FrameException {
            String text;
            try {
                text = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(utf8, off, len)).toString();
            } catch (CharacterCodingException error) {
                throw new FrameException(ErrorClass.UTF8, "invalid UTF-8");
            }
            Json parser = new Json(text);
            Object value = parser.value(0);
            parser.space();
            if (parser.at != text.length()) throw parser.bad("trailing bytes");
            return value;
        }

        private FrameException bad(String detail) { return new FrameException(ErrorClass.JSON, detail); }
        private char peek() { return at < text.length() ? text.charAt(at) : '\0'; }
        private boolean eat(char c) {
            if (at < text.length() && text.charAt(at) == c) { at++; return true; }
            return false;
        }
        private void need(char c) throws FrameException { if (!eat(c)) throw bad("expected " + c); }
        private void space() { while (peek() == ' ' || peek() == '\t') at++; }
        private static boolean digit(char c) { return c >= '0' && c <= '9'; }

        private Object value(int depth) throws FrameException {
            space();
            char c = peek();
            if ((c == '{' || c == '[') && depth == DEPTH_MAX)
                throw new FrameException(ErrorClass.DEPTH, "nesting exceeds " + DEPTH_MAX);
            if (eat('{')) {
                LinkedHashMap<String, Object> fields = new LinkedHashMap<String, Object>();
                space();
                if (eat('}')) return fields;
                do {
                    space();
                    String key = string();
                    space(); need(':');
                    Object v = value(depth + 1);
                    if (fields.containsKey(key)) throw bad("duplicate key");
                    fields.put(key, v);
                    space();
                    if (eat('}')) return fields;
                    need(',');
                } while (true);
            }
            if (eat('[')) {
                List<Object> items = new ArrayList<Object>();
                space();
                if (eat(']')) return items;
                do {
                    items.add(value(depth + 1));
                    space();
                    if (eat(']')) return items;
                    need(',');
                } while (true);
            }
            if (c == '"') return string();
            if (c == 't') { literal("true"); return Boolean.TRUE; }
            if (c == 'f') { literal("false"); return Boolean.FALSE; }
            if (c == 'n') { literal("null"); return NULL; }
            if (c == '-' || digit(c)) return number();
            throw bad("expected value");
        }

        private void literal(String s) throws FrameException {
            if (!text.startsWith(s, at)) throw bad("invalid literal");
            at += s.length();
        }

        private Object number() throws FrameException {
            int start = at;
            eat('-');
            if (eat('0')) {
                if (digit(peek())) throw bad("leading zero");
            } else {
                if (peek() < '1' || peek() > '9') throw bad("expected digit");
                while (digit(peek())) at++;
            }
            boolean integer = true;
            if (eat('.')) {
                integer = false;
                if (!digit(peek())) throw bad("empty fraction");
                while (digit(peek())) at++;
            }
            if (eat('e') || eat('E')) {
                integer = false;
                if (!eat('+')) eat('-');
                if (!digit(peek())) throw bad("empty exponent");
                while (digit(peek())) at++;
            }
            String token = text.substring(start, at);
            if (integer) {
                try { return Long.valueOf(token); } catch (NumberFormatException overflow) { /* try finite double */ }
            }
            try {
                double v = Double.parseDouble(token);
                if (Double.isInfinite(v) || Double.isNaN(v)) throw bad("non-finite number");
                return Double.valueOf(v);
            } catch (NumberFormatException error) { throw bad("invalid number"); }
        }

        private char hexChar() throws FrameException {
            if (text.length() - at < 4) throw bad("short unicode escape");
            int n = 0;
            for (int i = 0; i < 4; i++) {
                char c = text.charAt(at++);
                int d = c >= '0' && c <= '9' ? c - '0'
                        : c >= 'a' && c <= 'f' ? c - 'a' + 10
                        : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
                if (d < 0) throw bad("invalid unicode escape");
                n = n * 16 + d;
            }
            return (char) n;
        }

        private String string() throws FrameException {
            need('"');
            StringBuilder s = new StringBuilder();
            while (at < text.length()) {
                char c = text.charAt(at++);
                if (c == '"') return s.toString();
                if (c < 0x20) throw bad("raw control character");
                if (c != '\\') { s.append(c); continue; }
                if (at == text.length()) throw bad("short escape");
                c = text.charAt(at++);
                switch (c) {
                    case '"': case '\\': case '/': s.append(c); break;
                    case 'b': s.append('\b'); break;
                    case 'f': s.append('\f'); break;
                    case 'n': s.append('\n'); break;
                    case 'r': s.append('\r'); break;
                    case 't': s.append('\t'); break;
                    case 'u':
                        char first = hexChar();
                        if (Character.isHighSurrogate(first)) {
                            need('\\'); need('u');
                            char second = hexChar();
                            if (!Character.isLowSurrogate(second)) throw bad("unpaired surrogate");
                            s.append(first).append(second);
                        } else {
                            if (Character.isLowSurrogate(first)) throw bad("unpaired surrogate");
                            s.append(first);
                        }
                        break;
                    default: throw bad("invalid escape");
                }
            }
            throw bad("unterminated string");
        }

        static byte[] encode(Object value) {
            StringBuilder out = new StringBuilder();
            append(out, value);
            return out.toString().getBytes(StandardCharsets.UTF_8);
        }

        private static void append(StringBuilder out, Object value) {
            if (value == null || value == NULL) out.append("null");
            else if (value instanceof String) quote(out, (String) value);
            else if (value instanceof Boolean || value instanceof Long || value instanceof Integer
                    || value instanceof Short || value instanceof Byte) out.append(value);
            else if (value instanceof Double) {
                double v = (Double) value;
                out.append(Double.isNaN(v) || Double.isInfinite(v) ? "null" : Double.toString(v));
            } else if (value instanceof List) {
                out.append('[');
                boolean comma = false;
                for (Object item : (List<?>) value) {
                    if (comma) out.append(',');
                    append(out, item); comma = true;
                }
                out.append(']');
            } else if (value instanceof Map) {
                out.append('{');
                boolean comma = false;
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                    if (!(entry.getKey() instanceof String)) throw new IllegalArgumentException("JSON key must be a string");
                    if (comma) out.append(',');
                    quote(out, (String) entry.getKey()); out.append(':'); append(out, entry.getValue()); comma = true;
                }
                out.append('}');
            } else throw new IllegalArgumentException("unsupported JSON value");
        }

        private static void quote(StringBuilder out, String s) {
            out.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': out.append("\\\""); break;
                    case '\\': out.append("\\\\"); break;
                    case '\b': out.append("\\b"); break;
                    case '\f': out.append("\\f"); break;
                    case '\n': out.append("\\n"); break;
                    case '\r': out.append("\\r"); break;
                    case '\t': out.append("\\t"); break;
                    default:
                        if (c < 0x20) {
                            out.append("\\u00").append("0123456789abcdef".charAt(c >>> 4))
                                    .append("0123456789abcdef".charAt(c & 15));
                        } else if (Character.isHighSurrogate(c)) {
                            if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1)))
                                out.append(c).append(s.charAt(++i));
                            else out.append('\ufffd');
                        } else out.append(Character.isLowSurrogate(c) ? '\ufffd' : c);
                }
            }
            out.append('"');
        }
    }

    enum Kind { REQUEST, REPLY, EVENT }

    static final class Header {
        final long id;
        final Kind kind;
        final boolean fd;
        final LinkedHashMap<String, Object> fields;
        private Header(long id, Kind kind, boolean fd, LinkedHashMap<String, Object> fields) {
            this.id = id; this.kind = kind; this.fd = fd; this.fields = fields;
        }
        String op() { return kind == Kind.REQUEST ? str("op") : null; }
        String event() { return kind == Kind.EVENT ? str("event") : null; }
        boolean ok() { return kind == Kind.REPLY && flag("ok", false); }
        String str(String key) { Object v = fields.get(key); return v instanceof String ? (String) v : null; }
        long num(String key, long dflt) { Object v = fields.get(key); return v instanceof Long ? (Long) v : dflt; }
        boolean flag(String key, boolean dflt) { Object v = fields.get(key); return v instanceof Boolean ? (Boolean) v : dflt; }

        private static Header build(long id, String key, Object value, Object... kv) {
            LinkedHashMap<String, Object> fields = new LinkedHashMap<String, Object>();
            fields.put("id", id); fields.put(key, value);
            if ((kv.length & 1) != 0) throw new IllegalArgumentException("expected key/value pairs");
            for (int i = 0; i < kv.length; i += 2) {
                if (!(kv[i] instanceof String) || fields.containsKey(kv[i]))
                    throw new IllegalArgumentException("invalid or duplicate key");
                fields.put((String) kv[i], normalize(kv[i + 1]));
            }
            try { return classify(fields); }
            catch (FrameException error) { throw new IllegalArgumentException(error); }
        }
        static Header request(long id, String op, Object... kv) { return build(id, "op", op, kv); }
        static Header ok(long id) { return build(id, "ok", true); }
        static Header okFd(long id) { return build(id, "ok", true, "fd", true); }
        static Header err(long id, int errno) { return build(id, "ok", false, "errno", errno, "error", errnoName(errno)); }
        static Header event(String name, Object... kv) { return build(0, "event", name, kv); }
    }

    /** DNS pure logic. Shared normative bytes: test/fixtures/dns/samples.txt. */
    static final class Dns {
        private Dns() {}

        static final int PORT = 53, QUERY_MAX = 1024, ANSWER_MAX = 16384;
        static final int UDP_MIN = 512, UDP_MAX = 4096, TIMEOUT_MS = 5000;
        static final int SERVFAIL = 2, FORMERR = 1, REFUSED = 5;
        static final String OP = "dns-query";

        /** Reason-only exception, containing no untrusted bytes. */
        static final class Bad extends Exception {
            final String reason;
            Bad(String reason) { super(reason); this.reason = reason; }
        }

        static final class Query {
            final int id, questionEnd, udpLimit;
            private Query(int id, int questionEnd, int udpLimit) {
                this.id = id; this.questionEnd = questionEnd; this.udpLimit = udpLimit;
            }
        }

        private static int word(byte[] b, int at) {
            return (b[at] & 255) << 8 | (b[at + 1] & 255);
        }

        static Query checkQuery(byte[] q) throws Bad {
            if (q.length < 12) throw new Bad("short");
            if (q.length > QUERY_MAX) throw new Bad("long");
            if ((q[2] & 0x80) != 0) throw new Bad("response");
            if (((q[2] >>> 3) & 15) != 0) throw new Bad("opcode");
            if (word(q, 4) != 1) throw new Bad("qdcount");
            int ar = word(q, 10);
            if (word(q, 6) != 0 || word(q, 8) != 0 || ar > 1) throw new Bad("counts");
            int at = 12;
            while (true) {
                if (at == q.length) throw new Bad("name");
                int len = q[at++] & 255;
                if ((len & 0xc0) != 0 || len > q.length - at) throw new Bad("name");
                at += len;
                if (at - 12 > 255) throw new Bad("name");
                if (len == 0) break;
            }
            if (q.length - at < 4) throw new Bad("name");
            int questionEnd = at + 4, udpLimit;
            if (ar == 0) {
                if (questionEnd != q.length) throw new Bad("trailing");
                udpLimit = UDP_MIN;
            } else {
                at = questionEnd;
                if (q.length - at < 11 || q[at] != 0 || word(q, at + 1) != 41)
                    throw new Bad("opt");
                if (at + 11 + word(q, at + 9) != q.length) throw new Bad("opt");
                udpLimit = Math.max(UDP_MIN, Math.min(UDP_MAX, word(q, at + 3)));
            }
            return new Query(word(q, 0), questionEnd, udpLimit);
        }

        private static byte[] header(int id, int byte2, int byte3, boolean question) {
            byte[] out = new byte[12];
            out[0] = (byte) (id >>> 8); out[1] = (byte) id;
            out[2] = (byte) byte2; out[3] = (byte) byte3;
            out[5] = (byte) (question ? 1 : 0);
            return out;
        }

        private static byte[] withQuestion(byte[] h, byte[] q, Query query) {
            byte[] out = Arrays.copyOf(h, query.questionEnd);
            System.arraycopy(q, 12, out, 12, query.questionEnd - 12);
            return out;
        }

        /** Caller supplies the original query and its successful validation result. */
        static byte[] errorReply(byte[] q, Query query, int rcode) {
            return withQuestion(header(query.id, 0x80 | (q[2] & 1),
                    0x80 | (q[3] & 0x10) | (rcode & 15), true), q, query);
        }

        static byte[] formerr(byte[] q) {
            if (q.length < 12 || (q[2] & 0x80) != 0) return null;
            return header(word(q, 0), 0x80 | (q[2] & 0x79), 0x80 | FORMERR, false);
        }

        /** Caller supplies the original query and its successful validation result. */
        static byte[] fitAnswer(byte[] q, Query query, byte[] a, boolean udp) throws Bad {
            if (a.length < 12) throw new Bad("short");
            if (a.length > ANSWER_MAX) throw new Bad("long");
            if ((a[2] & 0x80) == 0) throw new Bad("notresponse");
            if (udp && a.length > query.udpLimit)
                return withQuestion(header(query.id, a[2] | 2, a[3], true), q, query);
            byte[] out = a.clone();
            out[0] = (byte) (query.id >>> 8); out[1] = (byte) query.id;
            return out;
        }

        private static final String B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        static String b64Encode(byte[] bytes) {
            StringBuilder out = new StringBuilder();
            for (int i = 0; i < bytes.length; i += 3) {
                int a = bytes[i] & 255;
                int b = i + 1 < bytes.length ? bytes[i + 1] & 255 : 0;
                int c = i + 2 < bytes.length ? bytes[i + 2] & 255 : 0;
                out.append(B64.charAt(a >>> 2));
                out.append(B64.charAt((a & 3) << 4 | b >>> 4));
                out.append(i + 1 < bytes.length ? B64.charAt((b & 15) << 2 | c >>> 6) : '=');
                out.append(i + 2 < bytes.length ? B64.charAt(c & 63) : '=');
            }
            return out.toString();
        }

        private static int digit(char c) {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '+') return 62;
            if (c == '/') return 63;
            return -1;
        }

        static byte[] b64Decode(String s) {
            if (s == null || s.length() % 4 != 0) return null;
            byte[] out = new byte[s.length() / 4 * 3];
            int at = 0;
            for (int i = 0; i < s.length(); i += 4) {
                int a = digit(s.charAt(i)), b = digit(s.charAt(i + 1));
                if (a < 0 || b < 0) return null;
                boolean last = i + 4 == s.length();
                out[at++] = (byte) (a << 2 | b >>> 4);
                if (s.charAt(i + 2) == '=') {
                    if (!last || s.charAt(i + 3) != '=' || (b & 15) != 0) return null;
                } else {
                    int c = digit(s.charAt(i + 2));
                    if (c < 0) return null;
                    out[at++] = (byte) (b << 4 | c >>> 2);
                    if (s.charAt(i + 3) == '=') {
                        if (!last || (c & 3) != 0) return null;
                    } else {
                        int d = digit(s.charAt(i + 3));
                        if (d < 0) return null;
                        out[at++] = (byte) (c << 6 | d);
                    }
                }
            }
            return Arrays.copyOf(out, at);
        }

        static byte[] queryOf(Header h) {
            if (h == null || h.kind != Kind.REQUEST || !OP.equals(h.op())
                    || h.fields.size() != 3 || !h.fields.containsKey("id")
                    || !h.fields.containsKey("op") || !h.fields.containsKey("q")) return null;
            byte[] q = b64Decode(h.str("q"));
            if (q == null) return null;
            try { checkQuery(q); }
            catch (Bad bad) { return null; }
            return q;
        }

        static Header answer(long id, byte[] a) {
            if (a == null || a.length < 12 || a.length > ANSWER_MAX) return null;
            return Header.build(id, "ok", true, "a", b64Encode(a));
        }
    }

    /** M7-09 (docs/12 §11.2): the {@code battery} small message, the App's reading of the host's
     * {@code ACTION_BATTERY_CHANGED} (appos_proto::battery checks it again; shared samples:
     * test/fixtures/battery/samples.txt). Units: level in percent, temp in tenths of a degree
     * Celsius (EXTRA_TEMPERATURE's), voltage in mV (EXTRA_VOLTAGE's). Pure: no Android class. */
    static final class Battery {
        static final String EVENT = "battery";
        static final int TEMP_MIN = -400, TEMP_MAX = 1000, VOLTAGE_MAX = 20000, TECH_MAX = 16;
        private Battery() {}

        /** BatteryManager.BATTERY_STATUS_*: 2 charging, 3 discharging, 4 not charging, 5 full. */
        static String status(int s) {
            switch (s) {
                case 2: return "charging";
                case 3: return "discharging";
                case 4: return "not-charging";
                case 5: return "full";
                default: return "unknown";
            }
        }

        /** BatteryManager.BATTERY_HEALTH_*: 2 good … 7 cold. */
        static String health(int h) {
            switch (h) {
                case 2: return "good";
                case 3: return "overheat";
                case 4: return "dead";
                case 5: return "over-voltage";
                case 6: return "failure";
                case 7: return "cold";
                default: return "unknown";
            }
        }

        /** BatteryManager.BATTERY_PLUGGED_* bits: AC 1, USB 2, WIRELESS 4, DOCK 8; the first set. */
        static String plugged(int p) {
            if ((p & 1) != 0) return "ac";
            if ((p & 2) != 0) return "usb";
            if ((p & 4) != 0) return "wireless";
            if ((p & 8) != 0) return "dock";
            return "none";
        }

        /** EXTRA_LEVEL of EXTRA_SCALE in percent, as BatteryService's level; -1 when unknown. */
        static int percent(int level, int scale) {
            if (level < 0 || scale <= 0) return -1;
            return (int) Math.min(100L, (long) level * 100 / scale);
        }

        /** EXTRA_TECHNOLOGY as the service takes it; anything else is "Unknown". */
        static String technology(String t) {
            if (t == null || t.isEmpty() || t.length() > TECH_MAX) return "Unknown";
            for (int i = 0; i < t.length(); i++) {
                char c = t.charAt(i);
                boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
                if (!ok) return "Unknown";
            }
            return t;
        }

        private static long clamp(long v, long lo, long hi) { return Math.max(lo, Math.min(hi, v)); }

        /** The message for one sticky intent's extras; null when the level is unknown. Values out of
         * the service's ranges are clamped into them (a phone's odd temperature should not cost
         * the guest its level). */
        static Header of(int level, int scale, int status, int health, int plugged, int temp, int voltage, String tech) {
            int pct = percent(level, scale);
            if (pct < 0) return null;
            return Header.event(EVENT, "level", (long) pct, "status", status(status), "health", health(health),
                    "plugged", plugged(plugged), "temp", clamp(temp, TEMP_MIN, TEMP_MAX),
                    "voltage", clamp(voltage, 0, VOLTAGE_MAX), "technology", technology(tech));
        }
    }

    /** M8-01 (docs/12 §6.2, §11.3): the header that starts each {@code appos.pcm} stream, as
     * appos_proto::alsa::stream_header writes it: magic "APCM", version u16 = 1, channels u16,
     * rate u32, period_frames u32, format u16 = 1 (S16_LE), reserved u16 = 0, little endian.
     * Raw PCM follows. The fixture {@code test/fixtures/pcm/header-48000-2-1920.bin} is checked
     * by both sides. The stream is the service's, whose bytes come from the guest's HAL; the
     * header is checked against the device's limits before an AudioTrack is built from it. */
    static final class Pcm {
        static final String PIPE = "appos.pcm";
        static final int HEADER_SIZE = 20, VERSION = 1, FORMAT_S16_LE = 1;
        static final int CHANNELS_MIN = 1, CHANNELS_MAX = 2, RATE_MIN = 8000, RATE_MAX = 48000;
        static final int PERIOD_MIN = 16, PERIOD_MAX = 16384;

        final int rate, channels, periodFrames;
        private Pcm(int rate, int channels, int periodFrames) {
            this.rate = rate; this.channels = channels; this.periodFrames = periodFrames;
        }
        int frameBytes() { return 2 * channels; }

        private static int u16(byte[] b, int at) { return (b[at] & 0xff) | (b[at + 1] & 0xff) << 8; }
        private static long u32(byte[] b, int at) { return (long) u16(b, at) | (long) u16(b, at + 2) << 16; }

        /** The header in the first HEADER_SIZE bytes of {@code b}, or null when it is not one. */
        static Pcm parse(byte[] b) {
            if (b == null || b.length < HEADER_SIZE) return null;
            if (b[0] != 'A' || b[1] != 'P' || b[2] != 'C' || b[3] != 'M') return null;
            if (u16(b, 4) != VERSION || u16(b, 16) != FORMAT_S16_LE || u16(b, 18) != 0) return null;
            int channels = u16(b, 6);
            long rate = u32(b, 8), period = u32(b, 12);
            if (channels < CHANNELS_MIN || channels > CHANNELS_MAX) return null;
            if (rate < RATE_MIN || rate > RATE_MAX || period < PERIOD_MIN || period > PERIOD_MAX) return null;
            return new Pcm((int) rate, channels, (int) period);
        }
    }

    /** M8-02 (docs/12 §6.2 / §11.4): pure accelerometer messages, with axes in µm/s².
     * Shared normative bytes: test/fixtures/sensor/samples.txt. */
    static final class Sensor {
        static final String SAMPLE = "sensor", CONTROL = "sensor-ctl", ACCEL = "acceleration";
        static final int AXIS_MAX = 39_300_000, DELAY_MIN_MS = 10, DELAY_MAX_MS = 1000, DELAY_DEFAULT_MS = 200;
        private Sensor() {}

        private static long axis(float value) {
            if (Float.isNaN(value)) return 0;
            return Math.max(-AXIS_MAX, Math.min(AXIS_MAX, Math.round((double) value * 1_000_000)));
        }

        /** SensorEvent m/s² and nanoseconds to a canonical integer sample. */
        static Header of(float x, float y, float z, long timestampNs) {
            return Header.event(SAMPLE, "type", ACCEL, "x", axis(x), "y", axis(y), "z", axis(z),
                    "t", Math.max(0, timestampNs / 1000));
        }

        /** M8-02: the App's {@code sensors} message, right after the hello: whether the phone has
         * an accelerometer (the guest's HAL asks for its list once, at its start). */
        static final String AVAILABLE = "sensors";
        static Header available(boolean hasAccel) {
            List<Object> names = new java.util.ArrayList<Object>();
            if (hasAccel) names.add(ACCEL);
            return Header.event(AVAILABLE, "available", names);
        }

        /** A valid sensor-ctl request, or null for any invalid header or field. */
        static Control control(Header h) {
            if (h == null || h.kind != Kind.EVENT || !CONTROL.equals(h.event())) return null;
            String[] keys = {"id", "event", "sensors", "delay-ms"};
            if (h.fields.size() != keys.length || h.id != 0 || h.fd) return null;
            for (String key : keys) if (!h.fields.containsKey(key)) return null;
            if (!(h.fields.get("id") instanceof Long) || h.num("id", -1) != 0) return null;
            Object sensors = h.fields.get("sensors");
            if (!(sensors instanceof List)) return null;
            List<?> names = (List<?>) sensors;
            if (!(names.isEmpty() || names.size() == 1 && ACCEL.equals(names.get(0)))) return null;
            Object delay = h.fields.get("delay-ms");
            if (!(delay instanceof Long)) return null;
            long ms = (Long) delay;
            if (ms < DELAY_MIN_MS || ms > DELAY_MAX_MS) return null;
            return new Control(!names.isEmpty(), (int) ms);
        }

        static final class Control {
            final boolean on;
            final int delayMs;
            Control(boolean on, int delayMs) { this.on = on; this.delayMs = delayMs; }
        }
    }

    private static Object normalize(Object value) {
        if (value == null) return Json.NULL;
        if (value instanceof Integer || value instanceof Short || value instanceof Byte) return ((Number) value).longValue();
        if (value instanceof List) {
            List<Object> copy = new ArrayList<Object>();
            for (Object item : (List<?>) value) copy.add(normalize(item));
            return copy;
        }
        if (value instanceof Map) {
            LinkedHashMap<String, Object> copy = new LinkedHashMap<String, Object>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (!(entry.getKey() instanceof String)) throw new IllegalArgumentException("JSON key must be a string");
                copy.put((String) entry.getKey(), normalize(entry.getValue()));
            }
            return copy;
        }
        return value;
    }

    static Header classify(Object json) throws FrameException {
        if (!(json instanceof Map)) throw new FrameException(ErrorClass.OBJECT, "expected object");
        LinkedHashMap<String, Object> fields = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> e : ((Map<?, ?>) json).entrySet()) {
            if (!(e.getKey() instanceof String)) throw new FrameException(ErrorClass.OBJECT, "non-string key");
            fields.put((String) e.getKey(), e.getValue());
        }
        Object idValue = fields.get("id");
        if (!(idValue instanceof Long) || (Long) idValue < 0 || (Long) idValue > ID_MAX)
            throw new FrameException(ErrorClass.ID, "invalid id");
        long id = (Long) idValue;
        boolean op = fields.containsKey("op"), ok = fields.containsKey("ok"), event = fields.containsKey("event");
        Kind kind;
        if (id > 0 && op && !ok && !event && nonempty(fields.get("op"))) kind = Kind.REQUEST;
        else if (id > 0 && ok && !op && !event && fields.get("ok") instanceof Boolean) kind = Kind.REPLY;
        else if (id == 0 && event && !op && !ok && nonempty(fields.get("event"))) kind = Kind.EVENT;
        else throw new FrameException(ErrorClass.KIND, "invalid header kind");
        if (fields.containsKey("fd") && !(fields.get("fd") instanceof Boolean))
            throw new FrameException(ErrorClass.FD, "fd must be boolean");
        return new Header(id, kind, Boolean.TRUE.equals(fields.get("fd")), fields);
    }
    private static boolean nonempty(Object value) { return value instanceof String && !((String) value).isEmpty(); }

    static byte[] encode(Header h) throws FrameException {
        byte[] json = Json.encode(h.fields);
        int n = json.length + 1;
        if (n > FRAME_MAX) throw new FrameException(ErrorClass.LENGTH, "header too large");
        byte[] frame = new byte[4 + n];
        for (int i = 0; i < 4; i++) frame[i] = (byte) (n >>> (i * 8));
        System.arraycopy(json, 0, frame, 4, json.length);
        frame[frame.length - 1] = '\n';
        return frame;
    }

    private static int length(byte[] b, int at) throws FrameException {
        long n = 0;
        for (int i = 0; i < 4; i++) n |= (long) (b[at + i] & 255) << (8 * i);
        if (n < 2 || n > FRAME_MAX) throw new FrameException(ErrorClass.LENGTH, "invalid length " + n);
        return (int) n;
    }
    private static Header body(byte[] b, int off, int len) throws FrameException {
        if (b[off + len - 1] != '\n') throw new FrameException(ErrorClass.NEWLINE, "missing final LF");
        for (int i = off; i < off + len - 1; i++)
            if (b[i] == '\n' || b[i] == '\r') throw new FrameException(ErrorClass.NEWLINE, "embedded CR/LF");
        return classify(Json.parse(b, off, len - 1));
    }

    static final class Decoder {
        private byte[] buffer = new byte[256];
        private int start, end;
        private FrameException poison;
        void push(byte[] b, int off, int len) {
            if (off < 0 || len < 0 || off > b.length - len) throw new IndexOutOfBoundsException();
            if (poison != null) return;
            int size = end - start;
            if (buffer.length - end < len) {
                if (buffer.length - size < len) buffer = Arrays.copyOfRange(buffer, start, start + Math.max(size + len, buffer.length * 2));
                else System.arraycopy(buffer, start, buffer, 0, size);
                start = 0; end = size;
            }
            System.arraycopy(b, off, buffer, end, len); end += len;
        }
        Header next() throws FrameException {
            if (poison != null) throw poison;
            try {
                if (end - start < 4) return null;
                int n = length(buffer, start);
                if (end - start - 4 < n) return null;
                Header h = body(buffer, start + 4, n);
                start += 4 + n;
                if (start == end) start = end = 0;
                return h;
            } catch (FrameException error) { poison = error; throw error; }
        }
    }

    static Header read(InputStream in) throws IOException {
        int first = in.read();
        if (first < 0) throw new EOFException("control channel EOF");
        byte[] prefix = new byte[4]; prefix[0] = (byte) first;
        fully(in, prefix, 1, 3);
        byte[] b = new byte[length(prefix, 0)];
        fully(in, b, 0, b.length);
        return body(b, 0, b.length);
    }
    private static void fully(InputStream in, byte[] b, int off, int len) throws IOException {
        while (len > 0) {
            int n = in.read(b, off, len);
            if (n < 0) throw new FrameException(ErrorClass.SHORT, "EOF inside frame");
            if (n == 0) {
                int one = in.read();
                if (one < 0) throw new FrameException(ErrorClass.SHORT, "EOF inside frame");
                b[off] = (byte) one; n = 1;
            }
            off += n; len -= n;
        }
    }

    static String errnoName(int errno) {
        switch (errno) {
            case 1: return "EPERM"; case 2: return "ENOENT"; case 4: return "EINTR";
            case 5: return "EIO"; case 9: return "EBADF"; case 11: return "EAGAIN";
            case 12: return "ENOMEM"; case 13: return "EACCES"; case 16: return "EBUSY";
            case 17: return "EEXIST"; case 20: return "ENOTDIR"; case 21: return "EISDIR";
            case 22: return "EINVAL"; case 27: return "EFBIG"; case 28: return "ENOSPC";
            case 32: return "EPIPE"; case 36: return "ENAMETOOLONG"; case 38: return "ENOSYS";
            case 40: return "ELOOP";
            case 71: return "EPROTO"; case 93: return "EPROTONOSUPPORT"; case 95: return "EOPNOTSUPP";
            case 98: return "EADDRINUSE"; case 101: return "ENETUNREACH"; case 104: return "ECONNRESET";
            case 110: return "ETIMEDOUT"; case 111: return "ECONNREFUSED"; case 113: return "EHOSTUNREACH";
            case 125: return "ECANCELED"; default: return "EUNKNOWN";
        }
    }

    interface Fds {
        void sendNext(FileDescriptor fd) throws IOException;
        /** M7-08: the frame that carried sendNext's fd is written; later writes carry none.
         *  (Android's LocalSocket keeps sending the last set with every write until it is
         *  cleared: the next frame would carry an fd the caller has closed by then.) */
        default void sendDone() { }
        FileDescriptor[] received() throws IOException;
        void close(FileDescriptor fd);
    }
    static final class Reply {
        final Header header;
        final FileDescriptor fd;
        Reply(Header header, FileDescriptor fd) { this.header = header; this.fd = fd; }
    }
    interface Handler {
        void event(Header h, FileDescriptor fd);
        void request(Session s, Header h, FileDescriptor fd);
    }

    static final class Session implements Runnable {
        private final InputStream in;
        private final OutputStream out;
        private final Fds fds;
        private final Handler handler;
        // Never hold state while doing transport I/O or invoking user handlers.
        private final Object state = new Object(), writer = new Object();
        private final Map<Long, Waiting> waiting = new HashMap<Long, Waiting>();
        private boolean open = true;
        private long nextId = 1;
        private static final class Waiting { Reply reply; IOException error; }

        Session(InputStream in, OutputStream out, Fds fds, Handler handler) {
            if (in == null || out == null || fds == null) throw new NullPointerException();
            this.in = in; this.out = out; this.fds = fds; this.handler = handler;
        }
        void setNextIdForTest(long id) {
            if (id < 1 || id > ID_MAX) throw new IllegalArgumentException("invalid next id");
            synchronized (state) { nextId = id; }
        }
        private void requireOpen() throws IOException { if (!open) throw new IOException("control session closed"); }

        Reply call(String op, Object[] kv, FileDescriptor sendFd, long timeoutMs) throws IOException, InterruptedException {
            final long started = System.nanoTime();
            final long duration = TimeUnit.MILLISECONDS.toNanos(Math.max(0, timeoutMs));
            final long id;
            Waiting slot = new Waiting();
            synchronized (state) {
                requireOpen();
                while (waiting.containsKey(nextId)) nextId = nextId == ID_MAX ? 1 : nextId + 1;
                id = nextId; nextId = nextId == ID_MAX ? 1 : nextId + 1;
                waiting.put(id, slot);
            }
            boolean delivered = false;
            try {
                Header h = Header.request(id, op, kv);
                if (sendFd != null) {
                    h.fields.put("fd", true); h = classify(h.fields);
                }
                send(h, sendFd);
                synchronized (state) {
                    while (slot.reply == null && slot.error == null) {
                        long remaining = duration - (System.nanoTime() - started);
                        if (remaining <= 0) throw new SocketTimeoutException("control request timed out");
                        TimeUnit.NANOSECONDS.timedWait(state, remaining);
                    }
                    if (slot.error != null) throw slot.error;
                    delivered = true;
                    return slot.reply;
                }
            } finally {
                synchronized (state) {
                    waiting.remove(id, slot);
                    // An interruption can race reply dispatch: retain fd ownership until return.
                    if (!delivered && slot.reply != null && slot.reply.fd != null) fds.close(slot.reply.fd);
                }
            }
        }

        void reply(Header h, FileDescriptor fd) throws IOException {
            if (h.kind != Kind.REPLY) throw new IllegalArgumentException("expected reply");
            send(h, fd);
        }
        void send(Header h, FileDescriptor fd) throws IOException {
            if (h.fd != (fd != null)) throw new IllegalArgumentException("header/fd mismatch");
            byte[] frame = encode(h);
            try {
                synchronized (writer) {
                    synchronized (state) { requireOpen(); }
                    if (fd != null) fds.sendNext(fd);
                    try {
                        out.write(frame);
                        out.flush();
                    } finally {
                        if (fd != null) fds.sendDone();
                    }
                }
            } catch (IOException error) { close(); throw error; }
        }

        public void run() {
            try {
                while (isOpen()) {
                    Header h;
                    try { h = read(in); }
                    catch (EOFException eof) { throw eof; }
                    catch (IOException error) {
                        // Invalid/truncated frames may already have delivered ancillary fds.
                        closeFds(fds.received());
                        throw error;
                    }
                    FileDescriptor[] received = fds.received();
                    int count = received == null ? 0 : received.length;
                    if ((h.fd ? 1 : 0) != count) {
                        closeFds(received);
                        throw new FrameException(ErrorClass.FD, "header/ancillary fd mismatch");
                    }
                    FileDescriptor fd = count == 1 ? received[0] : null;
                    if (h.kind == Kind.REPLY) {
                        synchronized (state) {
                            Waiting slot = waiting.remove(h.id);
                            if (slot == null || !open) { if (fd != null) fds.close(fd); }
                            else { slot.reply = new Reply(h, fd); state.notifyAll(); }
                        }
                    } else if (handler == null) {
                        if (fd != null) fds.close(fd);
                        if (h.kind == Kind.REQUEST) reply(Header.err(h.id, 38), null);
                    } else {
                        if (!isOpen()) { if (fd != null) fds.close(fd); break; }
                        try {
                            if (h.kind == Kind.EVENT) handler.event(h, fd);
                            else handler.request(this, h, fd);
                        } catch (RuntimeException error) {
                            if (fd != null) fds.close(fd);
                            throw error;
                        }
                    }
                }
            } catch (IOException | RuntimeException error) {
                // EOF, protocol/transport errors, and handler failure all terminate the session.
            } finally { close(); }
        }
        private void closeFds(FileDescriptor[] received) {
            if (received != null) for (FileDescriptor fd : received) fds.close(fd);
        }
        void close() {
            synchronized (state) {
                if (!open) return;
                open = false;
                for (Waiting slot : waiting.values()) slot.error = new IOException("control session closed");
                waiting.clear(); state.notifyAll();
            }
            try { in.close(); } catch (IOException ignored) { }
            try { out.close(); } catch (IOException ignored) { }
        }
        boolean isOpen() { synchronized (state) { return open; } }
        int pending() { synchronized (state) { return waiting.size(); } }
    }

    // --- Android transport (M6-07) ---------------------------------------------------------
    // The App listens on an abstract name (one per process, random so no other App can sit on
    // it first), hands it to the loader as APPOS_CTL_HOST, and takes the service's connection
    // only from this uid (SO_PEERCRED). A newer connection replaces an older one: each
    // instance's service connects once, before its guest runs.

    /** The loader's environment variable that names the control socket (shim/service.c). */
    static final String ENV = "APPOS_CTL_HOST";
    static final String NAME_PREFIX = "com.jacksonlin.labs.appos.ctl.";
    private static final String TAG = "M1";
    private static final Object LOCK = new Object();
    private static android.net.LocalServerSocket server;
    private static String listening;
    private static Session session;
    private static Header hello;
    private static volatile boolean peerUidOk;
    /** M7-05: the service's own requests by op, and who answers them (HostNet: dns-query).
     * The handler runs on the session's reader and must not block; its fd is always null. */
    private static final java.util.concurrent.ConcurrentHashMap<String, Handler> SERVED =
            new java.util.concurrent.ConcurrentHashMap<String, Handler>();

    /** From now on the service's requests of op go to h (Ctl answers ENOSYS to all others). */
    static void serve(String op, Handler h) { SERVED.put(op, h); }

    /** M7-09: run on the session's reader once the service says hello; must not block. */
    static volatile Runnable onHello;
    /** M9-07: clean guest shutdown event emitted by ukernel/service/src/power.rs on reboot(2). */
    static final String EVENT_SHUTDOWN = "shutdown";
    private static volatile Runnable onShutdown;
    private static boolean shutdownSeen;

    /** Pure check for a service-emitted clean shutdown event (power_off / halt / restart). */
    static boolean isCleanShutdownEvent(Header h) {
        if (h == null || h.kind != Kind.EVENT || !EVENT_SHUTDOWN.equals(h.event())) return false;
        String kind = h.str("kind");
        return "power_off".equals(kind) || "halt".equals(kind) || "restart".equals(kind);
    }

    /** M9-07: installs the callback for clean guest shutdown and resets the latched flag. */
    static void setOnShutdown(Runnable r) {
        synchronized (LOCK) {
            onShutdown = r;
            shutdownSeen = false;
        }
    }

    /** Waits up to timeoutMs for the active ctl session to either deliver a shutdown event or hit EOF. */
    static boolean awaitCleanShutdown(long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (LOCK) {
            while (!shutdownSeen && session != null) {
                long left = deadline - System.currentTimeMillis();
                if (left <= 0) break;
                try { LOCK.wait(left); } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            return shutdownSeen;
        }
    }

    /** M8-02: the accelerometer's side of the session (Sensors), on the session's reader; none
     * of them may block. */
    interface SensorHooks {
        void hello();
        void control(Header h);
        void detached();
    }
    static volatile SensorHooks sensorHooks;

    /** M7-09: a small message of the App's to the attached service; false when none is
     * attached (it said no hello yet) or the send failed (the session is closed then). */
    static boolean sendEvent(Header h) {
        Session s;
        synchronized (LOCK) { s = hello != null ? session : null; }
        if (s == null || !s.isOpen()) return false;
        try {
            s.send(h, null);
            return true;
        } catch (java.io.IOException error) {
            return false;
        }
    }

    /** The name to put in APPOS_CTL_HOST; null when the App cannot listen (logged). */
    static String listen() {
        synchronized (LOCK) {
            if (server != null) return listening;
            byte[] random = new byte[6];
            new java.security.SecureRandom().nextBytes(random);
            StringBuilder name = new StringBuilder(NAME_PREFIX);
            for (byte b : random) name.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
            try {
                server = new android.net.LocalServerSocket(name.toString());
            } catch (java.io.IOException error) {
                android.util.Log.e("M1-ERR", "ctl: listen", error);
                return null;
            }
            listening = name.toString();
            Thread accept = new Thread(new Runnable() {
                @Override public void run() { acceptLoop(); }
            }, "appos-ctl-accept");
            accept.setDaemon(true);
            accept.start();
            return listening;
        }
    }

    private static void acceptLoop() {
        android.net.LocalServerSocket listener;
        synchronized (LOCK) { listener = server; }
        while (true) {
            android.net.LocalSocket peer;
            try {
                peer = listener.accept();
            } catch (java.io.IOException error) {
                android.util.Log.e("M1-ERR", "ctl: accept", error);
                return;
            }
            try {
                int uid = peer.getPeerCredentials().getUid();
                if (uid != android.os.Process.myUid()) {
                    android.util.Log.w(TAG, "ctl: refused a connection of uid " + uid);
                    peer.close();
                    continue;
                }
                peerUidOk = true;
                attach(peer);
            } catch (java.io.IOException error) {
                android.util.Log.e("M1-ERR", "ctl: attach", error);
                try { peer.close(); } catch (java.io.IOException ignored) { }
            }
        }
    }

    private static void attach(final android.net.LocalSocket peer) throws java.io.IOException {
        Fds fds = new Fds() {
            @Override public void sendNext(java.io.FileDescriptor fd) {
                peer.setFileDescriptorsForSend(new java.io.FileDescriptor[] {fd});
            }
            @Override public void sendDone() { peer.setFileDescriptorsForSend(null); }
            @Override public java.io.FileDescriptor[] received() throws java.io.IOException {
                return peer.getAncillaryFileDescriptors();
            }
            @Override public void close(java.io.FileDescriptor fd) { closeFd(fd); }
        };
        final Session next = new Session(peer.getInputStream(), peer.getOutputStream(), fds, new Handler() {
            @Override public void event(Header h, java.io.FileDescriptor fd) {
                if (fd != null) closeFd(fd);
                if ("hello".equals(h.event())) {
                    android.util.Log.i(TAG, "ctl: service " + h.num("pid", -1) + " attached");
                    synchronized (LOCK) { hello = h; LOCK.notifyAll(); }
                    // M7-09: the App's small messages that start at the hello (Battery's).
                    Runnable r = onHello;
                    if (r != null) r.run();
                    // M8-02: and whether the phone has an accelerometer (Sensors).
                    SensorHooks k = sensorHooks;
                    if (k != null) k.hello();
                } else if (Sensor.CONTROL.equals(h.event())) {
                    // M8-02 (docs/12 §6.2): the guest's HAL turned the accelerometer on or off.
                    SensorHooks k = sensorHooks;
                    if (k != null) k.control(h);
                } else if (isCleanShutdownEvent(h)) {
                    android.util.Log.i(TAG, "ctl: service reported clean shutdown (" + h.str("kind") + ")");
                    Runnable r;
                    synchronized (LOCK) {
                        shutdownSeen = true;
                        LOCK.notifyAll();
                        r = onShutdown;
                    }
                    if (r != null) r.run();
                }
            }
            @Override public void request(Session s, Header h, java.io.FileDescriptor fd) {
                if (fd != null) closeFd(fd);
                // M7-05: requests of the service's own (dns-query), to whoever took them.
                Handler served = SERVED.get(h.op());
                if (served != null) { served.request(s, h, null); return; }
                try { s.reply(Header.err(h.id, 38), null); }       // ENOSYS: later cards' requests
                catch (java.io.IOException ignored) { }
            }
        });
        Session old;
        synchronized (LOCK) {
            old = session;
            session = next;
            hello = null;
            shutdownSeen = false;
        }
        if (old != null) old.close();
        new Thread(new Runnable() {
            @Override public void run() {
                next.run();
                synchronized (LOCK) {
                    if (session == next) { session = null; hello = null; LOCK.notifyAll(); }
                }
                SensorHooks k = sensorHooks;
                if (k != null) k.detached();
                try { peer.close(); } catch (java.io.IOException ignored) { }
                android.util.Log.i(TAG, "ctl: service connection ended");
            }
        }, "appos-ctl").start();
    }

    static void closeFd(java.io.FileDescriptor fd) {
        try { android.system.Os.close(fd); } catch (android.system.ErrnoException ignored) { }
    }

    /** The session once its service said hello, waiting up to timeoutMs. */
    static Session await(long timeoutMs) throws java.io.IOException, InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (LOCK) {
            while (session == null || hello == null || !session.isOpen()) {
                long left = deadline - System.currentTimeMillis();
                if (left <= 0) throw new java.net.SocketTimeoutException("ctl: no service attached");
                LOCK.wait(left);
            }
            return session;
        }
    }

    /** An error reply: the service's errno and its name. */
    static final class CtlException extends java.io.IOException {
        final int errno;
        final String error;
        CtlException(String what, int errno, String error) {
            super(what + ": " + error + " (" + errno + ")");
            this.errno = errno;
            this.error = error;
        }
    }

    private static android.os.ParcelFileDescriptor stream(Reply reply, String what) throws java.io.IOException {
        if (!reply.header.ok()) {
            if (reply.fd != null) closeFd(reply.fd);
            throw new CtlException(what, (int) reply.header.num("errno", -1), reply.header.str("error"));
        }
        if (reply.fd == null) throw new java.io.IOException(what + ": no fd in the reply");
        try {
            return android.os.ParcelFileDescriptor.dup(reply.fd);
        } finally {
            closeFd(reply.fd);
        }
    }

    /** docs/12 §4.8: a stream connected to the guest's TCP listener on port. */
    static android.os.ParcelFileDescriptor openLocal(int port, long timeoutMs)
            throws java.io.IOException, InterruptedException {
        Session s = await(timeoutMs);
        return stream(s.call("open-local", new Object[] {"proto", "tcp", "port", port}, null, timeoutMs),
                "open-local tcp " + port);
    }

    /** docs/12 §6.2: the guest's pipe:name, once the guest has connected it. */
    static android.os.ParcelFileDescriptor openPipe(String name, long timeoutMs)
            throws java.io.IOException, InterruptedException {
        Session s = await(timeoutMs);
        return stream(s.call("open-pipe", new Object[] {"name", name}, null, timeoutMs), "open-pipe " + name);
    }

    // --- M7-08: files between the phone and the guest (docs/12 §8.4) ------------------------

    /**
     * The pure part of import / list-dir / export (appos_proto::fileio is the service's).
     * Every name here is untrusted: the import name is the host picker's display name, every
     * listed name the guest's. The service checks names itself; these only keep the App from
     * sending what it would refuse and from showing what could mislead.
     */
    static final class Files {
        private Files() {}

        static final int NAME_MAX = 255;
        static final long FILE_MAX = 1L << 31;
        static final String IMPORT_DIR = "Download";

        /** A name the service takes for an import: separators and control characters become
         *  '_', a leading dot too (hidden names are the service's), at most NAME_MAX bytes of
         *  UTF-8 (the extension kept when it can be), never empty. */
        static String importName(String raw) {
            StringBuilder b = new StringBuilder();
            String s = raw == null ? "" : raw;
            for (int i = 0; i < s.length(); ) {
                int c = s.codePointAt(i);
                i += Character.charCount(c);
                b.appendCodePoint(c == '/' || c == '\\' || control(c) || bidi(c) ? '_' : c);
            }
            String name = b.toString().trim();
            while (name.startsWith(".")) name = "_" + name.substring(1);
            if (name.isEmpty()) name = "file";
            if (utf8(name) <= NAME_MAX) return name;
            int dot = name.lastIndexOf('.');
            String ext = dot > 0 && name.length() - dot <= 16 ? name.substring(dot) : "";
            String stem = ext.isEmpty() ? name : name.substring(0, dot);
            while (!stem.isEmpty() && utf8(stem) + utf8(ext) > NAME_MAX)
                stem = stem.substring(0, stem.offsetByCodePoints(stem.length(), -1));
            return stem.isEmpty() ? "file" : stem + ext;
        }

        /** A guest name as it may be shown: control and bidi characters as U+FFFD. */
        static String shown(String raw) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < raw.length(); ) {
                int c = raw.codePointAt(i);
                i += Character.charCount(c);
                b.appendCodePoint(control(c) || bidi(c) ? 0xFFFD : c);
            }
            return b.toString();
        }

        /** One path component the App will ask about: what the service accepts, no more. */
        static boolean nameOk(String name) {
            if (name == null || name.isEmpty() || name.equals(".") || name.equals("..")) return false;
            if (utf8(name) > NAME_MAX) return false;
            for (int i = 0; i < name.length(); ) {
                int c = name.codePointAt(i);
                i += Character.charCount(c);
                if (c == '/' || c == '\\' || control(c)) return false;
            }
            return true;
        }

        /** dir + "/" + name below /data/media/0 ("" is the volume itself). */
        static String child(String dir, String name) {
            if (!nameOk(name)) throw new IllegalArgumentException("bad name");
            return dir.isEmpty() ? name : dir + "/" + name;
        }

        /** The parent of a relative path, "" at the top. */
        static String parent(String path) {
            int slash = path.lastIndexOf('/');
            return slash < 0 ? "" : path.substring(0, slash);
        }

        static boolean control(int c) { return c < 0x20 || (c >= 0x7f && c <= 0x9f); }
        static boolean bidi(int c) {
            return c == 0x061c || c == 0x200e || c == 0x200f || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069);
        }
        static int utf8(String s) { return s.getBytes(StandardCharsets.UTF_8).length; }

        static final class Entry {
            final String name;
            final char type;     // 'd' directory, 'f' file, 'l' link, 'o' other
            final long size, mtimeMs;
            Entry(String name, char type, long size, long mtimeMs) {
                this.name = name; this.type = type; this.size = size; this.mtimeMs = mtimeMs;
            }
        }

        static final class Listing {
            final List<Entry> entries;
            final boolean more;
            final long skipped;
            Listing(List<Entry> entries, boolean more, long skipped) {
                this.entries = entries; this.more = more; this.skipped = skipped;
            }
        }

        /** A list-dir reply, checked again on this side: an entry whose name fails nameOk, of
         *  an unknown type or with a negative size, or a reply missing a field, is malformed. */
        static Listing parseList(Header h) throws IOException {
            Object list = h.fields.get("entries");
            if (!(list instanceof List)) throw new IOException("list-dir: no entries");
            List<Entry> out = new ArrayList<Entry>();
            for (Object item : (List<?>) list) {
                if (!(item instanceof Map)) throw new IOException("list-dir: bad entry");
                Map<?, ?> m = (Map<?, ?>) item;
                Object name = m.get("name"), type = m.get("type");
                if (!(name instanceof String) || !nameOk((String) name) || !(type instanceof String))
                    throw new IOException("list-dir: bad entry");
                String t = (String) type;
                if (!(t.equals("d") || t.equals("f") || t.equals("l") || t.equals("o")))
                    throw new IOException("list-dir: bad entry type");
                long size = 0, mtime = 0;
                if (t.equals("f")) {
                    if (!(m.get("size") instanceof Long) || !(m.get("mtime") instanceof Long) || (Long) m.get("size") < 0)
                        throw new IOException("list-dir: bad file entry");
                    size = (Long) m.get("size");
                    mtime = (Long) m.get("mtime");
                }
                out.add(new Entry((String) name, t.charAt(0), size, mtime));
            }
            if (!(h.fields.get("more") instanceof Boolean) || !(h.fields.get("skipped") instanceof Long))
                throw new IOException("list-dir: no more / skipped");
            return new Listing(out, (Boolean) h.fields.get("more"), (Long) h.fields.get("skipped"));
        }
    }

    private static Header checked(Reply reply, String what) throws java.io.IOException {
        if (!reply.header.ok()) {
            if (reply.fd != null) closeFd(reply.fd);
            throw new CtlException(what, (int) reply.header.num("errno", -1), reply.header.str("error"));
        }
        return reply.header;
    }

    /** docs/12 §8.4: src's content becomes a new file in the guest's Download; the name the
     *  service gave it (" (n)" added when taken). src stays the caller's. */
    static String importFile(String name, java.io.FileDescriptor src, long timeoutMs)
            throws java.io.IOException, InterruptedException {
        Session s = await(Math.min(timeoutMs, 10000));
        Reply reply = s.call("import", new Object[] {"name", name}, src, timeoutMs);
        String written = checked(reply, "import").str("name");
        if (reply.fd != null) closeFd(reply.fd);
        if (written == null || !Files.nameOk(written)) throw new java.io.IOException("import: bad reply");
        return written;
    }

    /** One directory below the guest's /data/media/0, read-only. */
    static Files.Listing listDir(String path, long timeoutMs) throws java.io.IOException, InterruptedException {
        Session s = await(timeoutMs);
        Reply reply = s.call("list-dir", new Object[] {"path", path}, null, timeoutMs);
        Header h = checked(reply, "list-dir");
        if (reply.fd != null) closeFd(reply.fd);
        return Files.parseList(h);
    }

    /** A read-only stream of one regular file below the guest's /data/media/0, and its size. */
    static final class Export {
        final android.os.ParcelFileDescriptor fd;
        final long size;
        Export(android.os.ParcelFileDescriptor fd, long size) { this.fd = fd; this.size = size; }
    }

    static Export exportFile(String path, long timeoutMs) throws java.io.IOException, InterruptedException {
        Session s = await(timeoutMs);
        Reply reply = s.call("export", new Object[] {"path", path}, null, timeoutMs);
        long size = reply.header.num("size", -1);
        android.os.ParcelFileDescriptor fd = stream(reply, "export");
        if (size < 0 || size > Files.FILE_MAX) {
            try { fd.close(); } catch (java.io.IOException ignored) { }
            throw new java.io.IOException("export: bad size");
        }
        return new Export(fd, size);
    }

    /** release-smoke ctl (Main.ctlSmoke): the peer's uid was checked and was the App's. */
    static boolean peerUidOk() { return peerUidOk; }

    /** The service's hello, or null before it said one. */
    static Header hello() { synchronized (LOCK) { return hello; } }

    /** The name listen() gave, or null. */
    static String listening() { synchronized (LOCK) { return listening; } }
}
