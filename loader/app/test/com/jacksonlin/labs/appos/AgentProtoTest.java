package com.jacksonlin.labs.appos;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class AgentProtoTest {
    private AgentProtoTest() {}

    private static byte[] hex(String s) {
        check((s.length() & 1) == 0, "even hex length");
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }
    private static byte[] utf(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    private static byte[] header(int n) {
        return new byte[] {(byte) n, (byte) (n >>> 8), (byte) (n >>> 16), (byte) (n >>> 24)};
    }
    private static byte[] concat(byte[]... parts) {
        int size = 0;
        for (byte[] p : parts) size += p.length;
        byte[] out = new byte[size];
        int at = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, at, p.length); at += p.length; }
        return out;
    }
    private static byte[] payload(byte[] frame) {
        int n = (frame[0] & 255) | (frame[1] & 255) << 8 | (frame[2] & 255) << 16 | (frame[3] & 255) << 24;
        equal(frame.length - 4, n);
        return Arrays.copyOfRange(frame, 4, frame.length);
    }
    private static void error(AgentProto.Bad reason, Case body) throws Exception {
        try { body.run(); }
        catch (AgentProto.ProtocolException ex) {
            equal(reason, ex.reason);
            equal(reason.name(), ex.getMessage());
            return;
        }
        throw new AssertionError("expected " + reason);
    }
    private static byte[] encodeHost(AgentProto.HostMsg m) {
        switch (m.kind) {
            case NET_UP: return AgentProto.encodeNetUp(m.metered, m.mtu);
            case NET_DOWN: return AgentProto.encodeNetDown();
            case PROBE: return AgentProto.encodeProbe(m.http, m.https);
            case SCAN: return AgentProto.encodeScan(m.path);
            case DELETE: return AgentProto.encodeDelete(m.path);
            case SCAN_ALL: return AgentProto.encodeScanAll();
            default: throw new AssertionError("unknown host kind");
        }
    }
    private static void sample(String line) throws Exception {
        String[] p = line.split(" +");
        byte[] input = hex(p[3]);
        boolean ok = p[1].equals("ok");
        equal(ok ? 5 : 4, p.length);
        if (!ok) equal("bad", p[1]);
        if (p[0].equals("guest")) {
            AgentProto.GuestReader r = new AgentProto.GuestReader();
            List<Object> out = new ArrayList<>();
            for (int i = 0; i < input.length; i++) r.push(input, i, 1, out);
            equal(1, out.size());
            if (ok) {
                check(!r.poisoned(), "valid sample");
                bytes(hex(p[4]), AgentProto.encodeGuest((AgentProto.GuestMsg) out.get(0)));
                bytes(hex(p[4]), AgentProto.encodeGuest(AgentProto.decodeGuestPayload(payload(input))));
            } else {
                AgentProto.Bad reason = AgentProto.Bad.valueOf(p[2].toUpperCase(Locale.ROOT));
                equal(reason, out.get(0));
                check(r.poisoned(), "bad sample poisons");
                byte[] next = AgentProto.encodeGuest(AgentProto.GuestMsg.hello(1));
                r.push(next, 0, next.length, out);
                equal(1, out.size());
            }
        } else {
            equal("host", p[0]);
            byte[] body = payload(input);
            if (ok) {
                bytes(hex(p[4]), encodeHost(AgentProto.decodeHostPayload(body)));
                error(AgentProto.Bad.SCHEMA, () -> AgentProto.decodeGuestPayload(body));
            } else {
                error(AgentProto.Bad.valueOf(p[2].toUpperCase(Locale.ROOT)), () -> AgentProto.decodeHostPayload(body));
            }
        }
    }
    private static String repeat(char c, int n) {
        char[] chars = new char[n];
        Arrays.fill(chars, c);
        return new String(chars);
    }

    static void run(File fixtures) {
        test("agent shared normative samples", () -> {
            int count = 0;
            int mediaCount = 0;
            for (String line : Files.readAllLines(new File(fixtures, "agent/samples.txt").toPath(), StandardCharsets.UTF_8)) {
                if (line.isEmpty() || line.startsWith("#")) continue;
                count++;
                try { sample(line); }
                catch (Throwable failure) { throw new AssertionError("sample " + count, failure); }
                if (line.startsWith("host ok ")) {
                    AgentProto.HostMsg m = AgentProto.decodeHostPayload(payload(hex(line.split(" +")[3])));
                    if (m.kind == AgentProto.HostMsg.Kind.SCAN || m.kind == AgentProto.HostMsg.Kind.DELETE
                            || m.kind == AgentProto.HostMsg.Kind.SCAN_ALL) mediaCount++;
                }
            }
            check(count >= 30, "at least 30 normative samples");
            equal(5, mediaCount);
        });
        test("agent media path validation and host-only messages", () -> {
            equal(768, AgentProto.MEDIA_PATH_MAX);
            for (String path : new String[] {"0", "1", "99999", "10/a b", "0/图片/😀", "0/.../.a"}) {
                check(AgentProto.mediaPathOk(path), "valid media path");
                equal(path, AgentProto.decodeHostPayload(payload(AgentProto.encodeScan(path))).path);
                equal(path, AgentProto.decodeHostPayload(payload(AgentProto.encodeDelete(path))).path);
            }
            for (String path : new String[] {null, "", "00", "01/a", "00000", "100000/a", "x/a", "١/a", "+1/a",
                    "/0/a", "0/", "0//a", "0/.", "0/../a", "0/a\"b", "0/a\\b", "0/\ud800", "0/\udc00"}) {
                check(!AgentProto.mediaPathOk(path), "invalid media path");
                equal(null, AgentProto.encodeScan(path));
                equal(null, AgentProto.encodeDelete(path));
            }
            for (int c = 0; c <= 0x7f; c++) {
                if (c < 0x20 || c == 0x7f)
                    check(!AgentProto.mediaPathOk("0/a" + (char) c + "b"), "forbidden control");
            }
            for (int n : new int[] {767, 768, 769}) {
                String ascii = "0/" + repeat('a', n - 2);
                String unicode = "0/" + repeat('é', (n - 2) / 2) + repeat('a', n % 2);
                equal(n, utf(unicode).length);
                for (String path : new String[] {ascii, unicode}) {
                    equal(n <= AgentProto.MEDIA_PATH_MAX, AgentProto.mediaPathOk(path));
                    if (n <= AgentProto.MEDIA_PATH_MAX) {
                        equal(path, AgentProto.decodeHostPayload(payload(AgentProto.encodeScan(path))).path);
                        equal(path, AgentProto.decodeHostPayload(payload(AgentProto.encodeDelete(path))).path);
                    } else {
                        equal(null, AgentProto.encodeScan(path));
                        equal(null, AgentProto.encodeDelete(path));
                    }
                }
            }
            equal(AgentProto.HostMsg.Kind.SCAN_ALL, AgentProto.decodeHostPayload(payload(AgentProto.encodeScanAll())).kind);
            for (byte[] frame : new byte[][] {AgentProto.encodeScan("0"), AgentProto.encodeDelete("0"), AgentProto.encodeScanAll()})
                error(AgentProto.Bad.SCHEMA, () -> AgentProto.decodeGuestPayload(payload(frame)));
        });
        test("agent bytewise and random chunks preserve three messages and offsets", () -> {
            byte[][] frames = {
                AgentProto.encodeGuest(AgentProto.GuestMsg.hello(3)),
                AgentProto.encodeGuest(AgentProto.GuestMsg.netState(true, false)),
                AgentProto.encodeGuest(AgentProto.GuestMsg.hello(Integer.MAX_VALUE))
            };
            byte[] stream = concat(frames);
            for (int seed = 0; seed < 64; seed++) {
                AgentProto.GuestReader r = new AgentProto.GuestReader();
                List<Object> out = new ArrayList<>();
                Random random = new Random(seed);
                for (int at = 0; at < stream.length;) {
                    int n = Math.min(seed == 0 ? 1 : 1 + random.nextInt(19), stream.length - at);
                    // Nonzero offset, with unrelated data on either side of the valid slice.
                    byte[] chunk = new byte[n + 6];
                    Arrays.fill(chunk, (byte) 0xff);
                    System.arraycopy(stream, at, chunk, 3, n);
                    r.push(chunk, 3, n, out);
                    r.push(chunk, 3, 0, out);
                    at += n;
                }
                check(!r.poisoned(), "valid stream");
                equal(3, out.size());
                for (int i = 0; i < frames.length; i++) bytes(frames[i], AgentProto.encodeGuest((AgentProto.GuestMsg) out.get(i)));
                AgentProto.GuestMsg state = (AgentProto.GuestMsg) out.get(1);
                equal(AgentProto.GuestMsg.Kind.NET_STATE, state.kind);
                check(state.registered && !state.validated, "boolean fields");
                equal(Integer.MAX_VALUE, ((AgentProto.GuestMsg) out.get(2)).version);
            }
        });
        test("agent BAD discards later frames in the same push and later pushes", () -> {
            byte[] good = AgentProto.encodeGuest(AgentProto.GuestMsg.hello(1));
            for (byte[] bad : new byte[][] {header(0), concat(header(2), utf("{}"))}) {
                AgentProto.GuestReader r = new AgentProto.GuestReader();
                List<Object> out = new ArrayList<>();
                byte[] stream = concat(good, bad, good);
                r.push(stream, 0, stream.length, out);
                r.push(good, 0, good.length, out);
                equal(2, out.size());
                check(out.get(0) instanceof AgentProto.GuestMsg, "first good frame survives");
                check(out.get(1) instanceof AgentProto.Bad, "single error");
                check(r.poisoned(), "permanently poisoned");
            }
        });
        test("agent rejects lengths at byte four with fixed bounded storage", () -> {
            Field buffer = AgentProto.GuestReader.class.getDeclaredField("buffer");
            Field have = AgentProto.GuestReader.class.getDeclaredField("have");
            buffer.setAccessible(true); have.setAccessible(true);
            for (int n : new int[] {0, 1025, -1}) {
                AgentProto.GuestReader r = new AgentProto.GuestReader();
                List<Object> out = new ArrayList<>();
                byte[] h = header(n);
                r.push(h, 0, 3, out);
                check(out.isEmpty() && !r.poisoned(), "need four header bytes");
                r.push(h, 3, 1, out);
                equal(1, out.size()); equal(AgentProto.Bad.LENGTH, out.get(0));
                check(r.poisoned(), "no payload needed");
                equal(4, have.getInt(r));
                equal(4 + AgentProto.MSG_MAX, ((byte[]) buffer.get(r)).length);
            }
            String base = "{\"type\":\"hello\",\"version\":1}";
            byte[] json = utf(base + repeat(' ', AgentProto.MSG_MAX - utf(base).length));
            equal(AgentProto.MSG_MAX, json.length);
            AgentProto.GuestReader r = new AgentProto.GuestReader();
            List<Object> out = new ArrayList<>();
            byte[] stream = concat(header(json.length), json);
            r.push(stream, 0, stream.length, out);
            equal(1, out.size());
            equal(1, ((AgentProto.GuestMsg) out.get(0)).version);
            check(!r.poisoned(), "MSG_MAX accepted");
            error(AgentProto.Bad.LENGTH, () -> AgentProto.decodeGuestPayload(new byte[0]));
            error(AgentProto.Bad.LENGTH, () -> AgentProto.decodeHostPayload(new byte[1025]));
        });
        test("agent URL validators and host encoder boundaries", () -> {
            equal("appos.agent", AgentProto.PIPE);
            for (boolean https : new boolean[] {false, true}) {
                String scheme = https ? "https://" : "http://";
                String url = scheme + repeat('a', AgentProto.URL_MAX - scheme.length());
                check(AgentProto.probeUrlOk(https, url), "512 bytes");
                check(!AgentProto.probeUrlOk(https, url + "a"), "513 bytes");
                check(AgentProto.probeUrlOk(https, ""), "image default");
                check(!AgentProto.probeUrlOk(https, null), "null invalid");
                for (String tail : new String[] {"", "/path", "a b", "a\\b", "a\"b", "é", "a\n", "a\u007f", "a\u0000", "\ud800"})
                    check(!AgentProto.probeUrlOk(https, scheme + tail), "invalid URL tail");
                check(AgentProto.probeUrlOk(https, scheme + "x/path?x=1&y=%20#z"), "printable URL");
            }
            for (int mtu : new int[] {-1, 0, 1279, 65536, Integer.MAX_VALUE})
                equal(null, AgentProto.encodeNetUp(false, mtu));
            equal(null, AgentProto.encodeProbe("http://x", "ftp://x"));
            equal(null, AgentProto.encodeProbe("http://" + repeat('a', 505), "https://" + repeat('a', 504)));
            equal(null, AgentProto.encodeProbe(null, ""));
            throwsType(IllegalArgumentException.class, () -> AgentProto.encodeGuest(AgentProto.GuestMsg.hello(0)));
            error(AgentProto.Bad.UTF8, () -> AgentProto.decodeGuestPayload(new byte[] {(byte) 0xff, 0}));
            error(AgentProto.Bad.JSON, () -> AgentProto.decodeGuestPayload(utf("{\"type\":\"hello\",\"version\":{\"x\":{\"x\":{\"x\":{}}}}}")));
            // Braces, brackets, escaped quotes and backslashes in strings do not add depth.
            error(AgentProto.Bad.SCHEMA, () -> AgentProto.decodeGuestPayload(utf("{\"type\":\"[[[[[\\\"\\\\{{{{{\",\"version\":1}")));
        });
    }
}
