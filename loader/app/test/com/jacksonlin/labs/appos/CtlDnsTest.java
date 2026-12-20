package com.jacksonlin.labs.appos;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class CtlDnsTest {
    private CtlDnsTest() {}

    private static byte[] hex(String s) {
        if (s.equals("-")) return new byte[0];
        check(s.length() % 2 == 0, "even hex length");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    private static Ctl.Header frame(String s) throws Exception {
        byte[] b = hex(s);
        ByteArrayInputStream in = new ByteArrayInputStream(b);
        Ctl.Header h = Ctl.read(in);
        equal(0, in.available());
        bytes(b, Ctl.encode(h));
        Ctl.Decoder decoder = new Ctl.Decoder();
        for (int i = 0; i < b.length; i++) decoder.push(b, i, 1);
        bytes(b, Ctl.encode(decoder.next()));
        equal(null, decoder.next());
        return h;
    }

    private static void bad(String reason, Case body) throws Exception {
        try { body.run(); }
        catch (Ctl.Dns.Bad error) {
            equal(reason, error.reason);
            equal(reason, error.getMessage());
            return;
        }
        throw new AssertionError("expected DNS " + reason);
    }

    // Mirror Rust's receiving contract so Java also checks every shared reply sample.
    private static int answerErrno(Ctl.Header h) {
        if (h.kind != Ctl.Kind.REPLY) return 71;
        if (!h.ok()) {
            long n = h.num("errno", -1);
            return n >= 1 && n <= 4095 ? (int) n : 5;
        }
        if (h.fields.size() != 3 || !h.fields.containsKey("id")
                || !h.fields.containsKey("ok") || !h.fields.containsKey("a")) return 71;
        byte[] a = Ctl.Dns.b64Decode(h.str("a"));
        return a != null && a.length >= 12 && a.length <= Ctl.Dns.ANSWER_MAX ? 0 : 71;
    }

    private static void sample(String line) throws Exception {
        String[] p = line.split(" +");
        switch (p[0]) {
            case "query": {
                byte[] q = hex(p[3]);
                if (p[1].equals("ok")) {
                    Ctl.Dns.Query result = Ctl.Dns.checkQuery(q);
                    equal(Integer.parseInt(p[4]), result.id);
                    equal(Integer.parseInt(p[5]), result.questionEnd);
                    equal(Integer.parseInt(p[6]), result.udpLimit);
                } else bad(p[2], () -> Ctl.Dns.checkQuery(q));
                break;
            }
            case "error": {
                byte[] q = hex(p[2]);
                bytes(hex(p[3]), Ctl.Dns.errorReply(q, Ctl.Dns.checkQuery(q), Integer.parseInt(p[1])));
                break;
            }
            case "formerr":
                bytes(p[2].equals("-") ? null : hex(p[2]), Ctl.Dns.formerr(hex(p[1])));
                break;
            case "fit": {
                boolean ok = p[1].equals("ok");
                int off = ok ? 0 : 1;
                byte[] q = hex(p[2 + off]), a = hex(p[4 + off]);
                byte[] beforeQ = q.clone(), beforeA = a.clone();
                Ctl.Dns.Query query = Ctl.Dns.checkQuery(q);
                boolean udp = p[3 + off].equals("1");
                if (ok) bytes(hex(p[5]), Ctl.Dns.fitAnswer(q, query, a, udp));
                else bad(p[2], () -> Ctl.Dns.fitAnswer(q, query, a, udp));
                bytes(beforeQ, q); bytes(beforeA, a);
                break;
            }
            case "b64":
                if (p[1].equals("ok")) {
                    byte[] b = hex(p[2]);
                    String s = new String(hex(p[3]), StandardCharsets.UTF_8);
                    equal(s, Ctl.Dns.b64Encode(b));
                    bytes(b, Ctl.Dns.b64Decode(s));
                } else equal(null, Ctl.Dns.b64Decode(new String(hex(p[2]), StandardCharsets.UTF_8)));
                break;
            case "request":
                if (p[1].equals("ok")) {
                    byte[] q = hex(p[3]);
                    Ctl.Header h = Ctl.Header.request(Long.parseLong(p[2]), Ctl.Dns.OP, "q", Ctl.Dns.b64Encode(q));
                    bytes(hex(p[4]), Ctl.encode(h));
                    bytes(q, Ctl.Dns.queryOf(frame(p[4])));
                } else equal(null, Ctl.Dns.queryOf(frame(p[2])));
                break;
            case "answer":
                if (p[1].equals("ok")) {
                    byte[] a = hex(p[3]);
                    bytes(hex(p[4]), Ctl.encode(Ctl.Dns.answer(Long.parseLong(p[2]), a)));
                    Ctl.Header h = frame(p[4]);
                    equal(0, answerErrno(h));
                    bytes(a, Ctl.Dns.b64Decode(h.str("a")));
                } else equal(Integer.parseInt(p[2]), answerErrno(frame(p[3])));
                break;
            default: throw new AssertionError("unknown sample type " + p[0]);
        }
    }

    static void run(File fixtures) {
        test("dns shared normative samples", () -> {
            int count = 0;
            for (String line : Files.readAllLines(new File(fixtures, "dns/samples.txt").toPath(), StandardCharsets.UTF_8)) {
                if (line.isEmpty() || line.startsWith("#")) continue;
                count++;
                try { sample(line); }
                catch (Throwable failure) { throw new AssertionError("DNS sample " + count, failure); }
            }
            equal(110, count);
        });
        test("dns constants and error header bytes", () -> {
            equal(53, Ctl.Dns.PORT); equal(1024, Ctl.Dns.QUERY_MAX); equal(16384, Ctl.Dns.ANSWER_MAX);
            equal(512, Ctl.Dns.UDP_MIN); equal(4096, Ctl.Dns.UDP_MAX); equal(5000, Ctl.Dns.TIMEOUT_MS);
            equal("dns-query", Ctl.Dns.OP);
            equal(2, Ctl.Dns.SERVFAIL); equal(1, Ctl.Dns.FORMERR); equal(5, Ctl.Dns.REFUSED);
            byte[] q = hex("123401ff00010000000000000000010001");
            Ctl.Dns.Query query = Ctl.Dns.checkQuery(q);
            bytes(hex("123481920001000000000000"), Arrays.copyOf(Ctl.Dns.errorReply(q, query, Ctl.Dns.SERVFAIL), 12));
            bytes(hex("123481950001000000000000"), Arrays.copyOf(Ctl.Dns.errorReply(q, query, Ctl.Dns.REFUSED), 12));
        });
        test("dns answer length boundaries and ownership", () -> {
            for (int n : new int[] {0, 11, 16385}) equal(null, Ctl.Dns.answer(1, new byte[n]));
            equal(null, Ctl.Dns.answer(1, null));
            equal(null, Ctl.Dns.queryOf(null));
            for (int n : new int[] {12, 16384}) {
                byte[] a = new byte[n];
                Ctl.Header h = Ctl.Dns.answer(1, a);
                equal(Ctl.Kind.REPLY, h.kind); check(h.ok(), "ok answer"); equal(3, h.fields.size());
                bytes(a, Ctl.Dns.b64Decode(h.str("a")));
                a[0] = 1;
                equal(0, (int) Ctl.Dns.b64Decode(h.str("a"))[0]);
            }
            for (int n = 0; n <= 256; n++) {
                byte[] b = new byte[n];
                for (int i = 0; i < n; i++) b[i] = (byte) i;
                bytes(b, Ctl.Dns.b64Decode(Ctl.Dns.b64Encode(b)));
            }
        });
    }
}
