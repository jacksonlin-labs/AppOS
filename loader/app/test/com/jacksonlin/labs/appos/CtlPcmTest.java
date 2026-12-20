package com.jacksonlin.labs.appos;

import java.io.File;
import java.nio.file.Files;
import static com.jacksonlin.labs.appos.JvmTests.*;

/** M8-01: Ctl.Pcm against the header appos_proto::alsa::stream_header writes (the shared fixture,
 * checked by snd.rs's tests too). */
final class CtlPcmTest {
    private CtlPcmTest() {}

    private static byte[] fixture(File fixtures) throws Exception {
        return Files.readAllBytes(new File(fixtures, "pcm/header-48000-2-1920.bin").toPath());
    }

    static void run(File fixtures) {
        test("pcm header: the shared fixture parses", () -> {
            byte[] b = fixture(fixtures);
            equal(Ctl.Pcm.HEADER_SIZE, b.length);
            Ctl.Pcm p = Ctl.Pcm.parse(b);
            check(p != null, "a header");
            equal(48000, p.rate);
            equal(2, p.channels);
            equal(1920, p.periodFrames);
            equal(4, p.frameBytes());
        });
        test("pcm header: every field is checked", () -> {
            byte[] good = fixture(fixtures);
            int[][] bad = {
                {0, 'X'}, {3, 'N'},                 // magic
                {4, 2},                             // version
                {6, 0}, {6, 3},                     // channels 0, 3
                {16, 2},                            // format
                {18, 1},                            // reserved
            };
            for (int[] change : bad) {
                byte[] b = good.clone();
                b[change[0]] = (byte) change[1];
                check(Ctl.Pcm.parse(b) == null, "rejected: byte " + change[0] + " = " + change[1]);
            }
            check(Ctl.Pcm.parse(java.util.Arrays.copyOf(good, 19)) == null, "short");
            check(Ctl.Pcm.parse(null) == null, "null");
        });
        test("pcm header: rate and period limits", () -> {
            byte[] b = fixture(fixtures);
            b[8] = (byte) 0x3f; b[9] = (byte) 0x1f;          // 7999 Hz
            check(Ctl.Pcm.parse(b) == null, "7999 Hz");
            b[8] = (byte) 0x40;                               // 8000 Hz
            check(Ctl.Pcm.parse(b) != null && Ctl.Pcm.parse(b).rate == 8000, "8000 Hz");
            b[8] = (byte) 0x81; b[9] = (byte) 0xbb;           // 48001 Hz
            check(Ctl.Pcm.parse(b) == null, "48001 Hz");
            b = fixture(fixtures);
            b[12] = 15; b[13] = 0;                            // period 15
            check(Ctl.Pcm.parse(b) == null, "period 15");
            b[12] = 1; b[13] = 0x40;                          // 16385
            check(Ctl.Pcm.parse(b) == null, "period 16385");
            b[12] = 0; b[13] = 0; b[14] = 0; b[15] = (byte) 0x80; // 2^31: no sign trouble
            check(Ctl.Pcm.parse(b) == null, "period 2^31");
            b = fixture(fixtures);
            b[11] = (byte) 0x80;                              // rate's top bit
            check(Ctl.Pcm.parse(b) == null, "rate with the top bit");
        });
    }
}
