package com.jacksonlin.labs.appos;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import static com.jacksonlin.labs.appos.JvmTests.*;

/** M7-09: Ctl.Battery against the samples appos_proto::battery checks too. */
final class CtlBatteryTest {
    private CtlBatteryTest() {}

    private static int index(String[] names, String s) {
        for (int i = 0; i < names.length; i++) if (names[i].equals(s)) return i;
        throw new AssertionError("unknown " + s);
    }
    private static final String[] STATUS = {"", "unknown", "charging", "discharging", "not-charging", "full"};
    private static final String[] HEALTH = {"", "unknown", "good", "overheat", "dead", "over-voltage", "failure", "cold"};

    private static int plugged(String p) {
        switch (p) {
            case "none": return 0;
            case "ac": return 1;
            case "usb": return 2;
            case "wireless": return 4;
            case "dock": return 8;
            default: throw new AssertionError("unknown plugged " + p);
        }
    }

    /** An ok sample, rebuilt from BatteryManager's values as Battery.of does: the same bytes. */
    private static void ok(String json) throws Exception {
        byte[] want = json.getBytes(StandardCharsets.UTF_8);
        Ctl.Header h = Ctl.classify(Ctl.Json.parse(want, 0, want.length));
        Ctl.Header got = Ctl.Battery.of((int) h.num("level", -1), 100, index(STATUS, h.str("status")),
                index(HEALTH, h.str("health")), plugged(h.str("plugged")), (int) h.num("temp", 0),
                (int) h.num("voltage", 0), h.str("technology"));
        check(got != null, "a message");
        bytes(want, Ctl.Json.encode(got.fields));
    }

    static void run(File fixtures) {
        test("battery shared samples (ok lines)", () -> {
            int count = 0;
            for (String line : Files.readAllLines(new File(fixtures, "battery/samples.txt").toPath(), StandardCharsets.UTF_8)) {
                if (line.isEmpty() || line.startsWith("#") || !line.startsWith("ok ")) continue;
                count++;
                try { ok(line.substring(3)); }
                catch (Throwable failure) { throw new AssertionError("battery sample " + count, failure); }
            }
            equal(5, count);
        });
        test("battery mapping of BatteryManager values", () -> {
            equal("unknown", Ctl.Battery.status(1)); equal("unknown", Ctl.Battery.status(99));
            equal("not-charging", Ctl.Battery.status(4)); equal("full", Ctl.Battery.status(5));
            equal("over-voltage", Ctl.Battery.health(5)); equal("unknown", Ctl.Battery.health(0));
            equal("ac", Ctl.Battery.plugged(3)); equal("usb", Ctl.Battery.plugged(2));
            equal("wireless", Ctl.Battery.plugged(4)); equal("dock", Ctl.Battery.plugged(8));
            equal("none", Ctl.Battery.plugged(0));
            equal(75, Ctl.Battery.percent(3, 4)); equal(100, Ctl.Battery.percent(100, 100));
            equal(100, Ctl.Battery.percent(120, 100)); equal(-1, Ctl.Battery.percent(-1, 100));
            equal(-1, Ctl.Battery.percent(50, 0));
            equal("Li-ion", Ctl.Battery.technology("Li-ion"));
            equal("Unknown", Ctl.Battery.technology("Li ion")); equal("Unknown", Ctl.Battery.technology(null));
            equal("Unknown", Ctl.Battery.technology("12345678901234567"));
        });
        test("battery values clamped into the service's ranges; no level, no message", () -> {
            equal(null, Ctl.Battery.of(-1, 100, 2, 2, 1, 250, 4000, "Li-ion"));
            Ctl.Header h = Ctl.Battery.of(50, 100, 2, 2, 1, 1200, 4_400_000, "Li-ion");
            equal(1000L, h.num("temp", 0)); equal(20000L, h.num("voltage", 0));
            h = Ctl.Battery.of(50, 100, 2, 2, 1, -900, -5, "Li-ion");
            equal(-400L, h.num("temp", 0)); equal(0L, h.num("voltage", 0));
            equal(Ctl.Kind.EVENT, h.kind); equal("battery", h.event()); equal(9, h.fields.size());
        });
    }
}
