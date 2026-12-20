package com.jacksonlin.labs.appos;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import static com.jacksonlin.labs.appos.JvmTests.*;

/** M8-02: shared appos_proto::sensor fixtures and pure SensorEvent conversion. */
final class CtlSensorTest {
    private CtlSensorTest() {}

    private static Ctl.Header parse(String json) throws Exception {
        byte[] data = json.getBytes(StandardCharsets.UTF_8);
        return Ctl.classify(Ctl.Json.parse(data, 0, data.length));
    }

    static void run(File fixtures) {
        test("sensor shared canonical samples and controls", () -> {
            int samples = 0, controls = 0, rejected = 0;
            for (String line : Files.readAllLines(new File(fixtures, "sensor/samples.txt").toPath(), StandardCharsets.UTF_8)) {
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] parts = line.split(" ", 3);
                if (parts[0].equals("sample") && parts[1].equals("ok")) {
                    samples++;
                    Ctl.Header h = parse(parts[2]);
                    equal(Ctl.Sensor.SAMPLE, h.event());
                    bytes(parts[2].getBytes(StandardCharsets.UTF_8), Ctl.Json.encode(h.fields));
                } else if (parts[0].equals("control")) {
                    Ctl.Sensor.Control c = Ctl.Sensor.control(parse(parts[2]));
                    if (parts[1].equals("ok")) {
                        controls++;
                        check(c != null, line);
                        Ctl.Header canonical = Ctl.Header.event(Ctl.Sensor.CONTROL, "sensors",
                                c.on ? Collections.singletonList(Ctl.Sensor.ACCEL) : Collections.emptyList(),
                                "delay-ms", (long) c.delayMs);
                        bytes(parts[2].getBytes(StandardCharsets.UTF_8), Ctl.Json.encode(canonical.fields));
                    } else {
                        rejected++;
                        equal(null, c);
                    }
                }
            }
            check(samples >= 3 && controls >= 3 && rejected >= 10, "shared fixture coverage");
        });
        test("sensor units rounding NaN negative zero and timestamp", () -> {
            Ctl.Header h = Ctl.Sensor.of(9.80665f, -0.0f, Float.NaN, 123456789L);
            equal(9806650L, h.num("x", -1));
            equal(0L, h.num("y", -1)); equal(0L, h.num("z", -1));
            equal(123456L, h.num("t", -1));
            equal(Ctl.Kind.EVENT, h.kind); equal(0L, h.id); equal(false, h.fd);
            equal(7, h.fields.size()); equal(Ctl.Sensor.ACCEL, h.str("type"));
            bytes("{\"id\":0,\"event\":\"sensor\",\"type\":\"acceleration\",\"x\":9806650,\"y\":0,\"z\":0,\"t\":123456}"
                    .getBytes(StandardCharsets.UTF_8), Ctl.Json.encode(h.fields));
            h = Ctl.Sensor.of(100f, -100f, Float.POSITIVE_INFINITY, -1);
            equal((long) Ctl.Sensor.AXIS_MAX, h.num("x", 0));
            equal(-(long) Ctl.Sensor.AXIS_MAX, h.num("y", 0));
            equal((long) Ctl.Sensor.AXIS_MAX, h.num("z", 0)); equal(0L, h.num("t", -1));
            h = Ctl.Sensor.of(Float.NEGATIVE_INFINITY, 0.0000015f, -0.0000015f, Long.MAX_VALUE);
            equal(-(long) Ctl.Sensor.AXIS_MAX, h.num("x", 0));
            equal(2L, h.num("y", 0)); equal(-2L, h.num("z", 0));
            equal(Long.MAX_VALUE / 1000, h.num("t", -1));
        });
        test("sensor control strict header and JSON types", () -> {
            equal(null, Ctl.Sensor.control(null));
            equal(null, Ctl.Sensor.control(Ctl.Header.request(1, Ctl.Sensor.CONTROL)));
            equal(null, Ctl.Sensor.control(Ctl.Header.ok(1)));
            Ctl.Header h = Ctl.Header.event(Ctl.Sensor.CONTROL, "sensors", Collections.emptyList(), "delay-ms", 200L);
            for (String key : Arrays.asList("id", "event", "sensors", "delay-ms")) {
                Object saved = h.fields.remove(key);
                equal(null, Ctl.Sensor.control(h));
                h.fields.put(key, saved);
            }
            for (Object bad : Arrays.asList(Ctl.Json.NULL, true, 200.0, "200", Collections.emptyList())) {
                h.fields.put("delay-ms", bad);
                equal(null, Ctl.Sensor.control(h));
            }
            h.fields.put("delay-ms", 200L);
            h.fields.put("id", 0); // An Integer is not the Long produced by Json.
            equal(null, Ctl.Sensor.control(h));
            h.fields.put("id", 0L);
            check(Ctl.Sensor.control(h) != null, "reordered fields accepted");
            h.fields.put("fd", false);
            equal(null, Ctl.Sensor.control(h));
        });
        test("sensors available, the bytes appos_proto::sensor::available_event makes", () -> {
            bytes("{\"id\":0,\"event\":\"sensors\",\"available\":[\"acceleration\"]}".getBytes(StandardCharsets.UTF_8),
                    Ctl.Json.encode(Ctl.Sensor.available(true).fields));
            bytes("{\"id\":0,\"event\":\"sensors\",\"available\":[]}".getBytes(StandardCharsets.UTF_8),
                    Ctl.Json.encode(Ctl.Sensor.available(false).fields));
        });
    }
}
