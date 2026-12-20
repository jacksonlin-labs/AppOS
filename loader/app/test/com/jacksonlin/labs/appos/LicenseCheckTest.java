package com.jacksonlin.labs.appos;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class LicenseCheckTest {
    private static LicenseCheck.Result parse(File fixtures, String xml, String name) throws Exception {
        try (InputStream in = new FileInputStream(new File(fixtures, xml))) {
            return LicenseCheck.parse(in, name);
        }
    }

    static void run(File fixtures) {
        test("LicenseCheck prefixed manifest and first matching archive", () -> {
            LicenseCheck.Result result = parse(fixtures, "prefixed.xml", "arm64-v8a-34_r04.zip");
            check(result.found, "archive missing");
            equal("android-sdk-license", result.license);
            equal(705115396L, result.size);
            equal("abcdef0123456789abcdef0123456789abcdef01", result.sha1);
            equal("system-images;android-34;default;arm64-v8a", result.path);
            result = parse(fixtures, "prefixed.xml", "other.zip");
            equal("wrong-package", result.path);
            equal(1L, result.size);
            equal("wrong-license", result.license);
        });
        test("LicenseCheck plain manifest", () -> {
            LicenseCheck.Result result = parse(fixtures, "plain.xml", "plain.zip");
            check(result.found, "archive missing"); equal("android-sdk-license", result.license);
            equal(12345L, result.size); equal("abcdef", result.sha1); equal("plain-package", result.path);
        });
        test("LicenseCheck no matching archive defaults", () -> {
            LicenseCheck.Result result = parse(fixtures, "prefixed.xml", "absent.zip");
            check(!result.found, "unexpected match"); equal(null, result.license);
            equal(-1L, result.size); equal(null, result.sha1); equal(null, result.path);
        });
        for (String name : new String[] {"missing.zip", "invalid-size.zip", "overflow.zip"})
            test("LicenseCheck absent or invalid metadata " + name, () -> {
                LicenseCheck.Result result = parse(fixtures, "plain.xml", name);
                check(result.found, "archive missing"); equal(null, result.license);
                equal(-1L, result.size); equal(null, result.sha1); equal(null, result.path);
            });
        test("LicenseCheck URL match is exact", () -> {
            check(!parse(fixtures, "plain.xml", "segment.zip").found, "matched a URL suffix");
        });
        for (String file : new String[] {"malformed.xml", "doctype.xml", "external.xml", "doctype-only.xml"})
            test("LicenseCheck refuses " + file, () -> throwsType(Exception.class,
                    () -> parse(fixtures, file, "anything.zip")));
        test("LicenseCheck reads at most MAX_BYTES plus one", () -> {
            final int[] count = {0};
            InputStream oversized = new InputStream() {
                @Override public int read() { count[0]++; return ' '; }
                @Override public int read(byte[] buffer, int off, int len) {
                    java.util.Arrays.fill(buffer, off, off + len, (byte) ' ');
                    count[0] += len;
                    return len;
                }
            };
            throwsType(Exception.class, () -> LicenseCheck.parse(oversized, "image.zip"));
            equal(LicenseCheck.MAX_BYTES + 1, count[0]);
        });
        test("LicenseCheck accepts exactly MAX_BYTES", () -> {
            byte[] data = new byte[LicenseCheck.MAX_BYTES];
            java.util.Arrays.fill(data, (byte) ' ');
            byte[] xml = "<sdk-sys-img/>".getBytes(StandardCharsets.UTF_8);
            System.arraycopy(xml, 0, data, 0, xml.length);
            check(!LicenseCheck.parse(new ByteArrayInputStream(data), "x").found, "unexpected match");
        });
        test("LicenseCheck fileName removes query and fragment", () -> {
            equal("arm64-v8a-34_r04.zip", LicenseCheck.fileName("https://dl.google.com/a/b/arm64-v8a-34_r04.zip?x=1"));
            equal("file.zip", LicenseCheck.fileName("https://example.invalid/file.zip#fragment/ignored"));
            equal("file.zip", LicenseCheck.fileName("https://example.invalid/file.zip?next=/other#x"));
            equal("file.zip", LicenseCheck.fileName("https://example.invalid/file.zip#x?next=/other"));
            equal("file.zip", LicenseCheck.fileName("file.zip"));
            equal("", LicenseCheck.fileName("https://example.invalid/path/"));
        });
    }
}
