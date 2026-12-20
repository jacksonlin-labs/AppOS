package com.jacksonlin.labs.appos;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;

import static com.jacksonlin.labs.appos.JvmTests.*;

final class CatalogTest {
    static void run(File fixtures) {
        File dir = new File(fixtures, "catalog");
        test("catalog shipped images", () -> {
            byte[] shipped = read(new File(fixtures, "../../res/raw/images.json"));
            Catalog catalog = Catalog.parse(shipped);
            equal(17, catalog.all().size());
            Catalog.Entry first = catalog.byDefault();
            check(first == catalog.all().get(0), "default is the first entry");
            equal(Catalog.DEFAULT_ID, first.id);
            equal(34, first.api);
            equal("14", first.release);
            equal(Catalog.Status.VERIFIED, first.status);
            check(!first.verifiedOn.isEmpty(), "verified entry names its devices");
            Catalog.Entry api31 = catalog.get("aosp31-arm64-r04");
            equal(31, api31.api);
            check(api31.url.endsWith("arm64-v8a-31_r03.zip"), api31.url);
            Catalog.Entry api37 = catalog.get("aosp37-arm64-r06");
            equal(37, api37.api);
            check(api37.url.endsWith("arm64-v8a-37.0_r06.zip"), api37.url);
            throwsType(IllegalArgumentException.class, () -> catalog.get("unknown"));
            throwsType(UnsupportedOperationException.class, () -> catalog.all().clear());
            throwsType(UnsupportedOperationException.class, () -> first.indexes.clear());
            throwsType(UnsupportedOperationException.class, () -> first.verifiedOn.clear());
        });
        test("catalog accepts explicit members", () -> {
            Catalog catalog = Catalog.parse(read(new File(dir, "valid-members.json")));
            equal(Catalog.DEFAULT_ID, catalog.byDefault().id);
        });
        test("catalog status fields", () -> {
            Catalog catalog = Catalog.parse(read(new File(dir, "valid-statuses.json")));
            Catalog.Entry adapting = catalog.all().get(0);
            equal(Catalog.Status.ADAPTING, adapting.status);
            equal("https://example.org/issues/22", adapting.issue);
            equal("UE1A.230829.036.A1", adapting.buildId);
            check(adapting.sha256 != null && adapting.indexes != null && adapting.verifiedOn != null,
                    "optional verification fields were parsed");
            Catalog.Entry untested = catalog.all().get(1);
            equal(Catalog.Status.UNTESTED, untested.status);
            check(untested.sha256 == null && untested.buildId == null && untested.indexes == null
                    && untested.verifiedOn == null && untested.issue == null,
                    "untested entry has no optional fields");
        });
        File[] invalid = dir.listFiles((file, name) -> name.startsWith("invalid-") && name.endsWith(".json"));
        test("catalog invalid fixtures exist", () -> check(invalid != null && invalid.length > 0,
                "expected invalid catalog fixtures"));
        if (invalid != null) {
            Arrays.sort(invalid);
            for (File file : invalid) {
                test("catalog rejects " + file.getName(), () -> {
                    byte[] input = read(file);
                    throwsType(IOException.class, () -> Catalog.parse(input));
                });
            }
        }
    }

    private static byte[] read(File file) throws IOException {
        return Files.readAllBytes(file.toPath());
    }
}
