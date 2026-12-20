package com.jacksonlin.labs.appos;

import static com.jacksonlin.labs.appos.JvmTests.check;
import static com.jacksonlin.labs.appos.JvmTests.equal;

import java.util.LinkedHashMap;
import java.util.Map;

final class IssueLinkTest {
    private IssueLinkTest() {}

    static void run() {
        JvmTests.test("IssueLink builds exactly 5 confirmation fields and URL subset matches them", () -> {
            IssueLink.Input in = new IssueLink.Input(
                    "0.3.0-dev", "aosp35-arm64-r02", 35, "15", false,
                    "启动系统服务", "stalled", "Pixel 7", "Android 17");
            IssueLink.Result r = IssueLink.build(in);

            equal(5, r.fields.size());
            equal("AppOS 版本", r.fields.get(0).key);
            equal("0.3.0-dev", r.fields.get(0).value);
            equal("镜像", r.fields.get(1).key);
            equal("aosp35-arm64-r02 · API 35", r.fields.get(1).value);
            equal("卡住阶段", r.fields.get(2).key);
            equal("启动系统服务 · stalled", r.fields.get(2).value);
            equal("手机型号", r.fields.get(3).key);
            equal("Pixel 7", r.fields.get(3).value);
            equal("手机系统", r.fields.get(4).key);
            equal("Android 17", r.fields.get(4).value);

            check(!r.bodyTruncated, "normal URL must not truncate");
            check(r.url.length() <= IssueLink.MAX_URL_LENGTH, "URL within 2000 chars");
            check(r.url.startsWith(RepoLinks.BASE_URL + "/issues/new?"), "uses single RepoLinks base");

            Map<String, String> params = parseQuery(r.url);
            equal(3, params.size());
            equal(IssueLink.TEMPLATE_ADAPT, params.get("template"));
            equal("[适配] Android 15 (API 35) 卡在 启动系统服务", params.get("title"));

            // Every bullet line in body must come strictly from the 5 confirmation fields.
            String body = params.get("body");
            String[] lines = body.split("\n");
            int bulletCount = 0;
            for (String line : lines) {
                if (line.startsWith("- ")) {
                    IssueLink.Field f = r.fields.get(bulletCount);
                    equal("- " + f.key + ": " + f.value, line);
                    bulletCount++;
                } else if (!line.isEmpty()) {
                    equal(IssueLink.MANUAL_DIAG_NOTE, line);
                }
            }
            equal(5, bulletCount);

            // Privacy guard: no exit code or page size terms ever appear.
            check(!body.toLowerCase().contains("exit"), "must not contain exit code");
            check(!body.toLowerCase().contains("page_size") && !body.toLowerCase().contains("pagesize"),
                    "must not contain page size");
        });

        JvmTests.test("IssueLink verified version uses bug template and [问题] title", () -> {
            IssueLink.Input in = new IssueLink.Input(
                    "0.3.0", "aosp34-arm64-r04", 34, "14", true,
                    "运行中", "crashed", "Pixel 5", "Android 14");
            IssueLink.Result r = IssueLink.build(in);
            Map<String, String> params = parseQuery(r.url);
            equal(IssueLink.TEMPLATE_BUG, params.get("template"));
            equal("[问题] Android 14 (API 34) 卡在 运行中", params.get("title"));
            check(params.get("body").contains("aosp34-arm64-r04 · API 34"), "contains image");
            check(params.get("body").contains("运行中 · crashed"), "contains stage & reason");
        });

        JvmTests.test("IssueLink sanitizes control/newline/bidi injection in untrusted fields", () -> {
            IssueLink.Input in = new IssueLink.Input(
                    "0.3.0\r\n&evil=1", "aosp35-arm64-r02", 35, "15\u202E", false,
                    "启动\n系统服务\u001B[31m", "exited_early\t", "Pixel 7\u200F", "Android 17\u0000");
            IssueLink.Result r = IssueLink.build(in);
            Map<String, String> params = parseQuery(r.url);
            check(!params.containsKey("evil"), "query parameter injection must be encoded");
            check(!r.fields.get(0).value.contains("\n") && !r.fields.get(0).value.contains("\r"), "no CRLF");
            check(!r.title.contains("\u202E"), "bidi stripped from title");
            check(!r.body.contains("\u001B"), "escape stripped from body");
        });

        JvmTests.test("IssueLink truncates body when URL exceeds 2000 chars and preserves clipboardBody", () -> {
            StringBuilder longCn = new StringBuilder();
            for (int i = 0; i < 100; i++) longCn.append('适');
            IssueLink.Input in = new IssueLink.Input(
                    "0.3.0-dev-" + longCn, "aosp35-arm64-r02", 35, "15", false,
                    longCn.toString(), "stalled", longCn.toString(), "Android " + longCn);
            IssueLink.Result r = IssueLink.build(in);
            check(r.bodyTruncated, "must mark bodyTruncated when > 2000 chars");
            check(r.url.length() <= IssueLink.MAX_URL_LENGTH, "truncated URL <= 2000 chars");
            check(!r.url.contains("&body="), "body query param dropped on truncation");
            check(r.clipboardBody.contains("aosp35-arm64-r02 · API 35"), "clipboardBody preserves full markdown");
            check(r.clipboardBody.contains(IssueLink.MANUAL_DIAG_NOTE), "clipboardBody keeps manual note");
        });

        JvmTests.test("RepoLinks derives all endpoints from single BASE_URL constant", () -> {
            check(RepoLinks.releases().startsWith(RepoLinks.BASE_URL + "/"), "releases");
            check(RepoLinks.adaptationBoard().startsWith(RepoLinks.BASE_URL + "/"), "board");
            check(RepoLinks.adaptationGuide().startsWith(RepoLinks.BASE_URL + "/"), "guide");
            check(RepoLinks.discussions().startsWith(RepoLinks.BASE_URL + "/"), "discussions");
            equal(RepoLinks.BASE_URL + "/issues/42", RepoLinks.issue(42));
            equal(RepoLinks.BASE_URL + "/issues/42", RepoLinks.issue("#42"));
            equal("https://github.com/OWNER/REPO/issues/99",
                    RepoLinks.issue("https://github.com/OWNER/REPO/issues/99"));
            equal("99", RepoLinks.issueNumber("https://github.com/OWNER/REPO/issues/99"));
            equal("42", RepoLinks.issueNumber("#42"));
            equal(RepoLinks.adaptationBoard(), RepoLinks.issue("http://insecure.example/issues/1"));
            equal(RepoLinks.adaptationBoard(), RepoLinks.issue("https://github.com/bad url"));
            equal(RepoLinks.adaptationBoard(), RepoLinks.issue(0));
        });

        JvmTests.test("RunRecord.toSnapshot reconstructs persisted failure for notification recovery", () -> {
            RunRecord bootCrash = new RunRecord(1, "aosp35-arm64-r02", BootStages.Outcome.FAILED,
                    BootStages.Stage.STARTING_SERVICES, BootStages.Reason.CRASHED, 9,
                    1735689600000L, 45_000L, 3, "0.2.0-dev");
            BootStages.Snapshot snap = bootCrash.toSnapshot();
            equal(BootStages.Outcome.FAILED, snap.outcome);
            equal(BootStages.Stage.STARTING_SERVICES, snap.stage);
            equal(BootStages.Reason.CRASHED, snap.reason);
            check(!snap.bootCompleted, "boot-stage crash must keep bootCompleted=false");
            equal(3, snap.zygoteRestarts);
            equal(45_000L, snap.elapsedMs);

            RunRecord runtimeCrash = new RunRecord(1, Systems.DEFAULT_ID, BootStages.Outcome.FAILED,
                    BootStages.Stage.BOOT_COMPLETED, BootStages.Reason.CRASHED, 137,
                    1735689600100L, 720_000L, 0, "0.2.0");
            check(runtimeCrash.toSnapshot().bootCompleted, "post-boot crash must set bootCompleted=true");
        });
    }

    private static Map<String, String> parseQuery(String url) {
        int q = url.indexOf('?');
        check(q >= 0, "URL missing query string");
        Map<String, String> map = new LinkedHashMap<>();
        for (String pair : url.substring(q + 1).split("&")) {
            int eq = pair.indexOf('=');
            check(eq > 0, "bad query pair: " + pair);
            String k = IssueLink.decode(pair.substring(0, eq));
            String v = IssueLink.decode(pair.substring(eq + 1));
            map.put(k, v);
        }
        return map;
    }
}
