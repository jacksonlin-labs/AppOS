package com.jacksonlin.labs.appos;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * M10-06 (01-方案 D11, §4.4): pure-Java GitHub issue link builder for the confirmation sheet.
 *
 * <p>Privacy boundary:
 * <ul>
 *   <li>Exactly 5 confirmation fields: AppOS version, image (id &amp; API), stage &amp; reason code,
 *       device model, and host Android version.</li>
 *   <li>No exit code, page size, account info, file paths, or console logs ever enter the URL.</li>
 *   <li>URLs exceeding {@link #MAX_URL_LENGTH} drop the {@code body} query parameter and provide
 *       the Markdown body in {@link Result#clipboardBody} for the user to paste manually.</li>
 * </ul>
 */
final class IssueLink {
    static final int MAX_URL_LENGTH = 2000;
    static final int MAX_FIELD_CHARS = 120;
    static final String TEMPLATE_ADAPT = "adaptation_report.md";
    static final String TEMPLATE_BUG = "bug_report.md";
    static final String MANUAL_DIAG_NOTE = "诊断 zip 请手动附上（AppOS 不会自动上传）。";

    private IssueLink() {}

    static final class Input {
        final String appVersion;
        final String imageId;
        final int apiLevel;
        final String release;
        final boolean verified;
        final String stageLabel;
        final String reasonCode;
        final String deviceModel;
        final String hostAndroid;

        Input(String appVersion, String imageId, int apiLevel, String release, boolean verified,
                String stageLabel, String reasonCode, String deviceModel, String hostAndroid) {
            this.appVersion = clean(appVersion, "unknown");
            this.imageId = clean(imageId, Systems.DEFAULT_ID);
            this.apiLevel = Math.max(1, apiLevel);
            this.release = clean(release, String.valueOf(this.apiLevel));
            this.verified = verified;
            this.stageLabel = clean(stageLabel, "运行报告");
            this.reasonCode = clean(reasonCode, "");
            this.deviceModel = clean(deviceModel, "unknown");
            this.hostAndroid = clean(hostAndroid, "Android");
        }
    }

    static final class Field {
        final String key;
        final String value;
        final boolean mono;

        Field(String key, String value, boolean mono) {
            this.key = key;
            this.value = value;
            this.mono = mono;
        }
    }

    static final class Result {
        final String url;
        final String title;
        final String body;
        final boolean bodyTruncated;
        final String clipboardBody;
        final List<Field> fields;

        Result(String url, String title, String body, boolean bodyTruncated,
                String clipboardBody, List<Field> fields) {
            this.url = url;
            this.title = title;
            this.body = body;
            this.bodyTruncated = bodyTruncated;
            this.clipboardBody = clipboardBody;
            this.fields = Collections.unmodifiableList(new ArrayList<>(fields));
        }
    }

    static Result build(Input input) {
        return build(RepoLinks.BASE_URL, input);
    }

    static Result build(String repoBaseUrl, Input input) {
        String base = trimTrailingSlash(cleanUrlBase(repoBaseUrl));
        String imageText = input.imageId + " · API " + input.apiLevel;
        String stageText = input.reasonCode.isEmpty()
                ? input.stageLabel
                : input.stageLabel + " · " + input.reasonCode;

        List<Field> fields = new ArrayList<>(5);
        fields.add(new Field("AppOS 版本", input.appVersion, true));
        fields.add(new Field("镜像", imageText, false));
        fields.add(new Field("卡住阶段", stageText, false));
        fields.add(new Field("手机型号", input.deviceModel, false));
        fields.add(new Field("手机系统", input.hostAndroid, false));

        String template = input.verified ? TEMPLATE_BUG : TEMPLATE_ADAPT;
        String title = buildTitle(input);
        String body = buildBody(fields);

        String prefix = base + "/issues/new?template=" + encode(template) + "&title=";
        String full = prefix + encode(title) + "&body=" + encode(body);
        if (full.length() <= MAX_URL_LENGTH) {
            return new Result(full, title, body, false, body, fields);
        }

        // Over 2000 chars: drop body from URL (user pastes clipboardBody) and bound title if needed.
        int budget = Math.max(0, MAX_URL_LENGTH - prefix.length());
        String encodedTitle = encodeBounded(title, budget);
        String truncatedUrl = prefix + encodedTitle;
        return new Result(truncatedUrl, title, body, true, body, fields);
    }

    private static String buildTitle(Input input) {
        String tag = input.verified ? "[问题]" : "[适配]";
        String suffix;
        if (!input.reasonCode.isEmpty()) {
            suffix = "卡在 " + input.stageLabel;
        } else {
            suffix = input.verified ? "运行问题报告" : "运行报告";
        }
        return tag + " Android " + input.release + " (API " + input.apiLevel + ") " + suffix;
    }

    private static String buildBody(List<Field> fields) {
        StringBuilder sb = new StringBuilder();
        for (Field f : fields) {
            sb.append("- ").append(f.key).append(": ").append(f.value).append('\n');
        }
        sb.append('\n').append(MANUAL_DIAG_NOTE);
        return sb.toString();
    }

    /** Strips control characters, newlines, and Unicode BiDi controls; caps field length. */
    static String clean(String raw, String fallback) {
        if (raw == null) return fallback;
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), MAX_FIELD_CHARS));
        for (int i = 0; i < raw.length() && sb.length() < MAX_FIELD_CHARS; i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F)
                    || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069)
                    || c == 0x200E || c == 0x200F || c == 0x061C) {
                if (c == '\t' || c == '\n' || c == '\r') sb.append(' ');
                continue;
            }
            sb.append(c);
        }
        String trimmed = sb.toString().trim();
        return trimmed.isEmpty() ? fallback : trimmed;
    }

    private static String cleanUrlBase(String raw) {
        if (raw == null) return RepoLinks.BASE_URL;
        String trimmed = raw.trim();
        if (!trimmed.startsWith("https://") || trimmed.length() > MAX_URL_LENGTH) return RepoLinks.BASE_URL;
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c <= 0x20 || c >= 0x7F) return RepoLinks.BASE_URL;
        }
        return trimmed;
    }

    private static String trimTrailingSlash(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '/') end--;
        return s.substring(0, end);
    }

    /** RFC 3986 UTF-8 percent-encoding (pure Java, no android.net.Uri dependency). */
    static String encode(String s) {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            int v = b & 0xFF;
            if ((v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') || (v >= '0' && v <= '9')
                    || v == '-' || v == '_' || v == '.' || v == '~') {
                out.append((char) v);
            } else {
                out.append('%');
                out.append(HEX[(v >> 4) & 0x0F]);
                out.append(HEX[v & 0x0F]);
            }
        }
        return out.toString();
    }

    private static String encodeBounded(String s, int maxEncodedChars) {
        StringBuilder out = new StringBuilder(Math.min(maxEncodedChars, s.length() * 3));
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            String piece = encode(new String(Character.toChars(cp)));
            if (out.length() + piece.length() > maxEncodedChars) break;
            out.append(piece);
            i += Character.charCount(cp);
        }
        return out.toString();
    }

    /** Helper for tests: decodes RFC 3986 percent-encoding back to UTF-8 text. */
    static String decode(String encoded) {
        byte[] out = new byte[encoded.length()];
        int len = 0;
        for (int i = 0; i < encoded.length(); i++) {
            char c = encoded.charAt(i);
            if (c == '%' && i + 2 < encoded.length()) {
                int hi = Character.digit(encoded.charAt(i + 1), 16);
                int lo = Character.digit(encoded.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    out[len++] = (byte) ((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            out[len++] = (byte) c;
        }
        return new String(out, 0, len, StandardCharsets.UTF_8);
    }

    private static final char[] HEX = "0123456789ABCDEF".toCharArray();
}
