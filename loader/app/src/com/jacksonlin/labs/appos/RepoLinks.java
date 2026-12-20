package com.jacksonlin.labs.appos;

/**
 * M10-06 (01-方案 D11, §3.2): single centralized repository URL constant.
 * Every outbound repository link (Releases, Adaptation board, Adaptation guide, Discussions,
 * tracking issues, and new-issue forms) derives from {@link #BASE_URL}.
 */
final class RepoLinks {
    /** The public repository (open-source mirror of the development repo). */
    static final String BASE_URL = "https://github.com/jacksonlin-labs/AppOS";

    private RepoLinks() {}

    static String releases() {
        return BASE_URL + "/releases";
    }

    static String adaptationBoard() {
        return BASE_URL + "/issues?q=is%3Aissue+label%3Aadaptation";
    }

    static String adaptationGuide() {
        return BASE_URL + "/blob/main/docs/adaptation.md";
    }

    static String discussions() {
        return BASE_URL + "/discussions";
    }

    static String issue(int number) {
        if (number <= 0) return adaptationBoard();
        return BASE_URL + "/issues/" + number;
    }

    static String issue(String ref) {
        if (ref == null) return adaptationBoard();
        String s = ref.trim();
        if (s.startsWith("https://")) {
            return isSafeHttpsUrl(s) ? s : adaptationBoard();
        }
        if (s.startsWith("#")) s = s.substring(1).trim();
        if (s.isEmpty() || s.length() > 10) return adaptationBoard();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return adaptationBoard();
        }
        return BASE_URL + "/issues/" + s;
    }

    /** Extracts a numeric issue id from a catalog HTTPS URL or "#N"/"N" string, or null if none. */
    static String issueNumber(String ref) {
        if (ref == null) return null;
        String s = ref.trim();
        if (s.startsWith("https://")) {
            if (!isSafeHttpsUrl(s)) return null;
            int idx = s.lastIndexOf("/issues/");
            if (idx < 0) return null;
            s = s.substring(idx + "/issues/".length());
            int slash = s.indexOf('/');
            if (slash >= 0) s = s.substring(0, slash);
            int query = s.indexOf('?');
            if (query >= 0) s = s.substring(0, query);
            int hash = s.indexOf('#');
            if (hash >= 0) s = s.substring(0, hash);
        } else if (s.startsWith("#")) {
            s = s.substring(1).trim();
        }
        if (s.isEmpty() || s.length() > 10) return null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return null;
        }
        return s;
    }

    private static boolean isSafeHttpsUrl(String url) {
        if (url.length() <= "https://".length() || url.length() > 512) return false;
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c <= 0x20 || c >= 0x7F) return false;
        }
        return true;
    }

    static String newIssueBase() {
        return BASE_URL + "/issues/new";
    }
}
