package com.jacksonlin.labs.appos;

import java.nio.charset.StandardCharsets;

/**
 * M5-07 (docs/12 §7.1): the service ends with its own exit status (EXIT_STORE_MISMATCH,
 * ukernel/proto) when the store's index headers do not name the image this build ships.
 * It runs orphaned, so the App only sees the loader end as the service left it
 * (SHIM_EXIT_SERVICE_LOST, or 2 when the boot attach is what fails); the service's one
 * stderr line, which carries the exit status, says why (CR M5-07-1).
 *
 * The console is the guest's too, so the line counts only at the start of the output
 * (the check runs before any guest exists), only with one of those two loader exits,
 * and only for an instance that never reached sys.boot_completed. The page it leads to
 * is M5-12's; here it is one sentence on the powered-off page and a log line.
 */
final class StoreVersion {
    /** ukernel/proto EXIT_STORE_MISMATCH; ukernel/service/src/storecheck.rs MARKER. */
    static final int EXIT_STORE_MISMATCH = 78;
    static final String MARKER = "appos-kernel: store version mismatch (exit " + EXIT_STORE_MISMATCH + "): ";
    /** loader/shim/shim.h SHIM_EXIT_SERVICE_LOST; loader/main.c's die(2) for a failed attach. */
    static final int LOADER_SERVICE_LOST = 126, LOADER_ATTACH_FAILED = 2;
    /** Only this much of the console is looked at. */
    private static final int SCAN_CAP = 64 * 1024;

    private StoreVersion() {}

    /** Whether the instance that wrote this console and ended so was refused its store. */
    static boolean mismatch(Scan scan, int loaderExit, boolean bootCompleted) {
        return scan.seen() && !bootCompleted
                && (loaderExit == LOADER_SERVICE_LOST || loaderExit == LOADER_ATTACH_FAILED);
    }

    /** Finds MARKER at a line start in the first SCAN_CAP bytes, across read boundaries. */
    static final class Scan {
        private final StringBuilder line = new StringBuilder();
        private long scanned;
        private boolean seen;
        private String detail = "";

        boolean seen() { return seen; }
        /** The rest of the marker line, as the service wrote it (for the log). */
        String detail() { return detail; }

        void feed(byte[] buf, int n) {
            if (seen || scanned >= SCAN_CAP) return;
            int take = (int) Math.min(n, SCAN_CAP - scanned);
            scanned += take;
            // ISO-8859-1 maps each byte to one char: the ASCII marker survives any split.
            String chunk = new String(buf, 0, take, StandardCharsets.ISO_8859_1);
            int from = 0;
            while (!seen) {
                int end = chunk.indexOf('\n', from);
                if (end < 0) {
                    line.append(chunk, from, chunk.length());
                    if (line.length() > MARKER.length() + 512) line.setLength(MARKER.length() + 512);
                    return;
                }
                line.append(chunk, from, end);
                check();
                line.setLength(0);
                from = end + 1;
            }
        }

        private void check() {
            if (line.length() < MARKER.length() || !line.substring(0, MARKER.length()).equals(MARKER)) return;
            seen = true;
            StringBuilder s = new StringBuilder();
            for (int i = MARKER.length(); i < line.length() && s.length() < 200; i++) {
                char c = line.charAt(i);
                s.append(c >= 0x20 && c < 0x7f ? c : '?');
            }
            detail = s.toString();
        }
    }
}
