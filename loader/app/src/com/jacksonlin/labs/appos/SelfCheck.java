package com.jacksonlin.labs.appos;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pure evaluation of docs/10 T8 and docs/12 §10.1; PPK is handled by Wizard. */
final class SelfCheck {
    enum Tier { PASS, TRY, REJECT }
    /** HOST_SDK is recorded only; installation enforces minSdk. */
    enum Key { ABI, PAGE_SIZE, HOST_SDK, KERNEL, MECHANISM, DEVICE, MEMORY, STORAGE }
    enum Memory { GB8, GB6, LOW }
    static final long GIB = 1L << 30;
    static final long MEMORY_PASS = 7 * GIB;
    static final long MEMORY_TRY = 11 * GIB / 2;
    static final long STORAGE_FIRST_INSTALL = 6_000_000_000L;
    static final long PAGE_SIZE = 4096;
    static final long MECHANISM_TIMEOUT_MS = 5000;
    private static final Pattern KERNEL_VERSION = Pattern.compile("^([0-9]+)\\.([0-9]+)");

    static final class Input {
        public String[] abis64 = new String[0];
        public long pageSize;
        public int sdk;
        public String kernel;
        public String device;
        public long totalMem;
        public long availableBytes;
        public long requiredBytes;
        public int mechanismExit = -1;
        public boolean mechanismTimedOut;
        public String mechanismOutput;
        public long mechanismMs = -1;
    }

    static final class Item {
        final Key key;
        final Tier tier;
        final String value;
        final String reason;

        Item(Key key, Tier tier, String value, String reason) {
            this.key = key;
            this.tier = tier;
            this.value = value;
            this.reason = reason;
        }
    }

    static final class Result {
        final List<Item> items;
        final Tier verdict;
        final Memory memory;
        final boolean officialDevice;
        final boolean downloadAllowed;

        private Result(List<Item> items, Memory memory, boolean officialDevice, boolean downloadAllowed) {
            this.items = Collections.unmodifiableList(new ArrayList<>(items));
            Tier verdict = Tier.PASS;
            for (Item item : items) {
                if (item.tier == Tier.REJECT) verdict = Tier.REJECT;
                else if (item.tier == Tier.TRY && verdict == Tier.PASS) verdict = Tier.TRY;
            }
            this.verdict = verdict;
            this.memory = memory;
            this.officialDevice = officialDevice;
            this.downloadAllowed = downloadAllowed;
        }

        Item item(Key key) { return items.get(key.ordinal()); }
    }

    static Result evaluate(Input in) {
        List<Item> items = new ArrayList<>();
        String[] abis = in.abis64 == null ? new String[0] : in.abis64;
        boolean arm64 = false;
        for (String abi : abis) if ("arm64-v8a".equals(abi)) arm64 = true;
        items.add(new Item(Key.ABI, arm64 ? Tier.PASS : Tier.REJECT,
                String.join(",", abis), arm64 ? "ok" : "no_arm64"));
        boolean pageOk = in.pageSize == PAGE_SIZE;
        items.add(new Item(Key.PAGE_SIZE, pageOk ? Tier.PASS : Tier.REJECT,
                Long.toString(in.pageSize), pageOk ? "ok" : "page_size"));
        items.add(new Item(Key.HOST_SDK, Tier.PASS, Integer.toString(in.sdk), "recorded"));
        boolean kernelOk = kernelOk(in.kernel);
        items.add(new Item(Key.KERNEL, kernelOk ? Tier.PASS : Tier.REJECT,
                in.kernel == null ? "" : in.kernel,
                kernelOk ? "ok" : kernelVersion(in.kernel) == null ? "kernel_unparsed" : "kernel_old"));
        String mechanismReason = mechanismReason(in.mechanismExit, in.mechanismTimedOut, in.mechanismOutput);
        items.add(new Item(Key.MECHANISM, "ok".equals(mechanismReason) ? Tier.PASS : Tier.REJECT,
                Long.toString(in.mechanismMs), mechanismReason));
        boolean officialDevice = official(in.device, in.sdk);
        items.add(new Item(Key.DEVICE, officialDevice ? Tier.PASS : Tier.TRY,
                (in.device == null ? "" : in.device) + "/" + in.sdk,
                officialDevice ? "ok" : "untested_device"));
        Memory memory = memory(in.totalMem);
        items.add(new Item(Key.MEMORY, memory == Memory.GB8 ? Tier.PASS : Tier.TRY,
                Long.toString(in.totalMem), memory == Memory.GB8 ? "ok" :
                memory == Memory.GB6 ? "memory_untested" : "memory_low"));
        boolean downloadAllowed = in.requiredBytes <= 0 || in.availableBytes >= in.requiredBytes;
        items.add(new Item(Key.STORAGE, downloadAllowed ? Tier.PASS : Tier.TRY,
                Long.toString(in.availableBytes), downloadAllowed ? "ok" : "storage_low"));
        return new Result(items, memory, officialDevice, downloadAllowed);
    }

    static boolean official(String device, int sdk) {
        return ("redfin".equals(device) && sdk == 34) || ("panther".equals(device) && sdk == 37);
    }

    static Memory memory(long totalMem) {
        return totalMem >= MEMORY_PASS ? Memory.GB8 : totalMem >= MEMORY_TRY ? Memory.GB6 : Memory.LOW;
    }

    static int[] kernelVersion(String release) {
        if (release == null) return null;
        Matcher match = KERNEL_VERSION.matcher(release);
        if (!match.find()) return null;
        try {
            return new int[] { Integer.parseInt(match.group(1)), Integer.parseInt(match.group(2)) };
        } catch (NumberFormatException overflow) {
            return null;
        }
    }

    static boolean kernelOk(String release) {
        int[] version = kernelVersion(release);
        return version != null && (version[0] > 4 || (version[0] == 4 && version[1] >= 19));
    }

    static String mechanismReason(int exit, boolean timedOut, String output) {
        if (timedOut) return "mechanism_timeout";
        if (exit == -1) return "mechanism_not_started";
        if (exit >= 128) return "mechanism_signal";
        if (exit == 1) return "mechanism_auxv";
        if (exit == 2) return "mechanism_filter";
        if (exit == 4) return "mechanism_sigsys";
        if (exit == 127) return "mechanism_exec";
        if (exit != 0) return "mechanism_exit";
        boolean pass = false;
        if (output != null) for (String line : output.split("\n")) {
            if (!line.contains("\"case\":\"selfcheck\"")) continue;
            if (line.contains("\"result\":\"fail\"")) return "mechanism_no_pass_line";
            if (line.contains("\"result\":\"pass\"")) pass = true;
        }
        return pass ? "ok" : "mechanism_no_pass_line";
    }

    static String cacheKey(String fingerprint, int versionCode) {
        return (fingerprint == null ? "" : fingerprint) + "#" + versionCode;
    }
}
