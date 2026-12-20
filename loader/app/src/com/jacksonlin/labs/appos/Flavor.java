package com.jacksonlin.labs.appos;

final class Flavor {
    static final boolean RELEASE = false;
    /** M6-04 (docs/12 §4.0): the guest's outbound gate. Only `build.sh --outbound-open` sets
     * it; that build is a test build, never published, and release-check refuses it. */
    static final boolean OUTBOUND_OPEN = false;
}
