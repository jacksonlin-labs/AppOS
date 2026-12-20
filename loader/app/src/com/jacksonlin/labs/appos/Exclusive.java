package com.jacksonlin.labs.appos;

/**
 * M5-10 (CR M5-06-2's transition rule): a guest and the App's own network or store work
 * never overlap. Until M6 closes it, malicious guest code of the same uid could take an
 * inet socket the App holds (pidfd_getfd, ptrace); so while a guest instance runs no
 * download (nor the license check's fetch) starts, and while a download or an unpack is
 * in flight no guest boots. One lock decides both, so there is no window between the
 * two checks.
 *
 * Jobs count: the image pipeline holds one for its whole run and the unpack it starts
 * holds another, so the hand-over from download to unpack never lets a guest in.
 *
 * Pure Java (no android.*): loader/app/jvmtest.sh tests it on the host JVM.
 */
final class Exclusive {
    /** The App's one instance. */
    static final Exclusive APP = new Exclusive();

    private boolean guest;
    private int jobs;

    /** A host job (download, license fetch, unpack) may start: true when no guest runs;
     * the caller then calls endJob() exactly once. */
    synchronized boolean tryJob() {
        if (guest) return false;
        jobs++;
        return true;
    }

    synchronized void endJob() {
        if (jobs <= 0) throw new IllegalStateException("endJob without a job");
        jobs--;
    }

    /** A guest may start: true when no other guest and no job runs; the caller then calls
     * endGuest() exactly once, after the guest's processes are gone. */
    synchronized boolean tryGuest() {
        if (guest || jobs > 0) return false;
        guest = true;
        return true;
    }

    synchronized void endGuest() {
        if (!guest) throw new IllegalStateException("endGuest without a guest");
        guest = false;
    }

    synchronized boolean guestRunning() { return guest; }

    synchronized int jobs() { return jobs; }
}
