package com.jacksonlin.labs.appos;

import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class ExclusiveTest {
    static void run() {
        test("Exclusive guest blocks jobs and second guest", () -> {
            Exclusive lock = new Exclusive();
            check(lock.tryGuest(), "first guest rejected"); check(lock.guestRunning(), "guest not recorded");
            check(!lock.tryJob(), "job admitted with guest");
            check(!lock.tryGuest(), "second guest admitted"); equal(0, lock.jobs());
            lock.endGuest(); check(!lock.guestRunning(), "guest not released");
            check(lock.tryJob(), "job still blocked"); lock.endJob();
        });
        test("Exclusive two jobs hold exclusion until both end", () -> {
            Exclusive lock = new Exclusive();
            check(lock.tryJob() && lock.tryJob(), "jobs rejected"); equal(2, lock.jobs());
            check(!lock.tryGuest(), "guest admitted with jobs");
            lock.endJob(); equal(1, lock.jobs()); check(!lock.tryGuest(), "guest admitted with one job");
            lock.endJob(); equal(0, lock.jobs()); check(lock.tryGuest(), "guest rejected without jobs");
            lock.endGuest();
        });
        test("Exclusive excess release throws", () -> {
            Exclusive lock = new Exclusive();
            throwsType(IllegalStateException.class, lock::endGuest);
            throwsType(IllegalStateException.class, lock::endJob);
            check(lock.tryGuest(), "guest rejected"); lock.endGuest();
            throwsType(IllegalStateException.class, lock::endGuest);
            check(lock.tryJob(), "job rejected"); lock.endJob();
            throwsType(IllegalStateException.class, lock::endJob);
            equal(0, lock.jobs()); check(!lock.guestRunning(), "guest remains");
        });
        test("Exclusive eight threads times 10000 operations", () -> {
            final Exclusive lock = new Exclusive();
            final AtomicInteger guests = new AtomicInteger(), jobs = new AtomicInteger();
            final AtomicReference<Throwable> failure = new AtomicReference<>();
            final AtomicInteger guestSuccess = new AtomicInteger(), jobSuccess = new AtomicInteger();
            final CountDownLatch ready = new CountDownLatch(8), start = new CountDownLatch(1), done = new CountDownLatch(8);
            Thread[] threads = new Thread[8];
            for (int id = 0; id < threads.length; id++) {
                final int seed = id;
                threads[id] = new Thread(() -> {
                    try {
                        Random random = new Random(0x510L + seed);
                        ready.countDown(); start.await();
                        for (int i = 0; i < 10000; i++) {
                            if (random.nextBoolean()) {
                                if (lock.tryGuest()) {
                                    try {
                                        equal(1, guests.incrementAndGet()); equal(0, jobs.get());
                                        guestSuccess.incrementAndGet();
                                        if (random.nextBoolean()) Thread.yield();
                                        equal(0, jobs.get());
                                    } finally { guests.decrementAndGet(); lock.endGuest(); }
                                }
                            } else if (lock.tryJob()) {
                                try {
                                    jobs.incrementAndGet(); equal(0, guests.get()); jobSuccess.incrementAndGet();
                                    if (random.nextBoolean()) Thread.yield();
                                    equal(0, guests.get());
                                } finally { jobs.decrementAndGet(); lock.endJob(); }
                            }
                        }
                    } catch (Throwable e) { failure.compareAndSet(null, e); }
                    finally { done.countDown(); }
                }, "exclusive-test-" + id);
                threads[id].setDaemon(true);
                threads[id].start();
            }
            check(ready.await(10, TimeUnit.SECONDS), "workers did not start"); start.countDown();
            check(done.await(30, TimeUnit.SECONDS), "workers did not finish");
            for (Thread thread : threads) thread.join();
            if (failure.get() != null) throw new AssertionError("concurrent exclusion violated", failure.get());
            equal(0, guests.get()); equal(0, jobs.get()); equal(0, lock.jobs());
            check(!lock.guestRunning(), "guest remains");
            check(guestSuccess.get() > 0 && jobSuccess.get() > 0, "both paths must execute");
        });
    }
}
