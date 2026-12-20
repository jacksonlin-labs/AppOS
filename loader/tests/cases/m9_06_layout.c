/* M9-06 (docs/iterations/01-镜像库主界面/01-方案.md §2, §3.2):
 * 1. Under the new systems/<id>/ layout (APPOS_GUEST_DIR=systems/aosp34-arm64-r04),
 *    the service locates both the store (/system/etc/hosts, /proc/config.gz) and rw
 *    (a guest write to /metadata/m9_06_marker lands in systems/aosp34-arm64-r04/rw/metadata/),
 *    and ZERO files or directories are created under the legacy guest/ path.
 * 2. On x86_64, the test container itself stages under /systems/aosp34-arm64-r04/ with
 *    no /guest directory.
 * 3. Omitting APPOS_GUEST_DIR still defaults to guest/ in the service (backward
 *    compatibility preserved, not deleted). */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/stat.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long, long, long, long, long, long, long);
#define gc(n, a, b, c, d) guest_call(__NR_##n, (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)

#define DEFAULT_REL_ROOT "systems/aosp34-arm64-r04"
#define MARKER_BODY "m9-06-rw-ok\n"
#if defined(__aarch64__)
#define RM "/system/bin/rm"
#else
#define RM "/bin/rm"
#endif

static int prefixed(const char *s, const char *p) {
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}
static const char *active_guest_dir(char *const envp[]) {
    if (envp) {
        for (char *const *e = envp; *e; e++) {
            if (!prefixed(*e, "APPOS_GUEST_DIR=")) continue;
            const char *v = *e + 16;
            size_t n = slen(v);
            if (n > 8 && n < 80 && prefixed(v, "systems/") && v[n - 1] != '/') {
                int ok = 1;
                for (size_t i = 0; i < n; i++) {
                    if (v[i] == '.' && i + 1 < n && v[i + 1] == '.') { ok = 0; break; }
                }
                if (ok) return v;
            }
        }
    }
    return DEFAULT_REL_ROOT;
}

static char *put(char *p, const char *s) { while (*s) *p++ = *s++; *p = 0; return p; }
static char *putnum(char *p, long v) {
    unsigned long u = (unsigned long)v; char d[24]; unsigned n = 0;
    if (v < 0) { *p++ = '-'; u = 0UL - u; }
    do { d[n++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (n) *p++ = d[--n];
    *p = 0; return p;
}
static char *putsafe(char *p, const char *s, size_t n, size_t max) {
    for (size_t i = 0; i < n && i < max; i++) {
        char c = s[i];
        *p++ = (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') ? c : '.';
    }
    *p = 0; return p;
}
static int contains(const char *s, size_t n, const char *want) {
    size_t len = slen(want);
    for (size_t i = 0; i + len <= n; i++) {
        size_t j = 0; while (j < len && s[i + j] == want[j]) j++;
        if (j == len) return 1;
    }
    return 0;
}
static int exists(const char *path) {
    char st[256];
    return s4(newfstatat, AT_FDCWD_, path, st, 0x100 /* AT_SYMLINK_NOFOLLOW */) == 0;
}
static int readable(int fd, long ms) {
    struct pollfd p = {fd, POLLIN, 0};
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    long r;
    do { r = s5(ppoll, &p, 1, &t, 0, 0); } while (r == -4);
    return r > 0 && (p.revents & (POLLIN | POLLHUP));
}
static long self_path(char *out, size_t cap) {
    long n = s4(readlinkat, AT_FDCWD_, "/proc/self/exe", out, cap - 1);
    if (n < 0) return n;
    if ((size_t)n >= cap - 1) return -36;
    out[n] = 0;
    return 0;
}
static long beside(char *out, size_t cap, const char *name) {
    long r = self_path(out, cap);
    if (r) return r;
    size_t n = slen(out);
    while (n > 0 && out[n - 1] != '/') n--;
    size_t k = slen(name);
    if (!n || n + k + 1 > cap) return -36;
    memcpy(out + n, name, k + 1);
    return 0;
}
static long write_file(const char *path, const char *body, size_t n) {
    long fd = openfile(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return fd;
    long r = writeall((int)fd, body, n);
    s1(close, fd);
    return r < 0 ? r : 0;
}
static long copy_file(const char *src, const char *dst) {
    long in = openfile(src, O_RDONLY | O_CLOEXEC, 0);
    if (in < 0) return in;
    long out = openfile(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) { s1(close, in); return out; }
    static char buf[32768];
    long r = 0;
    for (;;) {
        long n = s3(read, in, buf, sizeof(buf));
        if (n == -4) continue;
        if (n < 0) { r = n; break; }
        if (!n) break;
        if (writeall((int)out, buf, (size_t)n) < 0) { r = -5; break; }
    }
    s1(close, in);
    s1(close, out);
    return r;
}
static long mkdirs(const char *rel) {
    char path[256];
    put(path, rel);
    for (char *p = path + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0; long r = s3(mkdirat, AT_FDCWD_, path, 0700); *p = '/';
        if (r && r != -17) return r;
    }
    long r = s3(mkdirat, AT_FDCWD_, path, 0700);
    return r == -17 ? 0 : r;
}
static void remove_tree(const char *dir) {
    long pid = forkproc();
    if (!pid) {
        char *argv[] = {RM, "-rf", (char *)dir, 0};
        char *envp[] = {0};
        s3(execve, RM, argv, envp);
        die(127);
    }
    int status = 0; long w;
    if (pid > 0) do { w = waitfor(pid, &status, 0); } while (w == -4);
}
static void emit(const char *name, int ok, long code, const char *detail, size_t n) {
    char line[1024], *p = line;
    p = put(p, "{\"check\":\"m9_06_layout\",\"case\":\""); p = put(p, name);
    p = put(p, "\",\"result\":\""); p = put(p, ok ? "pass" : "fail");
    p = put(p, "\",\"detail\":{\"code\":"); p = putnum(p, code);
    p = put(p, ",\"info\":\""); p = putsafe(p, detail, n, 320);
    p = put(p, "\"}}\n");
    writeall(1, line, (size_t)(p - line));
}

static int load_stub(void) {
    char *page = anon(PAGE);
    if (bad((long)page)) return -12;
    size_t sz = (size_t)(stub_end - stub_start);
    memcpy(page, stub_start, sz);
    arch_icache_sync(page, sz);
    if (s3(mprotect, page, PAGE, PROT_READ | PROT_EXEC)) return -13;
    guest_call = (void *)((unsigned long)page + (unsigned long)(stub_call6 - stub_start));
    return 0;
}

/* Stage helper: runs under shim_boot with APPOS_GUEST_DIR set, reads /system/etc/hosts
 * and /proc/config.gz from the store, and writes /data/m9_06_marker into rw. */
CASE(stage_m9_06_probe) {
    if (load_stub()) return 90;
    if (shim_service_spawn("--test-ops")) return 91;
    if (shim_boot(&shim_default_config, boot->envp)) return 92;
    if (shim_service_attach_boot()) return 93;

    long hfd = gc(openat, AT_FDCWD_, "/system/etc/hosts", O_RDONLY | O_CLOEXEC, 0);
    if (hfd < 0) return 20;
    char hosts[256];
    long hn = gc(read, hfd, hosts, sizeof(hosts) - 1, 0);
    gc(close, hfd, 0, 0, 0);
    if (hn <= 0 || !contains(hosts, (size_t)hn, "localhost")) return 21;

    long cfd = gc(openat, AT_FDCWD_, "/proc/config.gz", O_RDONLY | O_CLOEXEC, 0);
    if (cfd < 0) return 22;
    unsigned char gz[4];
    long gn = gc(read, cfd, gz, sizeof(gz), 0);
    gc(close, cfd, 0, 0, 0);
    if (gn < 2 || gz[0] != 0x1f || gz[1] != 0x8b) return 23;

    long wfd = gc(openat, AT_FDCWD_, "/metadata/m9_06_marker",
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (wfd < 0) return 24;
    long wn = gc(write, wfd, MARKER_BODY, sizeof(MARKER_BODY) - 1, 0);
    gc(close, wfd, 0, 0, 0);
    if (wn != (long)(sizeof(MARKER_BODY) - 1)) return 25;

    long rfd = gc(openat, AT_FDCWD_, "/metadata/m9_06_marker", O_RDONLY | O_CLOEXEC, 0);
    if (rfd < 0) return 26;
    char back[64];
    long bn = gc(read, rfd, back, sizeof(back), 0);
    gc(close, rfd, 0, 0, 0);
    if (bn != (long)(sizeof(MARKER_BODY) - 1) || !contains(back, (size_t)bn, MARKER_BODY)) return 27;

    return 0;
}

static long run_probe(const char *self, const char *cwd, char *const envp[]) {
    long pid = forkproc();
    if (pid < 0) return pid;
    if (!pid) {
        if (cwd && s1(chdir, cwd)) die(125);
        long devnull = openfile("/dev/null", O_WRONLY, 0);
        if (devnull >= 0) { s3(dup3, devnull, 1, 0); s1(close, devnull); }
        const unsigned long none = 0;
        s4(rt_sigprocmask, SIG_SETMASK, &none, 0, 8);
        char *argv[] = {"/init", "stage_m9_06_probe", 0};
        s3(execve, self, argv, envp);
        die(127);
    }
    int status = 0; long w = -1;
    uint64_t end = now() + 25000000000ULL;
    while (now() < end) {
        w = waitfor(pid, &status, WNOHANG);
        if (w == pid || (w < 0 && w != -4)) break;
        pause_ns(10000000);
    }
    if (w != pid) {
        s2(kill, pid, SIGKILL);
        do { w = waitfor(pid, &status, 0); } while (w == -4);
        return -110;
    }
    if (status & 127) return -(status & 127);
    return (status >> 8) & 255;
}

static long run_service_check(const char *service, const char *cwd, char *const envp[],
                              int *exited, int *code, char *err, size_t cap, size_t *n) {
    int sock[2], p[2];
    *exited = 0; *code = -1; *n = 0;
    if (pair(sock, SEQPACKET_)) return -90;
    if (s2(pipe2, p, O_CLOEXEC)) { s1(close, sock[0]); s1(close, sock[1]); return -91; }
    long pid = forkproc();
    if (!pid) {
        s3(dup3, p[1], 1, 0); s3(dup3, p[1], 2, 0);
        long fd = s3(fcntl, sock[1], F_DUPFD, 16);
        s1(close, p[0]); s1(close, p[1]); s1(close, sock[0]); s1(close, sock[1]);
        if (fd < 0 || s3(dup3, fd, 3, 0) < 0) die(126);
        s1(close, fd);
        if (s1(chdir, cwd)) die(125);
        const unsigned long none = 0;
        s4(rt_sigprocmask, SIG_SETMASK, &none, 0, 8);
        char *argv[] = {(char *)service, "--instance-fd=3", 0};
        s3(execve, service, argv, envp);
        die(127);
    }
    s1(close, p[1]); s1(close, sock[1]);
    long r = pid < 0 ? pid : 0;
    int status = 0;
    if (pid > 0) {
        uint64_t end = now() + 700000000ULL;
        while (now() < end) {
            long w = waitfor(pid, &status, WNOHANG);
            if (w == pid) { *exited = 1; break; }
            if (w < 0 && w != -4) { r = w; break; }
            pause_ns(10000000);
        }
        if (*exited) *code = (status & 127) ? -(status & 127) : ((status >> 8) & 255);
        else {
            s2(kill, pid, SIGKILL);
            long w; do { w = waitfor(pid, &status, 0); } while (w == -4);
        }
        while (*n < cap && readable(p[0], *exited ? 200 : 50)) {
            long got = s3(read, p[0], err + *n, cap - *n);
            if (got <= 0) break;
            *n += (size_t)got;
        }
    }
    s1(close, sock[0]); s1(close, p[0]);
    return r;
}

static long stage_store(const char *src_store, const char *dst_root) {
    char dst_store[200], dst_file[256], src_file[640];
    put(put(dst_store, dst_root), "/store-1");
    long r = mkdirs(dst_store);
    if (r) return r;
    put(put(dst_file, dst_root), "/store.current");
    if ((r = write_file(dst_file, "store-1\n", 8))) return r;
    static const char *const files[5] = {
        "index.jsonl", "apex.jsonl", "ramdisk.jsonl", "kernel.jsonl", "layout.json"
    };
    for (int i = 0; i < 5; i++) {
        char *p = put(src_file, src_store); *p++ = '/'; put(p, files[i]);
        p = put(dst_file, dst_store); *p++ = '/'; put(p, files[i]);
        if ((r = copy_file(src_file, dst_file))) return r;
    }
    char *p = put(src_file, src_store); put(p, "/blobs");
    p = put(dst_file, dst_store); put(p, "/blobs");
    return s3(symlinkat, src_file, AT_FDCWD_, dst_file);
}

CASE_TIMEOUT(m9_06_layout, 120) {
    char self[512], service[512], cwd[512], cur[40], src_store[600], ptr_path[128];
    const char *rel_root = active_guest_dir(boot->envp);
    if (self_path(self, sizeof(self))) return 90;
    if (beside(service, sizeof(service), "libapposkernel.so")) return 91;
    if (s2(getcwd, cwd, sizeof(cwd)) < 0) return 92;
    put(put(ptr_path, rel_root), "/store.current");
    long ck = readfile(ptr_path, cur, sizeof(cur) - 1);
    if (ck < 8 || cur[ck - 1] != '\n') return 93;
    cur[ck - 1] = 0;
    char *p = put(src_store, (cwd[0] == '/' && cwd[1] == 0) ? "" : cwd);
    *p++ = '/'; p = put(p, rel_root); *p++ = '/'; put(p, cur);

    int failed = 0;

#if defined(__x86_64__)
    char abs_ptr[128];
    abs_ptr[0] = '/'; put(abs_ptr + 1, ptr_path);
    int x86_ok = exists(abs_ptr) && !exists("/guest");
    emit("x86_fixture_no_guest", x86_ok, x86_ok ? 0 : 1,
         x86_ok ? "systems store present and /guest absent" : "unexpected /guest or missing store", 39);
    if (!x86_ok) failed = 1;
#endif

    /* 1. New layout: service finds store & rw under systems/<id>/ and creates nothing under guest/. */
    char work[64], dst_root[160], env_dir[112];
    p = put(work, "m9_06-new-"); putnum(p, s0(getpid));
    remove_tree(work);
    put(put(put(dst_root, work), "/"), rel_root);
    if (stage_store(src_store, dst_root)) { remove_tree(work); return 94; }

    put(put(env_dir, "APPOS_GUEST_DIR="), rel_root);
    char *env_new[] = {env_dir, 0};
    long pr = run_probe(self, work, env_new);
    char marker_path[200], guest_path[128], marker_got[64];
    put(put(marker_path, dst_root), "/rw/metadata/m9_06_marker");
    put(put(guest_path, work), "/guest");
    long mn = readfile(marker_path, marker_got, sizeof(marker_got));
    int rw_ok = mn == (long)(sizeof(MARKER_BODY) - 1) && contains(marker_got, (size_t)mn, MARKER_BODY);
    int no_guest = !exists(guest_path);
    int new_ok = (pr == 0 && rw_ok && no_guest);
    char msg[160];
    p = put(msg, "probe="); p = putnum(p, pr);
    p = put(p, " rw_ok="); p = putnum(p, rw_ok);
    p = put(p, " no_guest="); p = putnum(p, no_guest);
    emit("new_layout_store_rw_no_guest", new_ok, pr, msg, slen(msg));
    remove_tree(work);
    if (!new_ok) failed = 1;

    /* 2. Default APPOS_GUEST_DIR preserved: omitting env still loads legacy guest/store-1. */
    char work_def[64], def_root[128];
    p = put(work_def, "m9_06-def-"); putnum(p, s0(getpid));
    remove_tree(work_def);
    put(put(def_root, work_def), "/guest");
    if (stage_store(src_store, def_root)) { remove_tree(work_def); return 95; }

    char *env_def[] = {0};
    int exited = 0, code = -1; char err[1024]; size_t en = 0;
    long sr = run_service_check(service, work_def, env_def, &exited, &code, err, sizeof(err), &en);
    int def_ok = (sr == 0 && !exited && !contains(err, en, "no store") && !contains(err, en, "exit 78"));
    emit("default_guest_dir_preserved", def_ok, exited ? code : 0, err, en);
    remove_tree(work_def);
    if (!def_ok) failed = 1;

    return failed;
}
