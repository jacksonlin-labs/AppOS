/* M9-08 regression test:
 * Under files/systems/<id>/ (M9-04/M9-05), host paths for guest AF_UNIX sockets such as
 * /dev/socket/tombstoned_java_trace exceed UNIX_PATH_MAX (108 bytes). Verify that bind(),
 * connect(), getsockname(), and getpeername() still translate back to the exact full guest
 * path across mounts and even after unlink(). */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long, long, long, long, long, long, long);
#define gc(n, a, b, c, d) guest_call(__NR_##n, (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)

#define DEFAULT_REL_ROOT "systems/aosp34-arm64-r04"
#define AF_UNIX_TEST 1
#define SOCK_STREAM_TEST 1
#define SUN_PATH_TEST 108U
#if defined(__aarch64__)
#define RM "/system/bin/rm"
#else
#define RM "/bin/rm"
#endif

struct test_sun {
    uint16_t family;
    char path[SUN_PATH_TEST];
};

static int prefixed(const char *s, const char *p) {
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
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
static long self_path(char *out, size_t cap) {
    long n = s4(readlinkat, AT_FDCWD_, "/proc/self/exe", out, cap - 1);
    if (n < 0) return n;
    if ((size_t)n >= cap - 1) return -36;
    out[n] = 0;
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
    char path[320];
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
static long stage_store(const char *src_store, const char *dst_root) {
    char dst_store[280], dst_file[320], src_file[640];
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
static void emit(const char *name, int ok, long code, const char *detail) {
    char line[512], *p = line;
    p = put(p, "{\"check\":\"m9_08_sunpath\",\"case\":\""); p = put(p, name);
    p = put(p, "\",\"result\":\""); p = put(p, ok ? "pass" : "fail");
    p = put(p, "\",\"detail\":{\"code\":"); p = putnum(p, code);
    p = put(p, ",\"info\":\""); p = put(p, detail);
    p = put(p, "\"}}\n");
    writeall(1, line, (size_t)(p - line));
}

static int check_sockname(long nr, long fd, const char *want) {
    struct test_sun got;
    memset(&got, 0, sizeof(got));
    uint32_t len = sizeof(got);
    long r = guest_call(nr, fd, (long)&got, (long)&len, 0, 0, 0);
    if (r) return 0;
    if (got.family != AF_UNIX_TEST || len <= 2) return 0;
    got.path[SUN_PATH_TEST - 1] = 0;
    return streq(got.path, want);
}

CASE(stage_m9_08_sunpath) {
    if (load_stub()) return 90;
    if (shim_service_spawn("--test-ops")) return 91;
    if (shim_boot(&shim_default_config, boot->envp)) return 92;
    if (shim_service_attach_boot()) return 93;

    long r = gc(mkdirat, AT_FDCWD_, "/dev/socket", 0755, 0);
    if (r && r != -17) return 10;

    static const char dev_sock[] = "/dev/socket/tombstoned_java_trace";
    static const char meta_sock[] = "/metadata/m9_08_long_socket_name_check";
    gc(unlinkat, AT_FDCWD_, dev_sock, 0, 0);
    gc(unlinkat, AT_FDCWD_, meta_sock, 0, 0);

    long srv = gc(socket, AF_UNIX_TEST, SOCK_STREAM_TEST | O_CLOEXEC, 0, 0);
    if (srv < 0) return 11;
    struct test_sun a;
    memset(&a, 0, sizeof(a));
    a.family = AF_UNIX_TEST;
    memcpy(a.path, dev_sock, sizeof(dev_sock));
    if (gc(bind, srv, &a, 2 + sizeof(dev_sock), 0)) return 12;
    if (!check_sockname(__NR_getsockname, srv, dev_sock)) return 13;
    if (gc(listen, srv, 4, 0, 0)) return 14;

    long cli = gc(socket, AF_UNIX_TEST, SOCK_STREAM_TEST | O_CLOEXEC, 0, 0);
    if (cli < 0) return 15;
    if (gc(connect, cli, &a, 2 + sizeof(dev_sock), 0)) return 16;
    if (!check_sockname(__NR_getpeername, cli, dev_sock)) return 17;

    /* Separate mount (/metadata, rw) must reverse to /metadata/... without confusion. */
    long msrv = gc(socket, AF_UNIX_TEST, SOCK_STREAM_TEST | O_CLOEXEC, 0, 0);
    if (msrv < 0) return 18;
    struct test_sun m;
    memset(&m, 0, sizeof(m));
    m.family = AF_UNIX_TEST;
    memcpy(m.path, meta_sock, sizeof(meta_sock));
    if (gc(bind, msrv, &m, 2 + sizeof(meta_sock), 0)) return 19;
    if (!check_sockname(__NR_getsockname, msrv, meta_sock)) return 20;

    /* After unlink, unique "<back_base>/<subpath>" match still resolves getsockname. */
    if (gc(unlinkat, AT_FDCWD_, dev_sock, 0, 0)) return 21;
    if (!check_sockname(__NR_getsockname, srv, dev_sock)) return 22;

    gc(unlinkat, AT_FDCWD_, meta_sock, 0, 0);
    gc(close, msrv, 0, 0, 0);
    gc(close, cli, 0, 0, 0);
    gc(close, srv, 0, 0, 0);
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
        char *argv[] = {"/init", "stage_m9_08_sunpath", 0};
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

CASE_TIMEOUT(m9_08_sunpath, 120) {
    char self[512], cwd[512], cur[40], src_store[600], ptr_path[128];
    const char *rel_root = active_guest_dir(boot->envp);
    if (self_path(self, sizeof(self))) return 90;
    if (s2(getcwd, cwd, sizeof(cwd)) < 0) return 91;
    put(put(ptr_path, rel_root), "/store.current");
    long ck = readfile(ptr_path, cur, sizeof(cur) - 1);
    if (ck < 8 || cur[ck - 1] != '\n') return 92;
    cur[ck - 1] = 0;
    char *p = put(src_store, (cwd[0] == '/' && cwd[1] == 0) ? "" : cwd);
    *p++ = '/'; p = put(p, rel_root); *p++ = '/'; put(p, cur);

    /* Ensure host socket path exceeds SUN_PATH (108) even on short x86 container roots. */
    char work[128], dst_root[240], env_dir[112];
    p = put(work, "m9_08-sunpath-long-host-root-padding-0123456789abcdef-");
    putnum(p, s0(getpid));
    remove_tree(work);
    put(put(put(dst_root, work), "/"), rel_root);
    if (stage_store(src_store, dst_root)) { remove_tree(work); return 93; }

    put(put(env_dir, "APPOS_GUEST_DIR="), rel_root);
    char *env_new[] = {env_dir, 0};
    long pr = run_probe(self, work, env_new);
    remove_tree(work);
    emit("long_host_sun_path_reverse", pr == 0, pr,
         pr == 0 ? "bind/connect/getsockname/getpeername/post-unlink ok"
                 : "long sun_path probe failed");
    return pr == 0 ? 0 : 1;
}
