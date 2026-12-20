/* M9-04 (docs/iterations/01-镜像库主界面/01-方案.md D4, D12, §3.2, §4.3):
 * 1. Placing the store under systems/aosp34-arm64-r04/ and setting
 *    APPOS_GUEST_DIR=systems/aosp34-arm64-r04 (+ APPOS_EXPECT_BUILD and
 *    APPOS_EXPECT_KERNEL_SHA256) yields byte-identical guest-visible
 *    osrelease, bootconfig, first-stage mounts, dm-0 size, by-name/super link,
 *    and /proc/config.gz compared with the default guest/ layout, without
 *    creating anything under guest/.
 * 2. shim_boot strips APPOS_GUEST_DIR / APPOS_EXPECT_* from the guest envp.
 * 3. Invalid APPOS_GUEST_DIR (absolute path, ..) exits 2; mismatched
 *    APPOS_EXPECT_BUILD, mismatched APPOS_EXPECT_KERNEL_SHA256, or missing
 *    layout.json exits 78 with the store mismatch marker (checked on both
 *    debug and x86_64 release service binaries). */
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

#define EXIT_STORE_MISMATCH 78
#define MARKER "appos-kernel: store version mismatch (exit 78): "
#define INVALID_DIR_MARKER "appos-kernel: invalid APPOS_GUEST_DIR: "
#define REL_ROOT "systems/aosp34-arm64-r04"
#if defined(__aarch64__)
#define RM "/system/bin/rm"
#else
#define RM "/bin/rm"
#endif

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
static int same(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; i++) if (x[i] != y[i]) return 0;
    return 1;
}
static int contains(const char *s, size_t n, const char *want) {
    size_t len = slen(want);
    for (size_t i = 0; i + len <= n; i++) {
        size_t j = 0; while (j < len && s[i + j] == want[j]) j++;
        if (j == len) return 1;
    }
    return 0;
}
static int prefixed(const char *s, const char *p) {
    while (*p) if (*s++ != *p++) return 0;
    return 1;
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
    char path[512];
    if (slen(rel) >= sizeof(path)) return -36;
    put(path, rel);
    for (char *p = path + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        long r = s3(mkdirat, AT_FDCWD_, path, 0700);
        *p = '/';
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

/* Minimal FIPS 180-4 SHA-256 (for computing kernel.jsonl digest in freestanding C). */
static uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
static void sha256_hex(const unsigned char *data, size_t len, char out[65]) {
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    };
    uint32_t H[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    size_t padded = ((len + 9 + 63) / 64) * 64;
    for (size_t off = 0; off < padded; off += 64) {
        unsigned char blk[64];
        for (size_t i = 0; i < 64; i++) {
            size_t pos = off + i;
            if (pos < len) blk[i] = data[pos];
            else if (pos == len) blk[i] = 0x80;
            else if (pos >= padded - 8) {
                uint64_t bits = (uint64_t)len * 8ULL;
                blk[i] = (unsigned char)(bits >> ((padded - 1 - pos) * 8));
            } else blk[i] = 0;
        }
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((uint32_t)blk[4*i]<<24) | ((uint32_t)blk[4*i+1]<<16) |
                   ((uint32_t)blk[4*i+2]<<8) | (uint32_t)blk[4*i+3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15]>>3);
            uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        for (int j = 7; j >= 0; j--) out[i*8 + (7-j)] = hex[(H[i] >> (j*4)) & 0xf];
    }
    out[64] = 0;
}

static long guest_read_text(const char *path, char *buf, size_t cap) {
    long fd = gc(openat, AT_FDCWD_, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    size_t got = 0;
    while (got + 1 < cap) {
        long r = gc(read, fd, buf + got, cap - 1 - got, 0);
        if (r == -4) continue;
        if (r < 0) { gc(close, fd, 0, 0, 0); return r; }
        if (!r) break;
        got += (size_t)r;
    }
    gc(close, fd, 0, 0, 0);
    buf[got] = 0;
    return (long)got;
}

/* Stage helper exec'd by m9_04_layout: verifies shim_boot strips APPOS_GUEST_DIR /
 * APPOS_EXPECT_*, attaches to the service in @boot mode, and writes a deterministic
 * snapshot of guest-visible layout facts to fd 1. */
CASE(stage_m9_04_probe) {
    char *p = anon(PAGE);
    if (bad((long)p)) return 90;
    size_t sn = (size_t)(stub_end - stub_start);
    memcpy(p, stub_start, sn);
    arch_icache_sync(p, sn);
    if (s3(mprotect, p, PAGE, PROT_READ | PROT_EXEC)) return 90;
    guest_call = (void *)(p + (stub_call6 - stub_start));

    if (shim_service_spawn("--test-ops")) return 91;
    if (shim_boot(&shim_default_config, boot->envp)) return 92;
    /* Verify shim_boot stripped all loader/service env vars from guest envp. */
    for (char **e = boot->envp; *e; e++) {
        if (prefixed(*e, "APPOS_GUEST_DIR=") ||
            prefixed(*e, "APPOS_EXPECT_BUILD=") ||
            prefixed(*e, "APPOS_EXPECT_KERNEL_SHA256="))
            return 93;
    }
    if (shim_service_attach_boot()) return 94;

    static char out[16384], tmp[8192];
    char *o = out;

    long n = guest_read_text("/proc/sys/kernel/osrelease", tmp, sizeof(tmp));
    if (n <= 0) return 10;
    o = put(o, "[osrelease]\n");
    memcpy(o, tmp, (size_t)n); o += n;

    n = guest_read_text("/proc/bootconfig", tmp, sizeof(tmp));
    if (n <= 0) return 11;
    o = put(o, "[bootconfig]\n");
    memcpy(o, tmp, (size_t)n); o += n;

    n = guest_read_text("/sys/block/dm-0/size", tmp, sizeof(tmp));
    if (n <= 0) return 12;
    o = put(o, "[dm0_size]\n");
    memcpy(o, tmp, (size_t)n); o += n;

    n = gc(readlinkat, AT_FDCWD_, "/dev/block/by-name/super", tmp, sizeof(tmp) - 1);
    if (n <= 0) return 13;
    tmp[n] = 0;
    o = put(o, "[super_link]\n");
    o = put(o, tmp);
    *o++ = '\n';

    n = guest_read_text("/proc/mounts", tmp, sizeof(tmp));
    if (n <= 0) return 14;
    o = put(o, "[mounts]\n");
    for (long i = 0; i < n;) {
        long e = i;
        while (e < n && tmp[e] != '\n') e++;
        size_t len = (size_t)(e - i);
        if (prefixed(tmp + i, "/dev/block/dm-") ||
            prefixed(tmp + i, "/dev/block/platform/a003c00.virtio_mmio/by-name/metadata ")) {
            memcpy(o, tmp + i, len);
            o += len;
            *o++ = '\n';
        }
        i = e + 1;
    }

    struct stat st;
    if (gc(newfstatat, AT_FDCWD_, "/proc/config.gz", &st, 0) != 0) return 15;
    long fd = gc(openat, AT_FDCWD_, "/proc/config.gz", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 16;
    unsigned char hdr[64];
    long hn = gc(read, fd, hdr, sizeof(hdr), 0);
    gc(close, fd, 0, 0, 0);
    if (hn != (long)sizeof(hdr)) return 17;
    o = put(o, "[config_gz]\nsize=");
    o = putnum(o, (long)st.st_size);
    o = put(o, " head=");
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 64; i++) {
        *o++ = hex[hdr[i] >> 4];
        *o++ = hex[hdr[i] & 0xf];
    }
    *o++ = '\n';
    *o = 0;

    if (writeall(7, out, (size_t)(o - out)) < 0) return 18;
    return 0;
}

static long run_probe(const char *self, const char *cwd, char *const envp[],
                      char *out, size_t cap, size_t *got) {
    int p[2];
    *got = 0;
    if (s2(pipe2, p, O_CLOEXEC)) return -90;
    long pid = forkproc();
    if (pid < 0) { s1(close, p[0]); s1(close, p[1]); return pid; }
    if (!pid) {
        long null = openfile("/dev/null", O_RDWR, 0);
        if (null >= 0) { s3(dup3, null, 1, 0); s1(close, null); }
        long fd = s3(fcntl, p[1], F_DUPFD, 16);
        s1(close, p[0]); s1(close, p[1]);
        if (fd < 0 || s3(dup3, fd, 7, 0) < 0) die(126);
        s1(close, fd);
        if (cwd && s1(chdir, cwd)) die(125);
        const unsigned long none = 0;
        s4(rt_sigprocmask, SIG_SETMASK, &none, 0, 8);
        char *argv[] = {"/init", "stage_m9_04_probe", 0};
        s3(execve, self, argv, envp);
        die(127);
    }
    s1(close, p[1]);
    int status = 0, exited = 0;
    uint64_t end = now() + 20000000000ULL;
    while (now() < end) {
        while (*got < cap - 1 && readable(p[0], 0)) {
            long r = s3(read, p[0], out + *got, cap - 1 - *got);
            if (r <= 0) break;
            *got += (size_t)r;
        }
        long w = waitfor(pid, &status, WNOHANG);
        if (w == pid) { exited = 1; break; }
        if (w < 0 && w != -4) break;
        pause_ns(10000000);
    }
    if (!exited) {
        s2(kill, pid, SIGKILL);
        long w; do { w = waitfor(pid, &status, 0); } while (w == -4);
    }
    while (*got < cap - 1 && readable(p[0], 200)) {
        long r = s3(read, p[0], out + *got, cap - 1 - *got);
        if (r <= 0) break;
        *got += (size_t)r;
    }
    out[*got] = 0;
    s1(close, p[0]);
    if (!exited) return -110;
    if (status & 127) return -(status & 127);
    return (status >> 8) & 255;
}

static long run_service_env(const char *service, const char *cwd, char *const envp[],
                            long ms, int *exited, int *code, char *err, size_t cap, size_t *n) {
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
        uint64_t end = now() + (uint64_t)ms * 1000000ULL;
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
        while (*n < cap - 1 && readable(p[0], *exited ? 200 : 50)) {
            long got = s3(read, p[0], err + *n, cap - 1 - *n);
            if (got <= 0) break;
            *n += (size_t)got;
        }
    }
    err[*n] = 0;
    s1(close, sock[0]); s1(close, p[0]);
    return r;
}

static void emit(const char *name, int ok, long code, const char *detail, size_t n) {
    char line[1024], *p = line;
    p = put(p, "{\"check\":\"m9_04_layout\",\"case\":\""); p = put(p, name);
    p = put(p, "\",\"result\":\""); p = put(p, ok ? "pass" : "fail");
    p = put(p, "\",\"detail\":{\"code\":"); p = putnum(p, code);
    p = put(p, ",\"info\":\""); p = putsafe(p, detail, n, 240);
    p = put(p, "\"}}\n");
    writeall(1, line, (size_t)(p - line));
}

/* Parse buildId from first line {"format":3,"build":"..."} of index.jsonl. */
static long parse_build_id(const char *index_path, char *out, size_t cap) {
    char head[256];
    long n = readfile(index_path, head, sizeof(head));
    if (n <= 0) return -2;
    const char *key = "\"build\":\"";
    size_t kl = slen(key);
    for (long i = 0; i + (long)kl < n; i++) {
        if (same(head + i, key, kl)) {
            const char *s = head + i + kl;
            size_t len = 0;
            while (s[len] && s[len] != '"' && s[len] != '\n' && len + 1 < cap) len++;
            if (s[len] != '"' || !len) return -22;
            memcpy(out, s, len);
            out[len] = 0;
            return (long)len;
        }
    }
    return -22;
}

static int check_service_case(const char *service, const char *label, const char *name,
                              const char *cwd, char *const envp[], int expect_exit,
                              const char *want_marker, const char *want_text) {
    int exited = 0, code = -1;
    char err[2048]; size_t n = 0;
    long r = run_service_env(service, cwd, envp, expect_exit >= 0 ? 3000 : 700,
                             &exited, &code, err, sizeof(err), &n);
    int ok = !r && (expect_exit >= 0
        ? (exited && code == expect_exit &&
           (!want_marker || contains(err, n, want_marker)) &&
           (!want_text || contains(err, n, want_text)))
        : (!exited && !contains(err, n, MARKER) && !contains(err, n, INVALID_DIR_MARKER)));
    char full[96], *p = put(full, label); *p++ = '_'; put(p, name);
    emit(full, ok, exited ? code : 0, err, n);
    return ok ? 0 : 1;
}

CASE_TIMEOUT(m9_04_layout, 120) {
    char self[512], service[512], cwd[512], cur[40], src_store[600];
    if (self_path(self, sizeof(self))) return 90;
    if (beside(service, sizeof(service), "libapposkernel.so")) return 91;
    if (s2(getcwd, cwd, sizeof(cwd)) < 0) return 92;
    long ck = readfile(REL_ROOT "/store.current", cur, sizeof(cur) - 1);
    const char *src_prefix = "/" REL_ROOT "/";
    if (ck < 8 || cur[ck - 1] != '\n') {
        ck = readfile("guest/store.current", cur, sizeof(cur) - 1);
        src_prefix = "/guest/";
    }
    if (ck < 8 || cur[ck - 1] != '\n') return 93;
    cur[ck - 1] = 0;
    char *p = put(src_store, cwd); p = put(p, src_prefix); put(p, cur);

    char idx_path[640], kern_path[640], build_id[128], kern_sha[65];
    put(put(idx_path, src_store), "/index.jsonl");
    put(put(kern_path, src_store), "/kernel.jsonl");
    if (parse_build_id(idx_path, build_id, sizeof(build_id)) <= 0) return 94;
    static char kern_buf[4096];
    long kn = readfile(kern_path, kern_buf, sizeof(kern_buf));
    if (kn <= 0 || (size_t)kn >= sizeof(kern_buf)) return 95;
    sha256_hex((const unsigned char *)kern_buf, (size_t)kn, kern_sha);

    /* Stage a clean temp workspace with store ONLY under systems/aosp34-arm64-r04/store-1. */
    char work[64], dst_root[128], dst_store[160], dst_file[256], src_file[640];
    p = put(work, "m9_04-"); putnum(p, s0(getpid));
    remove_tree(work);
    put(put(put(dst_root, work), "/"), REL_ROOT);
    put(put(dst_store, dst_root), "/store-1");
    if (mkdirs(dst_store)) return 96;
    put(put(dst_file, dst_root), "/store.current");
    if (write_file(dst_file, "store-1\n", 8)) { remove_tree(work); return 96; }

    static const char *const files[5] = {
        "index.jsonl", "apex.jsonl", "ramdisk.jsonl", "kernel.jsonl", "layout.json"
    };
    for (int i = 0; i < 5; i++) {
        p = put(src_file, src_store); *p++ = '/'; put(p, files[i]);
        p = put(dst_file, dst_store); *p++ = '/'; put(p, files[i]);
        if (copy_file(src_file, dst_file)) { remove_tree(work); return 97; }
    }
    /* Symlink blobs/ inside store-1 to avoid copying 1.9 GB on physical devices. */
    p = put(src_file, src_store); put(p, "/blobs");
    p = put(dst_file, dst_store); put(p, "/blobs");
    if (s3(symlinkat, src_file, AT_FDCWD_, dst_file)) { remove_tree(work); return 98; }

    /* Stage a second temp workspace with store ONLY under guest/store-1 for default baseline. */
    char work_base[64], base_root[128], base_store[160];
    p = put(work_base, "m9_04-base-"); putnum(p, s0(getpid));
    remove_tree(work_base);
    put(put(base_root, work_base), "/guest");
    put(put(base_store, base_root), "/store-1");
    if (mkdirs(base_store)) { remove_tree(work); return 96; }
    put(put(dst_file, base_root), "/store.current");
    if (write_file(dst_file, "store-1\n", 8)) { remove_tree(work); remove_tree(work_base); return 96; }
    for (int i = 0; i < 5; i++) {
        p = put(src_file, src_store); *p++ = '/'; put(p, files[i]);
        p = put(dst_file, base_store); *p++ = '/'; put(p, files[i]);
        if (copy_file(src_file, dst_file)) { remove_tree(work); remove_tree(work_base); return 97; }
    }
    p = put(src_file, src_store); put(p, "/blobs");
    p = put(dst_file, base_store); put(p, "/blobs");
    if (s3(symlinkat, src_file, AT_FDCWD_, dst_file)) { remove_tree(work); remove_tree(work_base); return 98; }

    char env_dir[160], env_build[200], env_sha[128];
    put(put(env_dir, "APPOS_GUEST_DIR="), REL_ROOT);
    put(put(env_build, "APPOS_EXPECT_BUILD="), build_id);
    put(put(env_sha, "APPOS_EXPECT_KERNEL_SHA256="), kern_sha);

    static char base_out[16384], custom_out[16384];
    size_t base_n = 0, custom_n = 0;
    char *env_default[] = {0};
    char *env_custom[] = {env_dir, env_build, env_sha, 0};

    long base_r = run_probe(self, work_base, env_default, base_out, sizeof(base_out), &base_n);
    long custom_r = run_probe(self, work, env_custom, custom_out, sizeof(custom_out), &custom_n);
    remove_tree(work_base);

    char guest_path[128], rw_path[160];
    put(put(guest_path, work), "/guest");
    put(put(rw_path, dst_root), "/rw");
    int no_legacy = !exists(guest_path);
    int has_rw = exists(rw_path);
    int eq_ok = (base_r == 0 && custom_r == 0 && base_n > 100 && base_n == custom_n &&
                 same(base_out, custom_out, base_n) && no_legacy && has_rw);
    long diff_at = -1;
    if (base_n == custom_n && !same(base_out, custom_out, base_n)) {
        for (size_t i = 0; i < base_n; i++) {
            if (base_out[i] != custom_out[i]) { diff_at = (long)i; break; }
        }
    }
    char summary[256];
    p = put(summary, "base_r="); p = putnum(p, base_r);
    p = put(p, " custom_r="); p = putnum(p, custom_r);
    p = put(p, " base_n="); p = putnum(p, (long)base_n);
    p = put(p, " custom_n="); p = putnum(p, (long)custom_n);
    p = put(p, " diff_at="); p = putnum(p, diff_at);
    p = put(p, " no_guest="); p = putnum(p, no_legacy);
    p = put(p, " has_rw="); p = putnum(p, has_rw);
    emit("guest_dir_equivalence", eq_ok, custom_r ? custom_r : base_r, summary, slen(summary));

    int failed = eq_ok ? 0 : 1;

    /* Prepare a second workspace with missing layout.json (format 3 without layout.json). */
    char work_nolayout[64];
    p = put(work_nolayout, "m9_04-nl-"); putnum(p, s0(getpid));
    remove_tree(work_nolayout);
    char nl_root[128], nl_store[160];
    put(put(put(nl_root, work_nolayout), "/"), REL_ROOT);
    put(put(nl_store, nl_root), "/store-1");
    if (mkdirs(nl_store)) { remove_tree(work); return 99; }
    put(put(dst_file, nl_root), "/store.current");
    if (write_file(dst_file, "store-1\n", 8)) { remove_tree(work); remove_tree(work_nolayout); return 99; }
    for (int i = 0; i < 4; i++) {
        p = put(src_file, src_store); *p++ = '/'; put(p, files[i]);
        p = put(dst_file, nl_store); *p++ = '/'; put(p, files[i]);
        if (copy_file(src_file, dst_file)) { remove_tree(work); remove_tree(work_nolayout); return 99; }
    }

    char *env_abs[] = {"APPOS_GUEST_DIR=/etc", 0};
    char *env_dotdot[] = {"APPOS_GUEST_DIR=../escape", 0};
    char *env_bad_build[] = {env_dir, "APPOS_EXPECT_BUILD=WRONG.BUILD.ID", 0};
    char *env_bad_sha[] = {
        env_dir, env_build,
        "APPOS_EXPECT_KERNEL_SHA256=0000000000000000000000000000000000000000000000000000000000000000",
        0
    };
    char *env_only_dir[] = {env_dir, 0};

    const char *bins[2] = {service, 0};
    const char *labels[2] = {"debug", "release"};
    int nbins = 1;
#if defined(__x86_64__)
    bins[1] = "/appos/release/libapposkernel.so";
    nbins = 2;
#endif
    for (int b = 0; b < nbins; b++) {
        failed |= check_service_case(bins[b], labels[b], "expect_ok", work, env_custom, -1, 0, 0);
        failed |= check_service_case(bins[b], labels[b], "reject_abs", work, env_abs, 2, INVALID_DIR_MARKER, 0);
        failed |= check_service_case(bins[b], labels[b], "reject_dotdot", work, env_dotdot, 2, INVALID_DIR_MARKER, 0);
        failed |= check_service_case(bins[b], labels[b], "reject_build", work, env_bad_build,
                                     EXIT_STORE_MISMATCH, MARKER, "layout.json buildId");
        failed |= check_service_case(bins[b], labels[b], "reject_kernel_sha", work, env_bad_sha,
                                     EXIT_STORE_MISMATCH, MARKER, "kernel.jsonl sha256");
        failed |= check_service_case(bins[b], labels[b], "reject_missing_layout", work_nolayout, env_only_dir,
                                     EXIT_STORE_MISMATCH, MARKER, "layout.json missing");
    }

    remove_tree(work);
    remove_tree(work_nolayout);
    return failed;
}
