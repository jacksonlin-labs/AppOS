/* M3-06 probe: one frame through the image's own guest GLES stack and the shell App's
 * backend. Runs as the first process of an @boot instance (/init @boot <probe>); every
 * answer is one line on stdout starting "m306 ".
 *
 * The draw goes the way an Android 14 emulator App's does: the vendor
 * libEGL_emulation.so and libGLESv2_emulation.so (which bring libOpenglSystemCommon,
 * lib_renderControl_enc and libGLESv2_enc), over /dev/goldfish_pipe_dprctd `opengles`,
 * with GLProcessPipe's puid and goldfish_sync fences. What a real App would get from
 * SurfaceFlinger and gralloc, a window and its buffers, is made here: an ANativeWindow
 * whose buffers are cb_handle_t naming host ColorBuffers this probe creates over a
 * second `opengles` connection of its own, hand-encoding renderControl (checksums off).
 * After eglSwapBuffers hands the frame to queueBuffer with its present fence, the probe
 * waits for that fence and posts the buffer (rcFBPost), as the composer does.
 *
 * The same raw connection checks the address_space path: a ColorBuffer filled with
 * rcUpdateColorBufferDMA from an address_space block reads back the bytes written there,
 * so the backend found the block through its own mapping of the instance's area.
 *
 * The frame (GFX 480x800, GL's y up): clear to C, then a quad over the top three
 * quarters (y in [-0.5, 1]) sampling a 2x1 NEAREST texture, A left and B right, through
 * a uniform scale of 1. m3_06 reads it back from the App's Surface. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define W 480
#define H 800
#define LIB_EGL "/vendor/lib64/egl/libEGL_emulation.so"
#define LIB_GLES "/vendor/lib64/egl/libGLESv2_emulation.so"

/* renderControl opcodes (host/renderControl_dec/renderControl_opcodes.h). */
#define OP_rcGetRendererVersion 10000
#define OP_rcCreateColorBuffer 10012
#define OP_rcFBPost 10018
#define OP_rcReadColorBuffer 10023
#define OP_rcUpdateColorBufferDMA 10034

#define GL_RGBA_ 0x1908
#define GL_UNSIGNED_BYTE_ 0x1401
#define HAL_PIXEL_FORMAT_RGBA_8888 1
#define AS_ALLOCATE 0xc018470aUL

static int ok_count;
static void say(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(line) - 2) n = (int)sizeof(line) - 2;
    memcpy(line + n, "\n", 2);
    fputs("m306 ", stdout);
    fputs(line, stdout);
    fflush(stdout);
}
static long ms_since(const struct timespec *t0) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - t0->tv_sec) * 1000 + (t.tv_nsec - t0->tv_nsec) / 1000000;
}

/* ---- the raw renderControl connection ---------------------------------------- */

static int rc_fd = -1;

static int pipe_open(const char *name) {
    int fd = open("/dev/goldfish_pipe_dprctd", O_RDWR | O_NONBLOCK);
    if (fd < 0) return -errno;
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "pipe:%s", name) + 1;
    if (write(fd, buf, (size_t)n) != n) { int e = errno; close(fd); return -e; }
    return fd;
}
static int put(const void *data, size_t size) {
    const uint8_t *p = data;
    while (size) {
        ssize_t n = write(rc_fd, p, size);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            struct pollfd w = {rc_fd, POLLOUT, 0};
            poll(&w, 1, 1000);
            continue;
        }
        if (n <= 0) return -1;
        p += n;
        size -= (size_t)n;
    }
    return 0;
}
static int get(void *data, size_t size) {
    uint8_t *p = data;
    while (size) {
        ssize_t n = read(rc_fd, p, size);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            struct pollfd r = {rc_fd, POLLIN, 0};
            if (poll(&r, 1, 10000) <= 0) return -1;
            continue;
        }
        if (n <= 0) return -1;
        p += n;
        size -= (size_t)n;
    }
    return 0;
}
/* One command: opcode, total size, then the arguments as given. */
struct packet { uint8_t b[256]; uint32_t n; };
static void pk_begin(struct packet *p, uint32_t op) { p->n = 8; memcpy(p->b, &op, 4); }
static void pk_u32(struct packet *p, uint32_t v) { memcpy(p->b + p->n, &v, 4); p->n += 4; }
static void pk_u64(struct packet *p, uint64_t v) { memcpy(p->b + p->n, &v, 8); p->n += 8; }
static int pk_send(struct packet *p) { memcpy(p->b + 4, &p->n, 4); return put(p->b, p->n); }

static uint32_t rc_create_cb(uint32_t w, uint32_t h) {
    struct packet p;
    pk_begin(&p, OP_rcCreateColorBuffer);
    pk_u32(&p, w); pk_u32(&p, h); pk_u32(&p, GL_RGBA_);
    uint32_t cb = 0;
    if (pk_send(&p) || get(&cb, 4)) return 0;
    return cb;
}
/* rcFBPost has no reply; rcGetRendererVersion after it is the round trip that says the
 * render thread has taken the post. */
static int rc_fb_post(uint32_t cb) {
    struct packet p;
    pk_begin(&p, OP_rcFBPost);
    pk_u32(&p, cb);
    if (pk_send(&p)) return -1;
    int32_t version = 0;
    pk_begin(&p, OP_rcGetRendererVersion);
    if (pk_send(&p) || get(&version, 4)) return -2;
    return version > 0 ? 0 : -3;
}
static int rc_read_cb(uint32_t cb, uint32_t w, uint32_t h, void *out, uint32_t size) {
    struct packet p;
    pk_begin(&p, OP_rcReadColorBuffer);
    pk_u32(&p, cb); pk_u32(&p, 0); pk_u32(&p, 0); pk_u32(&p, w); pk_u32(&p, h);
    pk_u32(&p, GL_RGBA_); pk_u32(&p, GL_UNSIGNED_BYTE_); pk_u32(&p, size);
    return pk_send(&p) || get(out, size) ? -1 : 0;
}
/* The guest-physical address goes on the wire; the host reads the pixels there. */
static int rc_update_cb_dma(uint32_t cb, uint32_t w, uint32_t h, uint64_t phys, uint32_t size) {
    struct packet p;
    pk_begin(&p, OP_rcUpdateColorBufferDMA);
    pk_u32(&p, cb); pk_u32(&p, 0); pk_u32(&p, 0); pk_u32(&p, w); pk_u32(&p, h);
    pk_u32(&p, GL_RGBA_); pk_u32(&p, GL_UNSIGNED_BYTE_); pk_u64(&p, phys); pk_u32(&p, size);
    pk_u32(&p, size);
    int32_t r = -1;
    if (pk_send(&p) || get(&r, 4)) return -1000;
    return r;
}

static int hold(uint32_t cb);

/* ---- address_space: a ColorBuffer filled from guest memory --------------------- */

struct alloc_block { uint64_t size, offset, phys; };

static void dma_check(void) {
    enum { DW = 16, DH = 16, SIZE = DW * DH * 4 };
    int as = open("/dev/goldfish_address_space", O_RDWR | O_CLOEXEC);
    if (as < 0) { say("dma open errno=%d", errno); return; }
    struct alloc_block block = {SIZE, 0, 0};
    if (ioctl(as, AS_ALLOCATE, &block)) { say("dma allocate errno=%d", errno); close(as); return; }
    uint8_t *mem = mmap(0, (size_t)block.size, PROT_READ | PROT_WRITE, MAP_SHARED, as, (off_t)block.offset);
    if (mem == MAP_FAILED) { say("dma mmap errno=%d", errno); close(as); return; }
    for (unsigned i = 0; i < SIZE; i++) mem[i] = (uint8_t)(i * 13 + 7);
    for (unsigned i = 3; i < SIZE; i += 4) mem[i] = 0xff;
    uint32_t cb = rc_create_cb(DW, DH);
    if (cb && hold(cb)) cb = 0;
    int updated = cb ? rc_update_cb_dma(cb, DW, DH, block.phys, SIZE) : -1;
    static uint8_t back[SIZE];
    int read = cb ? rc_read_cb(cb, DW, DH, back, SIZE) : -1;
    int same = !read && !memcmp(back, mem, SIZE);
    say("dma cb=%u phys=0x%llx updated=%d read=%d match=%d", cb, (unsigned long long)block.phys,
        updated, read, same);
    munmap(mem, (size_t)block.size);
    close(as);
}

/* ---- the window ---------------------------------------------------------------- */

typedef struct native_handle { int version, numFds, numInts; } native_handle_t;
/* gralloc_cb_bp.h: what GoldfishGralloc::getHostHandle reads. */
struct cb_handle {
    native_handle_t base;
    int32_t fds[2];
    uint32_t magic, hostHandle, format, bufferSize, stride, mmapedOffsetLo, mmapedOffsetHi;
};
struct android_native_base {
    int magic, version;
    void *reserved[4];
    void (*incRef)(struct android_native_base *);
    void (*decRef)(struct android_native_base *);
};
struct anw_buffer {
    struct android_native_base common;
    int width, height, stride, format, usage_deprecated;
    uintptr_t layerCount;
    void *reserved[1];
    const native_handle_t *handle;
    uint64_t usage;
    void *reserved_proc[7];
};
struct anw {
    struct android_native_base common;
    uint32_t flags;
    int minSwapInterval, maxSwapInterval;
    float xdpi, ydpi;
    intptr_t oem[4];
    int (*setSwapInterval)(struct anw *, int);
    int (*dequeueBuffer_DEPRECATED)(struct anw *, struct anw_buffer **);
    int (*lockBuffer_DEPRECATED)(struct anw *, struct anw_buffer *);
    int (*queueBuffer_DEPRECATED)(struct anw *, struct anw_buffer *);
    int (*query)(const struct anw *, int, int *);
    int (*perform)(struct anw *, int, ...);
    int (*cancelBuffer_DEPRECATED)(struct anw *, struct anw_buffer *);
    int (*dequeueBuffer)(struct anw *, struct anw_buffer **, int *);
    int (*queueBuffer)(struct anw *, struct anw_buffer *, int);
    int (*cancelBuffer)(struct anw *, struct anw_buffer *, int);
};
#define MAKE4(a, b, c, d) (((unsigned)(a) << 24) | ((unsigned)(b) << 16) | ((unsigned)(c) << 8) | (unsigned)(d))

#define NBUF 2
static struct cb_handle handles[NBUF];
static struct anw_buffer buffers[NBUF];
static struct anw window;
static unsigned next_buffer;
static struct anw_buffer *queued;
static int queued_fence = -2;
static unsigned queues, dequeues;

static void ref(struct android_native_base *b) { (void)b; }
static int set_interval(struct anw *w, int i) { (void)w; (void)i; return 0; }
static int dequeue(struct anw *w, struct anw_buffer **out, int *fence) {
    (void)w;
    *out = &buffers[next_buffer++ % NBUF];
    if (fence) *fence = -1;
    dequeues++;
    return 0;
}
static int dequeue_old(struct anw *w, struct anw_buffer **out) { return dequeue(w, out, 0); }
static int lock_old(struct anw *w, struct anw_buffer *b) { (void)w; (void)b; return 0; }
static int queue(struct anw *w, struct anw_buffer *b, int fence) {
    (void)w;
    queued = b;
    queued_fence = fence;
    queues++;
    return 0;
}
static int queue_old(struct anw *w, struct anw_buffer *b) { return queue(w, b, -1); }
static int cancel(struct anw *w, struct anw_buffer *b, int fence) {
    (void)w; (void)b;
    if (fence >= 0) close(fence);
    return 0;
}
static int cancel_old(struct anw *w, struct anw_buffer *b) { return cancel(w, b, -1); }
static int query(const struct anw *w, int what, int *value) {
    (void)w;
    switch (what) {
    case 0: *value = W; return 0;                       /* NATIVE_WINDOW_WIDTH */
    case 1: *value = H; return 0;                       /* NATIVE_WINDOW_HEIGHT */
    case 2: *value = HAL_PIXEL_FORMAT_RGBA_8888; return 0;
    case 3: *value = 1; return 0;                       /* MIN_UNDEQUEUED_BUFFERS */
    default: *value = 0; return 0;
    }
}
static int perform(struct anw *w, int op, ...) { (void)w; (void)op; return 0; }

/* What gralloc does for each ColorBuffer it hands out: a `refcount` pipe carrying the
 * handle, the guest's reference until the pipe closes (here: when the instance ends). */
static int hold(uint32_t cb) {
    int fd = pipe_open("refcount");
    if (fd < 0) return fd;
    return write(fd, &cb, 4) == 4 ? 0 : -EIO;
}

static int make_window(void) {
    for (int i = 0; i < NBUF; i++) {
        uint32_t cb = rc_create_cb(W, H);
        if (!cb || hold(cb)) return -1;
        handles[i] = (struct cb_handle){
            .base = {sizeof(native_handle_t), 0, (int)((sizeof(struct cb_handle) - sizeof(native_handle_t)) / 4)},
            .fds = {-1, -1}, .magic = 0xABFABFA1u, .hostHandle = cb, .format = GL_RGBA_,
            .bufferSize = W * H * 4, .stride = W,
        };
        buffers[i] = (struct anw_buffer){
            .common = {MAKE4('_', 'b', 'f', 'r'), sizeof(struct anw_buffer), {0}, ref, ref},
            .width = W, .height = H, .stride = W, .format = HAL_PIXEL_FORMAT_RGBA_8888,
            .layerCount = 1, .handle = &handles[i].base,
        };
    }
    window = (struct anw){
        .common = {MAKE4('_', 'w', 'n', 'd'), sizeof(struct anw), {0}, ref, ref},
        .minSwapInterval = 0, .maxSwapInterval = 1, .xdpi = 160, .ydpi = 160,
        .setSwapInterval = set_interval, .dequeueBuffer_DEPRECATED = dequeue_old,
        .lockBuffer_DEPRECATED = lock_old, .queueBuffer_DEPRECATED = queue_old, .query = query,
        .perform = perform, .cancelBuffer_DEPRECATED = cancel_old, .dequeueBuffer = dequeue,
        .queueBuffer = queue, .cancelBuffer = cancel,
    };
    say("window buffers cb=%u,%u", handles[0].hostHandle, handles[1].hostHandle);
    return 0;
}

/* ---- EGL / GLES ---------------------------------------------------------------- */

typedef void *EGLDisplay, *EGLConfig, *EGLContext, *EGLSurface, *EGLSyncKHR;
typedef int32_t EGLint;
typedef unsigned EGLBoolean;
#define EGL_SURFACE_TYPE 0x3033
#define EGL_WINDOW_BIT 0x0004
#define EGL_RENDERABLE_TYPE 0x3040
#define EGL_OPENGL_ES2_BIT 0x0004
#define EGL_RED_SIZE 0x3024
#define EGL_GREEN_SIZE 0x3023
#define EGL_BLUE_SIZE 0x3022
#define EGL_ALPHA_SIZE 0x3021
#define EGL_NONE 0x3038
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_VENDOR 0x3053
#define EGL_EXTENSIONS 0x3055
#define EGL_SYNC_NATIVE_FENCE_ANDROID 0x3144

static struct {
    EGLDisplay (*GetDisplay)(void *);
    EGLBoolean (*Initialize)(EGLDisplay, EGLint *, EGLint *);
    EGLBoolean (*ChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
    EGLContext (*CreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
    EGLSurface (*CreateWindowSurface)(EGLDisplay, EGLConfig, void *, const EGLint *);
    EGLBoolean (*MakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
    EGLBoolean (*SwapBuffers)(EGLDisplay, EGLSurface);
    EGLint (*GetError)(void);
    const char *(*QueryString)(EGLDisplay, EGLint);
    void *(*GetProcAddress)(const char *);
    EGLSyncKHR (*CreateSyncKHR)(EGLDisplay, unsigned, const EGLint *);
    EGLint (*DupNativeFenceFD)(EGLDisplay, EGLSyncKHR);
} egl;
static struct {
    void (*Viewport)(int, int, int, int);
    void (*ClearColor)(float, float, float, float);
    void (*Clear)(unsigned);
    unsigned (*CreateShader)(unsigned);
    void (*ShaderSource)(unsigned, int, const char *const *, const int *);
    void (*CompileShader)(unsigned);
    void (*GetShaderiv)(unsigned, unsigned, int *);
    void (*GetShaderInfoLog)(unsigned, int, int *, char *);
    unsigned (*CreateProgram)(void);
    void (*AttachShader)(unsigned, unsigned);
    void (*BindAttribLocation)(unsigned, unsigned, const char *);
    void (*LinkProgram)(unsigned);
    void (*GetProgramiv)(unsigned, unsigned, int *);
    void (*UseProgram)(unsigned);
    int (*GetUniformLocation)(unsigned, const char *);
    void (*Uniform1f)(int, float);
    void (*Uniform1i)(int, int);
    void (*GenTextures)(int, unsigned *);
    void (*BindTexture)(unsigned, unsigned);
    void (*TexParameteri)(unsigned, unsigned, int);
    void (*TexImage2D)(unsigned, int, int, int, int, int, unsigned, unsigned, const void *);
    void (*ActiveTexture)(unsigned);
    void (*VertexAttribPointer)(unsigned, int, unsigned, unsigned char, int, const void *);
    void (*EnableVertexAttribArray)(unsigned);
    void (*DrawArrays)(unsigned, int, int);
    void (*Flush)(void);
    unsigned (*GetError)(void);
    const unsigned char *(*GetString)(unsigned);
} gl;

#define SYM(lib, table, prefix, name) \
    do { *(void **)&table.name = dlsym(lib, prefix #name); if (!table.name) { say("missing %s%s", prefix, #name); return -1; } } while (0)

static int load(void) {
    void *e = dlopen(LIB_EGL, RTLD_NOW);
    if (!e) { say("dlopen egl error=%s", dlerror()); return -1; }
    void *g = dlopen(LIB_GLES, RTLD_NOW);
    if (!g) { say("dlopen gles error=%s", dlerror()); return -1; }
    SYM(e, egl, "egl", GetDisplay); SYM(e, egl, "egl", Initialize); SYM(e, egl, "egl", ChooseConfig);
    SYM(e, egl, "egl", CreateContext); SYM(e, egl, "egl", CreateWindowSurface);
    SYM(e, egl, "egl", MakeCurrent); SYM(e, egl, "egl", SwapBuffers); SYM(e, egl, "egl", GetError);
    SYM(e, egl, "egl", QueryString); SYM(e, egl, "egl", GetProcAddress);
    SYM(g, gl, "gl", Viewport); SYM(g, gl, "gl", ClearColor); SYM(g, gl, "gl", Clear);
    SYM(g, gl, "gl", CreateShader); SYM(g, gl, "gl", ShaderSource); SYM(g, gl, "gl", CompileShader);
    SYM(g, gl, "gl", GetShaderiv); SYM(g, gl, "gl", GetShaderInfoLog); SYM(g, gl, "gl", CreateProgram);
    SYM(g, gl, "gl", AttachShader); SYM(g, gl, "gl", BindAttribLocation); SYM(g, gl, "gl", LinkProgram);
    SYM(g, gl, "gl", GetProgramiv); SYM(g, gl, "gl", UseProgram); SYM(g, gl, "gl", GetUniformLocation);
    SYM(g, gl, "gl", Uniform1f); SYM(g, gl, "gl", Uniform1i); SYM(g, gl, "gl", GenTextures);
    SYM(g, gl, "gl", BindTexture); SYM(g, gl, "gl", TexParameteri); SYM(g, gl, "gl", TexImage2D);
    SYM(g, gl, "gl", ActiveTexture); SYM(g, gl, "gl", VertexAttribPointer);
    SYM(g, gl, "gl", EnableVertexAttribArray); SYM(g, gl, "gl", DrawArrays); SYM(g, gl, "gl", Flush);
    SYM(g, gl, "gl", GetError); SYM(g, gl, "gl", GetString);
    say("loaded egl=%s gles=%s", LIB_EGL, LIB_GLES);
    return 0;
}

static unsigned shader(unsigned type, const char *src) {
    unsigned s = gl.CreateShader(type);
    gl.ShaderSource(s, 1, &src, 0);
    gl.CompileShader(s);
    int status = 0;
    gl.GetShaderiv(s, 0x8B81 /* GL_COMPILE_STATUS */, &status);
    if (!status) {
        char log[256] = "";
        gl.GetShaderInfoLog(s, sizeof(log), 0, log);
        for (char *c = log; *c; c++) if (*c == '\n') *c = ' ';
        say("shader type=0x%x compiled=0 log=%s", type, log);
    }
    return status ? s : 0;
}

/* Ready within ms: 1 signaled, 0 not, -errno. */
static int fence_wait(int fd, int ms) {
    struct pollfd p = {fd, POLLIN, 0};
    int r = poll(&p, 1, ms);
    if (r < 0) return -errno;
    return r == 1 && (p.revents & POLLIN);
}

static int draw(void) {
    EGLDisplay dpy = egl.GetDisplay(0);
    EGLint major = 0, minor = 0;
    if (!dpy || !egl.Initialize(dpy, &major, &minor)) { say("egl init error=0x%x", egl.GetError()); return -1; }
    const char *vendor = egl.QueryString(dpy, EGL_VENDOR);
    const char *ext = egl.QueryString(dpy, EGL_EXTENSIONS);
    int native_sync = ext && strstr(ext, "EGL_ANDROID_native_fence_sync") != 0;
    say("egl init=1 version=%d.%d vendor=%s native_fence=%d", major, minor, vendor ? vendor : "?", native_sync);
    *(void **)&egl.CreateSyncKHR = egl.GetProcAddress("eglCreateSyncKHR");
    *(void **)&egl.DupNativeFenceFD = egl.GetProcAddress("eglDupNativeFenceFDANDROID");
    void *self = dlopen(LIB_EGL, RTLD_NOW | RTLD_NOLOAD);
    if (!egl.CreateSyncKHR && self) *(void **)&egl.CreateSyncKHR = dlsym(self, "eglCreateSyncKHR");
    if (!egl.DupNativeFenceFD && self) *(void **)&egl.DupNativeFenceFD = dlsym(self, "eglDupNativeFenceFDANDROID");
    say("egl sync_ext create=%d dup=%d", egl.CreateSyncKHR != 0, egl.DupNativeFenceFD != 0);

    const EGLint attrs[] = {EGL_SURFACE_TYPE, EGL_WINDOW_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
                            EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE};
    EGLConfig config = 0;
    EGLint count = 0;
    if (!egl.ChooseConfig(dpy, attrs, &config, 1, &count) || count < 1) { say("egl config error=0x%x count=%d", egl.GetError(), count); return -1; }
    const EGLint ctx_attrs[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    EGLContext ctx = egl.CreateContext(dpy, config, 0, ctx_attrs);
    if (!ctx) { say("egl context error=0x%x", egl.GetError()); return -1; }
    if (make_window()) { say("window colorbuffers failed"); return -1; }
    EGLSurface surface = egl.CreateWindowSurface(dpy, config, &window, 0);
    if (!surface) { say("egl surface error=0x%x", egl.GetError()); return -1; }
    if (!egl.MakeCurrent(dpy, surface, surface, ctx)) { say("egl current error=0x%x", egl.GetError()); return -1; }
    const char *renderer = (const char *)gl.GetString(0x1F01 /* GL_RENDERER */);
    say("egl current=1 gl_renderer=%s", renderer ? renderer : "?");

    static const char vs[] =
        "attribute vec2 pos;\nattribute vec2 uv;\nvarying vec2 v;\n"
        "void main() { v = uv; gl_Position = vec4(pos, 0.0, 1.0); }\n";
    static const char fs[] =
        "precision mediump float;\nvarying vec2 v;\nuniform sampler2D tex;\nuniform float scale;\n"
        "void main() { gl_FragColor = texture2D(tex, v) * scale; }\n";
    unsigned v = shader(0x8B31 /* GL_VERTEX_SHADER */, vs), f = shader(0x8B30 /* GL_FRAGMENT_SHADER */, fs);
    unsigned prog = gl.CreateProgram();
    gl.AttachShader(prog, v);
    gl.AttachShader(prog, f);
    gl.BindAttribLocation(prog, 0, "pos");
    gl.BindAttribLocation(prog, 1, "uv");
    gl.LinkProgram(prog);
    int linked = 0;
    gl.GetProgramiv(prog, 0x8B82 /* GL_LINK_STATUS */, &linked);
    say("shaders compiled=%d linked=%d", v && f, linked);
    if (!v || !f || !linked) return -1;

    static const uint8_t texels[8] = {230, 40, 40, 255, 40, 200, 60, 255};   /* A, B */
    unsigned tex = 0;
    gl.ActiveTexture(0x84C0 /* GL_TEXTURE0 */);
    gl.GenTextures(1, &tex);
    gl.BindTexture(0x0DE1 /* GL_TEXTURE_2D */, tex);
    gl.TexParameteri(0x0DE1, 0x2801 /* MIN_FILTER */, 0x2600 /* NEAREST */);
    gl.TexParameteri(0x0DE1, 0x2800 /* MAG_FILTER */, 0x2600);
    gl.TexParameteri(0x0DE1, 0x2802 /* WRAP_S */, 0x812F /* CLAMP_TO_EDGE */);
    gl.TexParameteri(0x0DE1, 0x2803 /* WRAP_T */, 0x812F);
    gl.TexImage2D(0x0DE1, 0, GL_RGBA_, 2, 1, 0, GL_RGBA_, GL_UNSIGNED_BYTE_, texels);
    say("texture uploaded=%u error=0x%x", tex, gl.GetError());

    static const float quad[] = {-1, -0.5f, 0, 0.5f,  1, -0.5f, 1, 0.5f,  -1, 1, 0, 0.5f,  1, 1, 1, 0.5f};
    gl.Viewport(0, 0, W, H);
    gl.ClearColor(32 / 255.0f, 64 / 255.0f, 191 / 255.0f, 1);
    gl.Clear(0x4000 /* COLOR_BUFFER_BIT */);
    gl.UseProgram(prog);
    gl.Uniform1i(gl.GetUniformLocation(prog, "tex"), 0);
    gl.Uniform1f(gl.GetUniformLocation(prog, "scale"), 1.0f);
    gl.VertexAttribPointer(0, 2, 0x1406 /* FLOAT */, 0, 16, quad);
    gl.VertexAttribPointer(1, 2, 0x1406, 0, 16, quad + 2);
    gl.EnableVertexAttribArray(0);
    gl.EnableVertexAttribArray(1);
    gl.DrawArrays(0x0005 /* TRIANGLE_STRIP */, 0, 4);
    say("draw error=0x%x", gl.GetError());

    /* An explicit native fence on this work, waited before the swap. */
    if (native_sync) {
        if (!egl.CreateSyncKHR || !egl.DupNativeFenceFD) { say("native_fence fd=0 signaled=-1 ms=0 missing=1"); goto swap; }
        EGLSyncKHR sync = egl.CreateSyncKHR(dpy, EGL_SYNC_NATIVE_FENCE_ANDROID, 0);
        int fd = sync ? egl.DupNativeFenceFD(dpy, sync) : -1;
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        int ready = fd >= 0 ? fence_wait(fd, 5000) : -1;
        say("native_fence fd=%d signaled=%d ms=%ld", fd >= 0, ready, ms_since(&t0));
        if (fd >= 0) close(fd);
    }
swap:;
    struct anw_buffer *drawn;
    unsigned before = queues;
    if (!egl.SwapBuffers(dpy, surface)) { say("egl swap error=0x%x", egl.GetError()); return -1; }
    drawn = queued;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int ready = queued_fence >= 0 ? fence_wait(queued_fence, 5000) : (queued_fence == -1 ? 2 : -1);
    say("swap queued=%u fence=%d signaled=%d ms=%ld", queues - before, queued_fence >= 0, ready, ms_since(&t0));
    if (queued_fence >= 0) close(queued_fence);
    if (!drawn) return -1;
    uint32_t cb = ((const struct cb_handle *)drawn->handle)->hostHandle;
    int posted = rc_fb_post(cb);
    say("posted cb=%u result=%d", cb, posted);
    ok_count++;
    return 0;
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    setvbuf(stdout, 0, _IOLBF, 0);
    say("probe start pid=%d", getpid());
    rc_fd = pipe_open("opengles");
    if (rc_fd < 0) { say("raw pipe errno=%d", -rc_fd); return 1; }
    uint32_t flags = 0;
    int version = 0;
    struct packet p;
    pk_begin(&p, OP_rcGetRendererVersion);
    if (put(&flags, 4) || pk_send(&p) || get(&version, 4)) { say("raw renderControl no reply"); return 1; }
    say("raw renderer_version=%d", version);
    dma_check();
    if (!load()) draw();
    say("probe done frames=%d", ok_count);
    /* The test reads the App's Surface now, then ends the instance. */
    for (int i = 0; i < 600; i++) sleep(1);
    return 0;
}
