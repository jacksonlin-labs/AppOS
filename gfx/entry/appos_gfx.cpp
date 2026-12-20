// Copyright 2026 The AppOS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
//
// AppOS M3-06: the shell App's side of the guest graphics path, compiled into
// libgfxstream_backend.so so callers stay on the C side of the ABI (dev/handoff/G1.md).
//
// The App calls appos_gfx_start() once its Surface exists. That listens on the abstract
// unix socket the App names (APPOS_GFX_HOST for the loader) and serves the instances'
// kernel services, as appos_gfx_wire.h describes:
//   CONTROL  one per instance. Brings the address_space area memfd, mapped here once,
//            so guest-physical addresses resolve to host pointers (the DMA ops); carries
//            goldfish_sync's TRIGGER_WAIT one way and TIMELINE_INC back, GLProcessPipe's
//            process create/cleanup, and refcount's last-reference ColorBuffer close.
//   PIPE     one per guest `opengles` connection: a RenderChannel, bytes pumped both ways.
//   QUERY    status JSON plus Surface pixels read back through the App's PixelCopy.
//   GESTURE  (M4-01) touches and keys the App plays on its own window, so a test drives
//            the same path a finger does: the App's handlers turn them into INPUT records
//            on the CONTROL connection (appos_gfx_input), the guest's /dev/input events.
// Right after HELLO the CONTROL connection says the guest's display: DISPLAY.
// The renderer comes up on the first CONTROL connection, with G1's settings: GLES only
// (no Vulkan feature), SELECTED_RENDERER_SWIFTSHADER_INDIRECT, udmabuf always off.
#include <android/log.h>
#include <android/native_window.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "appos_compose_scan.h"
#include "appos_gfx_wire.h"
#include "frame_buffer.h"
#include "gfxstream/common/logging.h"
#include "gfxstream/host/features.h"
#include "gfxstream/memory/UdmabufCreator.h"
#include "gfxstream/system/System.h"
#include "render-utils/RenderChannel.h"
#include "render-utils/RenderLib.h"
#include "render-utils/Renderer.h"
#include "render-utils/dma_device.h"
#include "render-utils/render_api.h"

using gfxstream::RenderChannel;
using gfxstream::RenderChannelPtr;
using gfxstream::RendererPtr;
using gfxstream::RenderLib;
using gfxstream::RenderLibPtr;
using gfxstream::host::FrameBuffer;

extern "C" {
// What the App gives the backend. readback() reads n points (x, y pairs) of the Surface
// through PixelCopy into argb[n] and returns PixelCopy's result (0 = SUCCESS).
struct appos_gfx_host {
    const char* socket_name;
    ANativeWindow* window;
    int width, height;
    int (*readback)(void* cookie, const int32_t* xy, int n, uint32_t* argb);
    void* cookie;
    // M4-01: the guest's display density (dpi), and the App's player of GESTURE steps
    // (n × {op, a, b, ms}): steps played, or -errno.
    int density;
    int (*gesture)(void* cookie, const int32_t* steps, int n);
};
}

namespace {

const char* kTag = "AppOSGfx";
// gfxdev::AREA_PHYS: guest-physical address of area offset 0.
constexpr uint64_t kAreaPhys = 0x1000000000ull;

void logf(int prio, const char* format, ...) {
    va_list ap;
    va_start(ap, format);
    __android_log_vprint(prio, kTag, format, ap);
    va_end(ap);
}

struct Stats {
    std::atomic<uint64_t> sessions{0}, pipes{0}, pipesOpen{0}, bytesIn{0}, bytesOut{0};
    std::atomic<uint64_t> triggers{0}, incs{0}, unanswered{0}, dma{0}, dmaMiss{0};
    std::atomic<uint64_t> processes{0}, cleanups{0}, orphanCleanups{0}, cbCloses{0}, refused{0}, queries{0};
    std::atomic<uint64_t> composes{0}, composePosts{0}, composePostFails{0}, scanBroken{0};
    std::atomic<uint64_t> inputs{0}, inputDrops{0}, gestures{0};
};
Stats sStats;

// M3-07: the guest's composer (goldfish HostFrameComposer without minigbm) composes the
// display into a target ColorBuffer with rcCompose/rcComposeAsync and counts on the host
// to post that target for display 0. Upstream does the post only under CONFIG_AEMU, which
// this build does not define (G1: patches touch CMake only), so the entry does it: each
// pipe's guest->host bytes go through a ComposeScanner too, and a poster thread posts the
// newest display-0 target. The scanner sees the bytes before the render thread decodes
// them, so the post waits a little; and once composes stop, the target is posted once
// more, so the last composition always reaches the Surface.
std::mutex sPostLock;
std::condition_variable sPostCv;
uint32_t sPostTarget = 0;
uint64_t sPostSeq = 0;
std::once_flag sPosterOnce;
constexpr auto kPostDelay = std::chrono::milliseconds(8);
constexpr auto kPostSettle = std::chrono::milliseconds(100);

void postTarget(uint32_t target) {
    FrameBuffer* fb = FrameBuffer::getFB();
    if (!fb) return;
    if (fb->post(target, true)) sStats.composePosts++;
    else sStats.composePostFails++;
}

void posterLoop() {
    uint64_t seen = 0;
    for (;;) {
        uint32_t target;
        {
            std::unique_lock<std::mutex> hold(sPostLock);
            sPostCv.wait(hold, [&] { return sPostSeq != seen; });
            seen = sPostSeq;
            target = sPostTarget;
        }
        std::this_thread::sleep_for(kPostDelay);
        postTarget(target);
        {
            std::unique_lock<std::mutex> hold(sPostLock);
            if (sPostCv.wait_for(hold, kPostSettle, [&] { return sPostSeq != seen; })) continue;
            target = sPostTarget;
        }
        postTarget(target);
    }
}

void noteCompose(uint32_t displayId, uint32_t target) {
    if (displayId != 0 || target == 0) return;
    sStats.composes++;
    std::call_once(sPosterOnce, [] { std::thread(posterLoop).detach(); });
    {
        std::lock_guard<std::mutex> hold(sPostLock);
        sPostTarget = target;
        sPostSeq++;
    }
    sPostCv.notify_one();
}

struct Session {
    int fd = -1;
    uint64_t token = 0;
    uint8_t* area = nullptr;
    size_t areaSize = 0;
    std::mutex writeLock;
    std::set<uint64_t> puids;    // GLProcessPipe processes not yet cleaned up
    bool send(uint32_t type, uint64_t a, uint64_t b, uint64_t c) {
        uint8_t rec[APPOS_GFX_RECORD_SIZE] = {};
        memcpy(rec, &type, 4);
        memcpy(rec + 8, &a, 8);
        memcpy(rec + 16, &b, 8);
        memcpy(rec + 24, &c, 8);
        std::lock_guard<std::mutex> hold(writeLock);
        size_t done = 0;
        while (done < sizeof(rec)) {
            ssize_t n = ::send(fd, rec + done, sizeof(rec) - done, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            done += static_cast<size_t>(n);
        }
        return true;
    }
    ~Session() {
        if (area) munmap(area, areaSize);
        if (fd >= 0) close(fd);
    }
};

struct Wait {
    std::shared_ptr<Session> session;
    uint64_t id;
};

struct State {
    appos_gfx_host host{};
    std::string name;
    int listenFd = -1;
    std::mutex lock;             // everything below
    bool rendererTried = false;
    std::string error;
    RenderLibPtr lib;
    RendererPtr renderer;
    bool hasGl = false, hasVk = false, subwindow = false;
    int windows = 1;             // Surfaces the display has been bound to (M3-07)
    int glesMajor = 0, glesMinor = 0;
    bool vulkanFeature = false, udmabufFeature = false;
    bool kernel66 = false, udmabufDevice = false;
    bool dlEgl = false, dlGles = false, dlVulkan = false;
    std::string dlError;
    std::shared_ptr<Session> current;    // the DMA ops resolve against the latest session
    std::map<uint64_t, Wait> waits;      // backend timeline handle -> session's wait
    uint64_t nextHandle = 1;
};
State* sState = nullptr;

std::atomic<gfxstream_sync_trigger_wait_t> sTriggerWait{nullptr};

// The guest's goldfish_sync lives in the instance's kernel service; the backend's
// "timeline" for a wait is a handle of ours that names the session and its wait id.
uint64_t syncCreateTimeline() { return 0; }
int syncCreateFence(uint64_t, uint32_t) { return -1; }
void syncTimelineInc(uint64_t handle, uint32_t howmuch) {
    Wait wait;
    {
        std::lock_guard<std::mutex> hold(sState->lock);
        auto it = sState->waits.find(handle);
        if (it == sState->waits.end()) return;
        wait = it->second;
        sState->waits.erase(it);
    }
    sStats.incs++;
    wait.session->send(APPOS_GFX_REC_TIMELINE_INC, wait.id, howmuch, 0);
}
void syncDestroyTimeline(uint64_t) {}
void syncRegisterTriggerWait(gfxstream_sync_trigger_wait_t fn) { sTriggerWait = fn; }
bool syncDeviceExists() { return true; }

// rcUpdateColorBufferDMA and friends: a guest-physical address in the address_space
// area is the same offset of the instance's memfd, mapped here.
void* dmaHostAddr(uint64_t phys) {
    std::shared_ptr<Session> session;
    {
        std::lock_guard<std::mutex> hold(sState->lock);
        session = sState->current;
    }
    if (!session || !session->area || phys < kAreaPhys || phys - kAreaPhys >= session->areaSize) {
        sStats.dmaMiss++;
        return nullptr;
    }
    sStats.dma++;
    return session->area + (phys - kAreaPhys);
}
void dmaUnlock(uint64_t) {}

void toLogcat(gfxstream::host::LogLevel, const char* file, int line, const char* function,
              const char* message) {
    __android_log_print(ANDROID_LOG_INFO, "gfxstream", "%s:%d %s: %s", file, line, function,
                        message);
}

bool probeLib(const char* name, const char* symbol, std::string* error) {
    void* handle = dlopen(name, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char* why = dlerror();
        *error += std::string(name) + ": " + (why ? why : "?") + "; ";
        return false;
    }
    bool ok = dlsym(handle, symbol) != nullptr;
    if (!ok) *error += std::string(name) + ": no " + symbol + "; ";
    // Kept loaded: the backend's own dispatch opens the same libraries.
    return ok;
}

gfxstream::host::FeatureSet makeFeatures() {
    gfxstream::host::FeatureSet f;
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, EglOnEgl, true);
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, GlesDynamicVersion, true);
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, HostComposition, true);
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, NoDelayCloseColorBuffer, true);
    // The image's gralloc holds each ColorBuffer through a `refcount` pipe (the AVD
    // capture shows pipe:refcount); without this a post-O ColorBuffer starts at
    // refcount 0 and is swept before anything posts it.
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, RefCountPipe, true);
    // ANDROID_EMU_native_sync_v2: eglSwapBuffers and EGL_ANDROID_native_fence_sync take
    // goldfish_sync fences, which the kernel service hands back here as trigger waits.
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, GlAsyncSwap, true);
    // G1: GLES only. The udmabuf allocation is hard off: Pixel 7 has /dev/udmabuf, and
    // a 6.6 kernel would otherwise reach upstream's FATAL on its open.
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, Vulkan, false);
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, VulkanAllocateHostVisibleAsUdmabuf, false);
    GFXSTREAM_SET_BOOL_FEATURE_ON_CONDITION(&f, ExternalBlob, false);
    return f;
}

// Under sState->lock.
void initRendererLocked() {
    State& s = *sState;
    if (s.rendererTried) return;
    s.rendererTried = true;
    s.dlEgl = probeLib("libEGL.so", "eglGetProcAddress", &s.dlError);
    s.dlGles = probeLib("libGLESv2.so", "glGetString", &s.dlError);
    s.dlVulkan = probeLib("libvulkan.so", "vkGetInstanceProcAddr", &s.dlError);
    s.kernel66 = gfxstream::base::IsAndroidKernel6_6();
    s.udmabufDevice = gfxstream::base::HasUdmabufDevice();
    gfxstream::host::SetGfxstreamLogCallback(toLogcat);
    auto features = makeFeatures();
    s.vulkanFeature = features.Vulkan.enabled();
    s.udmabufFeature = features.VulkanAllocateHostVisibleAsUdmabuf.enabled();
    s.lib = gfxstream::initLibrary();
    // G1: on Android this label still means EGL-on-EGL; SELECTED_RENDERER_HOST would make
    // the translator compile desktop core-profile helpers on the phone's GLES driver.
    s.lib->setRenderer(SELECTED_RENDERER_SWIFTSHADER_INDIRECT);
    s.lib->setGuestAndroidApiLevel(34);
    s.lib->setSyncDevice(syncCreateTimeline, syncCreateFence, syncTimelineInc,
                         syncDestroyTimeline, syncRegisterTriggerWait, syncDeviceExists);
    s.lib->setDmaOps(gfxstream_dma_ops{dmaHostAddr, dmaUnlock});
    s.renderer = s.lib->initRenderer(s.host.width, s.host.height, features, true);
    FrameBuffer* fb = FrameBuffer::getFB();
    if (!s.renderer || !fb) {
        s.error = "initRenderer returned null";
        s.renderer.reset();
        return;
    }
    s.hasGl = fb->hasEmulationGl();
    s.hasVk = fb->hasEmulationVk();
    s.lib->getGlesVersion(&s.glesMajor, &s.glesMinor);
    s.subwindow = s.renderer->showOpenGLSubwindow(
        reinterpret_cast<FBNativeWindowType>(s.host.window), 0, 0, s.host.width, s.host.height,
        s.host.width, s.host.height, 1.0f, 0.0f, false, false);
    if (!s.subwindow) s.error = "showOpenGLSubwindow failed";
    logf(ANDROID_LOG_INFO, "renderer up: gl=%d vk=%d gles=%d.%d subwindow=%d", s.hasGl, s.hasVk,
         s.glesMajor, s.glesMinor, s.subwindow);
}

bool readFully(int fd, void* data, size_t size) {
    auto* p = static_cast<uint8_t*>(data);
    while (size) {
        ssize_t n = read(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        size -= static_cast<size_t>(n);
    }
    return true;
}

bool writeFully(int fd, const void* data, size_t size) {
    auto* p = static_cast<const uint8_t*>(data);
    while (size) {
        ssize_t n = ::send(fd, p, size, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        size -= static_cast<size_t>(n);
    }
    return true;
}

std::shared_ptr<Session> newSession(int fd, uint64_t token, int memfd) {
    auto session = std::make_shared<Session>();
    session->fd = fd;
    session->token = token;
    struct stat st;
    if (memfd >= 0 && fstat(memfd, &st) == 0 && st.st_size > 0) {
        void* p = mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ | PROT_WRITE,
                       MAP_SHARED, memfd, 0);
        if (p != MAP_FAILED) {
            session->area = static_cast<uint8_t*>(p);
            session->areaSize = static_cast<size_t>(st.st_size);
        }
    }
    if (memfd >= 0) close(memfd);
    return session;
}

void serveControl(int fd, uint64_t token, int memfd) {
    auto session = newSession(fd, token, memfd);
    uint64_t flags = 0;
    int64_t status = 0;
    {
        std::lock_guard<std::mutex> hold(sState->lock);
        initRendererLocked();
        if (!sState->renderer) {
            status = -ENODEV;
        } else {
            if (sState->hasGl) flags |= APPOS_GFX_HELLO_GLES;
            flags |= APPOS_GFX_HELLO_NATIVE_SYNC;
            sState->current = session;
        }
    }
    sStats.sessions++;
    session->send(APPOS_GFX_REC_HELLO, static_cast<uint64_t>(status), flags, session->areaSize);
    if (status) return;   // the session's destructor closes fd
    session->send(APPOS_GFX_REC_DISPLAY, static_cast<uint64_t>(sState->host.width),
                  static_cast<uint64_t>(sState->host.height),
                  static_cast<uint64_t>(sState->host.density));
    logf(ANDROID_LOG_INFO, "instance %llu attached, area %zu bytes", (unsigned long long)token,
         session->areaSize);
    for (;;) {
        uint8_t rec[APPOS_GFX_RECORD_SIZE];
        if (!readFully(fd, rec, sizeof(rec))) break;
        uint32_t type, zero;
        uint64_t a, b, c;
        memcpy(&type, rec, 4);
        memcpy(&zero, rec + 4, 4);
        memcpy(&a, rec + 8, 8);
        memcpy(&b, rec + 16, 8);
        memcpy(&c, rec + 24, 8);
        if (zero) continue;
        switch (type) {
            case APPOS_GFX_REC_TRIGGER_WAIT: {
                sStats.triggers++;
                auto trigger = sTriggerWait.load();
                if (!trigger) {
                    // No sync thread to wait on: answer at once rather than hold the guest.
                    sStats.unanswered++;
                    session->send(APPOS_GFX_REC_TIMELINE_INC, c, 1, 0);
                    break;
                }
                uint64_t handle;
                {
                    std::lock_guard<std::mutex> hold(sState->lock);
                    handle = sState->nextHandle++;
                    sState->waits[handle] = Wait{session, c};
                }
                trigger(a, b, handle);
                break;
            }
            case APPOS_GFX_REC_PROCESS_CREATE:
                sStats.processes++;
                session->puids.insert(a);
                sState->renderer->onGuestGraphicsProcessCreate(a);
                break;
            case APPOS_GFX_REC_PROCESS_CLEANUP:
                if (!session->puids.erase(a)) break;
                sStats.cleanups++;
                sState->renderer->cleanupProcGLObjects(a);
                break;
            case APPOS_GFX_REC_CB_CLOSE: {
                sStats.cbCloses++;
                auto onLast = sState->lib->getOnLastColorBufferRef();
                if (onLast) onLast(static_cast<uint32_t>(a));
                break;
            }
            default:
                break;
        }
    }
    // The instance is gone: whatever its processes left is cleaned up as if each had
    // closed its GLProcessPipe (an emulator guest reboot does the same).
    for (uint64_t puid : session->puids) {
        sStats.cleanups++;
        sStats.orphanCleanups++;
        sState->renderer->cleanupProcGLObjects(puid);
    }
    session->puids.clear();
    std::lock_guard<std::mutex> hold(sState->lock);
    if (sState->current == session) sState->current.reset();
    for (auto it = sState->waits.begin(); it != sState->waits.end();) {
        if (it->second.session == session) it = sState->waits.erase(it);
        else ++it;
    }
    logf(ANDROID_LOG_INFO, "instance %llu detached", (unsigned long long)token);
}

void servePipe(int fd) {
    RenderChannelPtr channel;
    {
        std::lock_guard<std::mutex> hold(sState->lock);
        if (sState->renderer) channel = sState->renderer->createRenderChannel();
    }
    if (!channel) {
        sStats.refused++;
        close(fd);
        return;
    }
    sStats.pipes++;
    sStats.pipesOpen++;
    // Host -> guest: everything the render thread has, in order, until it stops.
    std::thread toGuest([channel, fd] {
        for (;;) {
            RenderChannel::Buffer buffer;
            auto result =
                channel->readBefore(&buffer, gfxstream::base::getUnixTimeUs() + 500 * 1000);
            if (result == RenderChannel::IoResult::Timeout) continue;
            if (result != RenderChannel::IoResult::Ok) break;
            if (!writeFully(fd, buffer.data(), buffer.size())) break;
            sStats.bytesOut += buffer.size();
        }
        shutdown(fd, SHUT_RDWR);
    });
    // Guest -> host.
    appos::ComposeScanner scan;
    bool scanning = true;
    for (;;) {
        char data[16384];
        ssize_t n = read(fd, data, sizeof(data));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        sStats.bytesIn += static_cast<uint64_t>(n);
        RenderChannel::Buffer buffer;
        buffer.resize_noinit(static_cast<size_t>(n));
        memcpy(buffer.data(), data, static_cast<size_t>(n));
        bool sent = false;
        for (;;) {
            auto result = channel->tryWrite(std::move(buffer));
            if (result == RenderChannel::IoResult::Ok) { sent = true; break; }
            if (result != RenderChannel::IoResult::TryAgain) break;
            channel->waitUntilWritable();
        }
        if (!sent) break;
        if (scanning) {
            scan.feed(reinterpret_cast<const uint8_t*>(data), static_cast<size_t>(n), noteCompose);
            if (scan.broken()) {
                scanning = false;
                sStats.scanBroken++;
                logf(ANDROID_LOG_WARN, "pipe stream framing lost after %llu packets",
                     (unsigned long long)scan.packets());
            }
        }
    }
    channel->stop();
    toGuest.join();
    close(fd);
    sStats.pipesOpen--;
}

int udmabufFds() {
    int count = 0;
    DIR* dir = opendir("/proc/self/fd");
    if (!dir) return -1;
    while (dirent* entry = readdir(dir)) {
        char path[64], link[256];
        snprintf(path, sizeof(path), "/proc/self/fd/%s", entry->d_name);
        ssize_t n = readlink(path, link, sizeof(link) - 1);
        if (n <= 0) continue;
        link[n] = 0;
        if (strstr(link, "udmabuf")) count++;
    }
    closedir(dir);
    return count;
}

const char* b(bool v) { return v ? "true" : "false"; }

std::string escape(const std::string& in) {
    std::string out;
    for (char c : in) {
        if (c == '"' || c == '\\') out += '\\';
        out += (static_cast<unsigned char>(c) < 32) ? ' ' : c;
    }
    return out;
}

std::string statusJson(const std::vector<int32_t>& points) {
    std::string json;
    char buf[1024];
    {
        std::lock_guard<std::mutex> hold(sState->lock);
        State& s = *sState;
        snprintf(buf, sizeof(buf),
                 "{\"listening\":true,\"renderer\":%s,\"error\":\"%s\",\"dl_egl\":%s,"
                 "\"dl_gles\":%s,\"dl_vulkan\":%s,\"dl_error\":\"%s\",\"has_gl\":%s,"
                 "\"has_vk\":%s,\"gles\":\"%d.%d\",\"subwindow\":%s,\"vulkan_feature\":%s,"
                 "\"udmabuf_feature\":%s,\"kernel_6_6\":%s,\"udmabuf_device\":%s,"
                 "\"posted\":%s,\"windows\":%d,",
                 b(s.renderer != nullptr), escape(s.error).c_str(), b(s.dlEgl), b(s.dlGles),
                 b(s.dlVulkan), escape(s.dlError).c_str(), b(s.hasGl), b(s.hasVk), s.glesMajor,
                 s.glesMinor, b(s.subwindow), b(s.vulkanFeature), b(s.udmabufFeature),
                 b(s.kernel66), b(s.udmabufDevice),
                 b(s.renderer && s.renderer->hasGuestPostedAFrame()), s.windows);
        json += buf;
    }
    snprintf(buf, sizeof(buf),
             "\"udmabuf_fds\":%d,\"sessions\":%llu,\"pipes\":%llu,\"pipes_open\":%llu,"
             "\"bytes_in\":%llu,\"bytes_out\":%llu,\"triggers\":%llu,\"incs\":%llu,"
             "\"unanswered\":%llu,\"dma\":%llu,\"dma_miss\":%llu,\"processes\":%llu,"
             "\"cleanups\":%llu,\"orphan_cleanups\":%llu,\"cb_closes\":%llu,\"refused\":%llu,"
             "\"queries\":%llu,\"composes\":%llu,\"compose_posts\":%llu,"
             "\"compose_post_fails\":%llu,\"scan_broken\":%llu,\"inputs\":%llu,"
             "\"input_drops\":%llu,\"gestures\":%llu,\"density\":%d",
             udmabufFds(), (unsigned long long)sStats.sessions.load(),
             (unsigned long long)sStats.pipes.load(), (unsigned long long)sStats.pipesOpen.load(),
             (unsigned long long)sStats.bytesIn.load(), (unsigned long long)sStats.bytesOut.load(),
             (unsigned long long)sStats.triggers.load(), (unsigned long long)sStats.incs.load(),
             (unsigned long long)sStats.unanswered.load(), (unsigned long long)sStats.dma.load(),
             (unsigned long long)sStats.dmaMiss.load(), (unsigned long long)sStats.processes.load(),
             (unsigned long long)sStats.cleanups.load(), (unsigned long long)sStats.orphanCleanups.load(),
             (unsigned long long)sStats.cbCloses.load(),
             (unsigned long long)sStats.refused.load(), (unsigned long long)sStats.queries.load(),
             (unsigned long long)sStats.composes.load(), (unsigned long long)sStats.composePosts.load(),
             (unsigned long long)sStats.composePostFails.load(), (unsigned long long)sStats.scanBroken.load(),
             (unsigned long long)sStats.inputs.load(), (unsigned long long)sStats.inputDrops.load(),
             (unsigned long long)sStats.gestures.load(), sState->host.density);
    json += buf;
    size_t n = points.size() / 2;
    if (n) {
        std::vector<uint32_t> argb(n, 0);
        int copy = sState->host.readback
                       ? sState->host.readback(sState->host.cookie, points.data(),
                                               static_cast<int>(n), argb.data())
                       : -1;
        snprintf(buf, sizeof(buf), ",\"copy\":%d,\"px\":[", copy);
        json += buf;
        for (size_t i = 0; i < n; i++) {
            snprintf(buf, sizeof(buf), "%s%u,%u,%u", i ? "," : "", (argb[i] >> 16) & 255,
                     (argb[i] >> 8) & 255, argb[i] & 255);
            json += buf;
        }
        json += "]";
    }
    return json + "}";
}

void serveQuery(int fd, uint64_t count) {
    sStats.queries++;
    std::vector<int32_t> points;
    if (count <= APPOS_GFX_QUERY_POINTS) {
        points.resize(count * 2);
        if (count && !readFully(fd, points.data(), points.size() * sizeof(int32_t))) points.clear();
    }
    std::string json = statusJson(points);
    uint32_t len = static_cast<uint32_t>(json.size());
    writeFully(fd, &len, sizeof(len));
    writeFully(fd, json.data(), json.size());
    close(fd);
}

// M4-01: steps played by the App, answered as one i32.
void serveGesture(int fd, uint64_t count) {
    sStats.gestures++;
    int32_t rc = -EINVAL;
    if (count && count <= APPOS_GFX_GESTURE_STEPS) {
        std::vector<int32_t> steps(count * 4);
        if (!readFully(fd, steps.data(), steps.size() * sizeof(int32_t))) rc = -EIO;
        else if (!sState->host.gesture) rc = -ENOSYS;
        else rc = sState->host.gesture(sState->host.cookie, steps.data(), static_cast<int>(count));
    }
    writeFully(fd, &rc, sizeof(rc));
    close(fd);
}

// The header, and for CONTROL the area memfd riding on it.
bool readHeader(int fd, uint32_t* kind, uint64_t* arg, int* memfd) {
    uint8_t header[APPOS_GFX_HEADER_SIZE];
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {header, sizeof(header)};
    struct msghdr msg = {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    ssize_t n;
    do n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC); while (n < 0 && errno == EINTR);
    if (n <= 0) return false;
    *memfd = -1;
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int count = static_cast<int>((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            int fds[4];
            memcpy(fds, CMSG_DATA(c), sizeof(int) * (count < 4 ? count : 4));
            for (int i = 0; i < count && i < 4; i++) {
                if (*memfd < 0) *memfd = fds[i];
                else close(fds[i]);
            }
        }
    }
    if (static_cast<size_t>(n) < sizeof(header) &&
        !readFully(fd, header + n, sizeof(header) - static_cast<size_t>(n))) {
        if (*memfd >= 0) close(*memfd);
        return false;
    }
    uint32_t magic;
    memcpy(&magic, header, 4);
    memcpy(kind, header + 4, 4);
    memcpy(arg, header + 8, 8);
    if (magic != APPOS_GFX_MAGIC) {
        if (*memfd >= 0) close(*memfd);
        return false;
    }
    return true;
}

void serveConnection(int fd) {
    uint32_t kind = 0;
    uint64_t arg = 0;
    int memfd = -1;
    if (!readHeader(fd, &kind, &arg, &memfd)) {
        sStats.refused++;
        close(fd);
        return;
    }
    switch (kind) {
        case APPOS_GFX_KIND_CONTROL: serveControl(fd, arg, memfd); return;
        case APPOS_GFX_KIND_PIPE:
            if (memfd >= 0) close(memfd);
            servePipe(fd);
            return;
        case APPOS_GFX_KIND_QUERY:
            if (memfd >= 0) close(memfd);
            serveQuery(fd, arg);
            return;
        case APPOS_GFX_KIND_GESTURE:
            if (memfd >= 0) close(memfd);
            serveGesture(fd, arg);
            return;
        default:
            if (memfd >= 0) close(memfd);
            sStats.refused++;
            close(fd);
    }
}

void acceptLoop() {
    for (;;) {
        int fd = accept4(sState->listenFd, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            logf(ANDROID_LOG_ERROR, "accept: %s", strerror(errno));
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        // Only this App's own processes: anything else that found the name is refused.
        struct ucred cred = {};
        socklen_t len = sizeof(cred);
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) || cred.uid != getuid()) {
            sStats.refused++;
            close(fd);
            continue;
        }
        std::thread(serveConnection, fd).detach();
    }
}

}  // namespace

// 0, or -errno: the name is taken, or the socket could not be made.
extern "C" __attribute__((visibility("default"))) int appos_gfx_start(const appos_gfx_host* host) {
    if (sState) return -EALREADY;
    if (!host || !host->socket_name || !host->window || host->width <= 0 || host->height <= 0 ||
        host->density <= 0)
        return -EINVAL;
    size_t len = strlen(host->socket_name);
    struct sockaddr_un addr = {};
    if (len == 0 || len + 1 > sizeof(addr.sun_path)) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path + 1, host->socket_name, len);
    socklen_t addrLen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + len);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), addrLen) || listen(fd, 64)) {
        int error = errno;
        close(fd);
        return -error;
    }
    auto* state = new State();
    state->host = *host;
    state->name = host->socket_name;
    state->host.socket_name = state->name.c_str();
    ANativeWindow_acquire(host->window);
    state->listenFd = fd;
    sState = state;
    std::thread(acceptLoop).detach();
    logf(ANDROID_LOG_INFO, "listening on @%s, %dx%d", state->name.c_str(), host->width,
         host->height);
    return 0;
}

// M3-07: the App's Surface was replaced (Android 17 relaunches the Activity after an
// install, so the first Surface is abandoned under a running backend). The subwindow moves
// to the new window and the last posted frame is drawn there again. 0, or -errno.
extern "C" __attribute__((visibility("default"))) int appos_gfx_set_window(ANativeWindow* window) {
    if (!sState || !window) return -EINVAL;
    State& s = *sState;
    std::lock_guard<std::mutex> hold(s.lock);
    if (window == s.host.window) return 0;
    ANativeWindow_acquire(window);
    ANativeWindow* old = s.host.window;
    s.host.window = window;
    s.windows++;
    int rc = 0;
    if (s.renderer) {
        s.subwindow = s.renderer->showOpenGLSubwindow(
            reinterpret_cast<FBNativeWindowType>(window), 0, 0, s.host.width, s.host.height,
            s.host.width, s.host.height, 1.0f, 0.0f, true, false);
        if (!s.subwindow) {
            s.error = "showOpenGLSubwindow failed on a new window";
            rc = -EIO;
        } else if (FrameBuffer* fb = FrameBuffer::getFB()) {
            fb->repost();
        }
    }
    ANativeWindow_release(old);
    logf(ANDROID_LOG_INFO, "window replaced (%d): subwindow=%d", s.windows, s.subwindow);
    return rc;
}

// The status JSON a QUERY with no points answers; for the App's own log.
extern "C" __attribute__((visibility("default"))) int appos_gfx_status(char* out, size_t cap) {
    if (!sState || !out || !cap) return -EINVAL;
    std::string json = statusJson({});
    snprintf(out, cap, "%s", json.c_str());
    return static_cast<int>(json.size());
}

// M4-01: n events (N of /dev/input/eventN, type, code, value) for the attached instance,
// as INPUT records on its CONTROL connection. Events sent, or -ENOTCONN with no instance.
extern "C" __attribute__((visibility("default"))) int appos_gfx_input(const int32_t* events, int n) {
    if (!sState || !events || n < 0) return -EINVAL;
    std::shared_ptr<Session> session;
    {
        std::lock_guard<std::mutex> hold(sState->lock);
        session = sState->current;
    }
    if (!session) {
        sStats.inputDrops += static_cast<uint64_t>(n);
        return -ENOTCONN;
    }
    int sent = 0;
    for (int i = 0; i < n; i++) {
        const int32_t* e = events + 4 * i;
        uint64_t a = (static_cast<uint64_t>(static_cast<uint32_t>(e[0])) << 32) |
                     (static_cast<uint64_t>(e[1] & 0xffff) << 16) | static_cast<uint64_t>(e[2] & 0xffff);
        uint64_t b = static_cast<uint64_t>(static_cast<int64_t>(e[3]));
        if (!session->send(APPOS_GFX_REC_INPUT, a, b, 0)) {
            sStats.inputDrops += static_cast<uint64_t>(n - i);
            return -EPIPE;
        }
        sent++;
    }
    sStats.inputs += static_cast<uint64_t>(sent);
    return sent;
}
