/* M3-06: JNI between Main and the graphics backend (gfx/entry/appos_gfx.cpp). The
 * backend is opened with dlopen so a missing or broken library is a result, not a crash
 * at class load; the C entry is all that crosses. readback() runs on a backend thread
 * and asks Main for PixelCopy of the Surface. */
#include <android/log.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include <dlfcn.h>
#include <errno.h>
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct appos_gfx_host {
    const char *socket_name;
    ANativeWindow *window;
    int width, height;
    int (*readback)(void *cookie, const int32_t *xy, int n, uint32_t *argb);
    void *cookie;
    int density;
    int (*gesture)(void *cookie, const int32_t *steps, int n);
};
typedef int (*start_fn)(const struct appos_gfx_host *);
typedef int (*status_fn)(char *, size_t);
typedef int (*set_window_fn)(ANativeWindow *);
typedef int (*input_fn)(const int32_t *, int);

static JavaVM *vm;
static jclass main_class;
static jmethodID readback_id, gesture_id;
static status_fn status;
static set_window_fn set_window;
static input_fn input;
static struct appos_gfx_host host;
static char name[128];
static char error[512];

JNIEXPORT jint JNI_OnLoad(JavaVM *v, void *reserved) {
    (void)reserved;
    vm = v;
    return JNI_VERSION_1_6;
}

/* Main.readback(int[] xy) returns {PixelCopy result, argb...}. */
static int readback(void *cookie, const int32_t *xy, int n, uint32_t *argb) {
    (void)cookie;
    JNIEnv *env = 0;
    int attached = 0;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        if ((*vm)->AttachCurrentThread(vm, &env, 0) != JNI_OK) return -1;
        attached = 1;
    }
    int rc = -1;
    jintArray in = (*env)->NewIntArray(env, 2 * n);
    if (in) {
        (*env)->SetIntArrayRegion(env, in, 0, 2 * n, (const jint *)xy);
        jintArray out = (jintArray)(*env)->CallStaticObjectMethod(env, main_class, readback_id, in);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        } else if (out && (*env)->GetArrayLength(env, out) == n + 1) {
            jint first;
            (*env)->GetIntArrayRegion(env, out, 0, 1, &first);
            (*env)->GetIntArrayRegion(env, out, 1, n, (jint *)argb);
            rc = first;
        }
    }
    if (attached) (*vm)->DetachCurrentThread(vm);
    return rc;
}

/* M4-01: Main.gesture(int[] steps) plays GESTURE steps on the UI thread and returns how
 * many it played, or -errno. */
static int gesture(void *cookie, const int32_t *steps, int n) {
    (void)cookie;
    JNIEnv *env = 0;
    int attached = 0;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        if ((*vm)->AttachCurrentThread(vm, &env, 0) != JNI_OK) return -EIO;
        attached = 1;
    }
    int rc = -ENOMEM;
    jintArray in = (*env)->NewIntArray(env, 4 * n);
    if (in) {
        (*env)->SetIntArrayRegion(env, in, 0, 4 * n, (const jint *)steps);
        rc = (*env)->CallStaticIntMethod(env, main_class, gesture_id, in);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            rc = -EIO;
        }
    }
    if (attached) (*vm)->DetachCurrentThread(vm);
    return rc;
}

/* 0 when the backend listens on @name; -errno, or -1000 - n for a load failure. */
JNIEXPORT jint JNICALL Java_com_jacksonlin_labs_appos_Main_gfxStart(JNIEnv *env, jclass cls, jobject surface,
                                                       jint width, jint height, jint density,
                                                       jstring jname) {
    void *lib = dlopen("libgfxstream_backend.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        snprintf(error, sizeof(error), "dlopen: %s", dlerror());
        return -1001;
    }
    start_fn start = (start_fn)dlsym(lib, "appos_gfx_start");
    status = (status_fn)dlsym(lib, "appos_gfx_status");
    set_window = (set_window_fn)dlsym(lib, "appos_gfx_set_window");
    input = (input_fn)dlsym(lib, "appos_gfx_input");
    if (!start || !status) {
        snprintf(error, sizeof(error), "no appos_gfx_start/appos_gfx_status");
        return -1002;
    }
    main_class = (jclass)(*env)->NewGlobalRef(env, cls);
    readback_id = (*env)->GetStaticMethodID(env, cls, "readback", "([I)[I");
    if (!readback_id) return -1003;
    gesture_id = (*env)->GetStaticMethodID(env, cls, "gesture", "([I)I");
    if (!gesture_id) return -1006;
    ANativeWindow *window = ANativeWindow_fromSurface(env, surface);
    if (!window) return -1004;
    const char *chars = (*env)->GetStringUTFChars(env, jname, 0);
    snprintf(name, sizeof(name), "%s", chars);
    (*env)->ReleaseStringUTFChars(env, jname, chars);
    host.socket_name = name;
    host.window = window;
    host.width = width;
    host.height = height;
    host.readback = readback;
    host.cookie = 0;
    host.density = density;
    host.gesture = gesture;
    int rc = start(&host);
    if (rc) snprintf(error, sizeof(error), "appos_gfx_start: %s", strerror(-rc));
    return rc;
}

/* M3-07: a later Surface of the same display (the Activity was recreated). 0 or -errno;
 * -1005 when the backend has no appos_gfx_set_window. The backend keeps its own reference. */
JNIEXPORT jint JNICALL Java_com_jacksonlin_labs_appos_Main_gfxSetWindow(JNIEnv *env, jclass cls, jobject surface) {
    (void)cls;
    if (!set_window) return -1005;
    ANativeWindow *window = ANativeWindow_fromSurface(env, surface);
    if (!window) return -1004;
    int rc = set_window(window);
    ANativeWindow_release(window);
    return rc;
}

JNIEXPORT jstring JNICALL Java_com_jacksonlin_labs_appos_Main_gfxStatus(JNIEnv *env, jclass cls) {
    (void)cls;
    static char json[4096];
    if (!status || status(json, sizeof(json)) < 0)
        snprintf(json, sizeof(json), "{\"listening\":false,\"error\":\"%s\"}", error);
    return (*env)->NewStringUTF(env, json);
}

/* M4-01: events as (N, type, code, value) quads for the instance's /dev/input/eventN.
 * Events sent, -errno, or -1007 when the backend has no appos_gfx_input. */
JNIEXPORT jint JNICALL Java_com_jacksonlin_labs_appos_Main_gfxInput(JNIEnv *env, jclass cls, jintArray quads, jint n) {
    (void)cls;
    if (!input) return -1007;
    if (n <= 0 || (*env)->GetArrayLength(env, quads) < 4 * n) return -EINVAL;
    jint *events = (*env)->GetIntArrayElements(env, quads, 0);
    if (!events) return -ENOMEM;
    int rc = input((const int32_t *)events, n);
    (*env)->ReleaseIntArrayElements(env, quads, events, JNI_ABORT);
    return rc;
}
