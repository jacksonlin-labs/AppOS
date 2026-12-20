// M6-10: the native half of the split test app; it ships only in config.arm64_v8a.
#include <jni.h>

JNIEXPORT jstring JNICALL Java_dev_appos_testsplit_Main_hello(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, "arm64-split-lib");
}
