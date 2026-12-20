// M6-10: built for armeabi-v7a only.
#include <jni.h>

JNIEXPORT jint JNICALL Java_dev_appos_testnoarm64_Main_answer(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return 42;
}
