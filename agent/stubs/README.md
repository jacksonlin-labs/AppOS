编译期桩：客户机 Android 14 框架里这些是 `@SystemApi`（公开 SDK 的 android.jar 没有，或没有这些成员）。
只放进 javac 的 `-bootclasspath`（排在 android.jar 前面），**不进 dex**；运行时用客户机框架里的真类，
所以签名必须与 AOSP 14 一致。不改 SDK。
