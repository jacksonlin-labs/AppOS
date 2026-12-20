# apkcheck 夹具（M6-10）

由 `bash tools/testdata/apks/build.sh` 构建后原样拷来（debug 签名，aapt2 37.0.0）：

| 文件 | 包名 | 内容 |
|---|---|---|
| `p0-hello.apk` | `dev.appos.p0.hello` | 单 APK，minSdk 24，无原生库 |
| `split-base.apk` | `dev.appos.testsplit` | split 的 base，minSdk 24，无原生库 |
| `split-config.arm64_v8a.apk` | 同上 | `split="config.arm64_v8a"`，`lib/arm64-v8a/libappossplit.so` |
| `split-config.zh.apk` | 同上 | `split="config.zh"`（aapt2 `--split` 生成，清单里没有 `uses-sdk`） |
| `noarm64.apk` | `dev.appos.testnoarm64` | 只有 `lib/armeabi-v7a/` |
| `minsdk35.apk` | `dev.appos.testminsdk` | minSdk 35，无代码 |
