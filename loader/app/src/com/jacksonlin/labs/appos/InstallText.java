package com.jacksonlin.labs.appos;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Keeps package-manager failures readable while preserving unknown diagnostics. */
final class InstallText {
    static final int RAW_MAX = 2000;
    private static final Pattern CODE = Pattern.compile(
            "Failure \\[([A-Z][A-Z0-9_]*)(?=[:\\]\\s])|\\b(INSTALL_(?:FAILED|PARSE_FAILED)_[A-Z_]+)\\b");
    private static final Pattern SESSION = Pattern.compile("Success: created install session \\[(\\d+)\\]");

    static final class Outcome {
        final boolean success;
        final String code, raw;
        private final int exit;
        private Outcome(boolean success, String code, String raw, int exit) {
            this.success = success; this.code = code; this.raw = raw; this.exit = exit;
        }
        String message(boolean chinese) {
            if (success) return chinese ? "安装成功。" : "Installed.";
            String explanation = explanation(code, chinese);
            if (explanation != null) return chinese ? "安装失败：" + explanation + "（" + code + "）"
                    : "Install failed: " + explanation + " (" + code + ")";
            return (chinese ? "安装失败：" : "Install failed: ")
                    + (raw.isEmpty() ? (chinese ? "退出码 " : "exit code ") + exit : raw);
        }
    }

    static Outcome parse(int exit, String stdout, String stderr) {
        String out = sanitize(stdout), err = sanitize(stderr);
        String raw = (out + (err.isEmpty() ? "" : "\n" + err)).trim();
        if (raw.length() > RAW_MAX) raw = raw.substring(0, RAW_MAX);
        boolean success = false;
        if (exit == 0) for (String line : out.split("\n"))
            if (line.startsWith("Success")) { success = true; break; }
        String code = null;
        if (!success) {
            Matcher matcher = CODE.matcher(raw);
            if (matcher.find()) code = matcher.group(1) != null ? matcher.group(1) : matcher.group(2);
        }
        return new Outcome(success, code, raw, exit);
    }

    private static String sanitize(String text) {
        if (text == null) return "";
        StringBuilder clean = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isISOControl(c) || c == '\n' || c == '\t') clean.append(c);
        }
        return clean.toString();
    }

    static int sessionId(String stdout) {
        if (stdout == null) return -1;
        Matcher matcher = SESSION.matcher(stdout);
        if (!matcher.find()) return -1;
        try { return Integer.parseInt(matcher.group(1)); }
        catch (NumberFormatException e) { return -1; }
    }

    private static String explanation(String code, boolean zh) {
        if (code == null) return null;
        switch (code) {
            case "INSTALL_FAILED_OLDER_SDK": return zh ? "应用要求比客户机更新的 Android 版本"
                    : "the app needs a newer Android version than the guest";
            case "INSTALL_FAILED_NO_MATCHING_ABIS": return zh ? "应用没有适合客户机 arm64-v8a 的原生库"
                    : "the app has no native code for the guest's arm64-v8a ABI";
            case "INSTALL_FAILED_UPDATE_INCOMPATIBLE": return zh ? "客户机已有同包名但签名不同的应用，请先在客户机内卸载旧应用"
                    : "an app with the same package name and a different signature is already in the guest; uninstall it in the guest first";
            case "INSTALL_FAILED_VERSION_DOWNGRADE": return zh ? "所选版本比客户机中已安装的版本旧"
                    : "the selected version is older than the version installed in the guest";
            case "INSTALL_FAILED_ALREADY_EXISTS": return zh ? "客户机中已安装此应用"
                    : "the app is already installed in the guest";
            case "INSTALL_FAILED_INSUFFICIENT_STORAGE": return zh ? "客户机存储空间不足，请释放空间后重试"
                    : "the guest has insufficient storage; free some space and retry";
            case "INSTALL_FAILED_INVALID_APK": return zh ? "APK 无效或已损坏，请重新获取安装文件"
                    : "the APK is invalid or damaged; obtain a fresh copy";
            case "INSTALL_FAILED_MISSING_SPLIT": return zh ? "缺少拆分 APK，请将所有拆分文件一起选择"
                    : "a split APK is missing; select all splits together";
            case "INSTALL_FAILED_MISSING_SHARED_LIBRARY": return zh ? "应用依赖客户机中没有的共享库"
                    : "the app needs a shared library absent from the guest";
            case "INSTALL_FAILED_DEPRECATED_SDK_VERSION": return zh ? "应用的 targetSdk 太旧，Android 14 无法安装"
                    : "the app's targetSdk is too old for Android 14";
            case "INSTALL_FAILED_TEST_ONLY": return zh ? "这是仅供测试的 APK，常规安装不允许安装"
                    : "this test-only APK cannot be installed through a normal install";
            case "INSTALL_FAILED_DUPLICATE_PERMISSION": return zh ? "应用声明的权限与已安装应用冲突"
                    : "a permission declared by the app conflicts with an installed app";
            case "INSTALL_FAILED_CONFLICTING_PROVIDER": return zh ? "应用的内容提供程序与已安装应用冲突"
                    : "the app's content provider conflicts with an installed app";
            case "INSTALL_FAILED_SHARED_USER_INCOMPATIBLE": return zh ? "应用与客户机中已有应用的共享用户不兼容"
                    : "the app is incompatible with an existing shared user in the guest";
            case "INSTALL_FAILED_ABORTED": return zh ? "安装已中止，请重试"
                    : "installation was aborted; retry the install";
            case "INSTALL_PARSE_FAILED_NO_CERTIFICATES": return zh ? "APK 未签名，请获取已签名的安装文件"
                    : "the APK is unsigned; obtain a signed APK";
            case "INSTALL_PARSE_FAILED_NOT_APK": return zh ? "所选文件不是有效的 APK"
                    : "the selected file is not a valid APK";
            case "INSTALL_PARSE_FAILED_MANIFEST_MALFORMED": return zh ? "APK 的清单格式错误"
                    : "the APK manifest is malformed";
            case "INSTALL_PARSE_FAILED_INCONSISTENT_CERTIFICATES": return zh ? "安装文件的签名证书不一致"
                    : "the installation files have inconsistent signing certificates";
            default: return null;
        }
    }
}
