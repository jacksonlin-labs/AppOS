#!/usr/bin/env bash
# Source this file. Discovery is offline; paths exported here work in Bash.
appos_env_fail() { printf 'appos android-env: %s\n' "$*" >&2; }
appos_shell_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf '%s\n' "$1"; fi
}
# Use for linker options and arguments passed through Windows .bat launchers.
appos_native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}
appos_tool() {
    local suffix
    for suffix in '' .exe .bat; do
        if [[ -x "$1$suffix" || ( "$suffix" == .bat && -f "$1$suffix" ) ]]; then
            printf '%s\n' "$1$suffix"; return 0
        fi
    done
    appos_env_fail "missing tool: $1"
    return 1
}
appos_latest() {
    local path version
    [[ -d "$1" ]] || return 1
    version=$(
        for path in "$1"/*; do
            [[ -d "$path" ]] || continue
            path=${path##*/}
            if [[ "$path" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then printf '%s\n' "$path"; fi
        done | LC_ALL=C sort -t. -k1,1n -k2,2n -k3,3n -k4,4n | tail -n 1
    )
    [[ -n "$version" ]] || return 1
    printf '%s/%s\n' "$1" "$version"
}
appos_android_env() {
    local host sdk ndk jdk candidate tool
    case "$(uname -s)" in
        Darwin) host=darwin-x86_64 ;;
        MINGW*|MSYS*) host=windows-x86_64 ;;
        Linux) host=linux-x86_64 ;;
        *) appos_env_fail 'unsupported host'; return 1 ;;
    esac
    sdk=${ANDROID_HOME:-}
    if [[ -z "$sdk" ]]; then
        for candidate in "${LOCALAPPDATA:-}/Android/Sdk" "$HOME/Library/Android/sdk"; do
            candidate=$(appos_shell_path "$candidate") || return 1
            if [[ -d "$candidate" ]]; then sdk=$candidate; break; fi
        done
    fi
    sdk=$(appos_shell_path "$sdk") || return 1
    [[ -n "$sdk" && -d "$sdk" ]] || { appos_env_fail 'Android SDK not found; set ANDROID_HOME'; return 1; }
    ndk=$(appos_latest "$sdk/ndk") || { appos_env_fail "no NDK in $sdk/ndk"; return 1; }
    APPOS_LLVM="$ndk/toolchains/llvm/prebuilt/$host"
    APPOS_CLANG=$(appos_tool "$APPOS_LLVM/bin/clang") || return 1
    APPOS_READELF=$(appos_tool "$APPOS_LLVM/bin/llvm-readelf") || return 1
    APPOS_BUILD_TOOLS=$(appos_latest "$sdk/build-tools") || { appos_env_fail "no build-tools in $sdk"; return 1; }
    for tool in aapt2 d8 zipalign apksigner; do appos_tool "$APPOS_BUILD_TOOLS/$tool" >/dev/null || return 1; done
    APPOS_JAR="$sdk/platforms/android-36.1/android.jar"
    [[ -f "$APPOS_JAR" ]] || { appos_env_fail "missing android.jar: $APPOS_JAR"; return 1; }
    # macOS: /usr/bin/javac is a launcher stub that never finishes without a selected
    # JDK, so ask java_home instead of trusting PATH.
    if [[ -z "${JAVA_HOME:-}" && "$host" == darwin-x86_64 && -x /usr/libexec/java_home ]]; then
        JAVA_HOME=$(/usr/libexec/java_home 2>/dev/null) || JAVA_HOME=
    fi
    if [[ -n "${JAVA_HOME:-}" ]]; then
        jdk=$(appos_shell_path "$JAVA_HOME") || return 1
        APPOS_JAVAC=$(appos_tool "$jdk/bin/javac") || return 1
        APPOS_JAVA=$(appos_tool "$jdk/bin/java") || return 1
    else
        APPOS_JAVAC=$(command -v javac) || { appos_env_fail 'javac not found; set JAVA_HOME'; return 1; }
        APPOS_JAVA=$(command -v java) || { appos_env_fail 'java not found; set JAVA_HOME'; return 1; }
        jdk=$(cd -- "$(dirname -- "$APPOS_JAVA")/.." && pwd) || return 1
    fi
    # SDK batch launchers consult JAVA_HOME; Unix launchers also need java on PATH.
    JAVA_HOME=$(appos_native_path "$jdk") || return 1
    PATH="$jdk/bin:$PATH"
    export JAVA_HOME PATH APPOS_LLVM APPOS_CLANG APPOS_READELF APPOS_BUILD_TOOLS APPOS_JAVAC APPOS_JAVA APPOS_JAR
}
APPOS_ANDROID_ENV_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd) || return 1
if [[ -z "${RUSTUP_TOOLCHAIN+x}" ]]; then
    RUSTUP_TOOLCHAIN=$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' \
        "$APPOS_ANDROID_ENV_ROOT/ukernel/rust-toolchain.toml") || return 1
    [[ -n "$RUSTUP_TOOLCHAIN" ]] || { appos_env_fail 'missing Rust toolchain channel'; return 1; }
    export RUSTUP_TOOLCHAIN
fi
appos_android_env || return 1
if [[ "${APPOS_TOOLCHAIN_CHECKING:-0}" != 1 ]]; then
    bash "$APPOS_ANDROID_ENV_ROOT/tools/toolchain.sh" --check || {
        appos_env_fail 'toolchain mismatch (tools/toolchain.lock)'
        return 1
    }
fi
