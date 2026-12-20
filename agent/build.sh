#!/usr/bin/env bash
# M7-04 (docs/12 §5.2): build the guest agent (agent/), signed with AOSP's public platform test
# key (agent/fetch-key.sh fetches it into the gitignored agent/keys/; NOTICE names it).
# Output: loader/out/agent/appos-agent.apk (gitignored), which loader/app/build.sh packs into
# the shell App as assets/appos-agent.apk. Its versionCode / versionName are the shell App's
# (loader/app/version.sh, or APPOS_VERSION_FILE as there), so an App upgrade brings a newer
# agent and the App's boot-time check reinstalls it.
# Exit 0 = built, signed, and `apksigner verify --print-certs` shows exactly one signer whose
# certificate SHA-256 is agent/platform-cert.sha256's; anything else is non-zero.
#
#   bash agent/build.sh
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
source tools/android-env.sh
fail() { printf 'agent build: %s\n' "$*" >&2; exit 1; }
AAPT2=$(appos_tool "$APPOS_BUILD_TOOLS/aapt2")
D8=$(appos_tool "$APPOS_BUILD_TOOLS/d8")
ZIPALIGN=$(appos_tool "$APPOS_BUILD_TOOLS/zipalign")
APKSIGNER=$(appos_tool "$APPOS_BUILD_TOOLS/apksigner")
JAR=$(appos_native_path "$APPOS_JAR")
AGENT=agent
KEYS=agent/keys
OUT=loader/out/agent
APK=$OUT/appos-agent.apk
WANT=$(awk 'NR == 1 {print $1}' agent/platform-cert.sha256)
[[ $WANT =~ ^[0-9a-f]{64}$ ]] || fail 'agent/platform-cert.sha256 holds no SHA-256'
VERSION=$(bash loader/app/version.sh)
VERSION_CODE=${VERSION%% *}
VERSION_NAME=${VERSION#* }

bash agent/fetch-key.sh ||
    fail "no platform key: the agent cannot be signed. Run 'bash agent/fetch-key.sh' with network access (it fetches AOSP's public platform.pk8 / platform.x509.pem into agent/keys/), or copy those two files there by hand"

rm -rf -- "$OUT/build" "$APK"
B=$OUT/build
mkdir -p "$B/stubs" "$B/classes" "$B/dex"
# The @SystemApi stubs only on javac's boot class path, ahead of android.jar; never dexed.
STUBS=()
while IFS= read -r -d '' f; do STUBS+=("$f"); done < <(find "$AGENT/stubs" -name '*.java' -print0 | sort -z)
"$APPOS_JAVAC" -source 8 -target 8 -Xlint:-options -encoding UTF-8 -bootclasspath "$JAR" -d "$B/stubs" "${STUBS[@]}"
SRC=()
while IFS= read -r -d '' f; do SRC+=("$f"); done < <(find "$AGENT/src" -name '*.java' -print0 | sort -z)
"$APPOS_JAVAC" -source 8 -target 8 -Xlint:-options -encoding UTF-8 -bootclasspath "$B/stubs:$JAR" \
    -d "$B/classes" "${SRC[@]}"
CLASSES=()
while IFS= read -r -d '' f; do CLASSES+=("$f"); done < <(find "$B/classes" -name '*.class' -print0)
[[ ${#CLASSES[@]} -gt 0 ]] || fail 'javac produced no classes'
if find "$B/classes" -path '*/android/*' | grep -q .; then fail 'a stub class reached the agent classes'; fi
"$D8" --min-api 34 --lib "$JAR" --output "$B/dex" "${CLASSES[@]}" 2>"$B/d8.txt" || { cat "$B/d8.txt" >&2; fail 'd8 failed'; }
"$AAPT2" link -o "$B/base.apk" -I "$JAR" --manifest "$AGENT/AndroidManifest.xml" \
    --min-sdk-version 34 --target-sdk-version 33 --version-code "$VERSION_CODE" --version-name "$VERSION_NAME"
bash tools/py.sh - "$B/base.apk" "$B/dex/classes.dex" <<'PY'
import sys
import zipfile
with zipfile.ZipFile(sys.argv[1], 'a', compression=zipfile.ZIP_DEFLATED) as apk:
    apk.write(sys.argv[2], 'classes.dex')
PY
"$ZIPALIGN" -f -p 4 "$B/base.apk" "$B/aligned.apk"
"$APKSIGNER" sign --key "$KEYS/platform.pk8" --cert "$KEYS/platform.x509.pem" --out "$B/signed.apk" "$B/aligned.apk"
rm -f -- "$B/signed.apk.idsig"
"$APKSIGNER" verify --print-certs "$B/signed.apk" >"$B/certs.txt" || fail 'apksigner verify failed'
SIGNERS=$(grep -c 'certificate SHA-256 digest:' "$B/certs.txt" || true)
[[ $SIGNERS == 1 ]] || fail "expected exactly one signer, apksigner shows $SIGNERS"
GOT=$(sed -n 's/^[A-Za-z0-9#. ]*Signer[^:]*: certificate SHA-256 digest: \([0-9a-f]\{64\}\)$/\1/p' "$B/certs.txt" | head -n 1)
[[ $GOT == "$WANT" ]] || fail "appos-agent.apk signer is '$GOT', not the platform certificate $WANT"
"$AAPT2" dump badging "$B/signed.apk" >"$B/badging.txt"
grep -q "^package: name='com.jacksonlin.labs.appos.agent' versionCode='$VERSION_CODE'" "$B/badging.txt" || fail 'package name / versionCode not as built'
for p in NETWORK_FACTORY NETWORK_SETTINGS WRITE_SECURE_SETTINGS RECEIVE_BOOT_COMPLETED; do
    grep -q "uses-permission: name='android.permission.$p'" "$B/badging.txt" || fail "no $p in the manifest"
done
mv -f -- "$B/signed.apk" "$APK"
printf 'agent build: %s, versionCode %s, signer %s (AOSP platform test key)\n' "$APK" "$VERSION_CODE" "$GOT"
