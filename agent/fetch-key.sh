#!/usr/bin/env bash
# M7-04 (docs/12 §5.2): fetch AOSP's public platform test key (build/target/product/security/platform.*,
# Apache-2.0, third-party material) into agent/keys/ (gitignored: the key never enters
# the repository). Checks the certificate against agent/platform-cert.sha256 and that the
# private key is the certificate's. Exit 0 = both in place and checked.
#
#   bash agent/fetch-key.sh            (fetches when missing)
#   bash agent/fetch-key.sh --check    (checks what is there, no network)
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
KEYS=agent/keys
BASE=https://android.googlesource.com/platform/build/+/refs/heads/main/target/product/security
fail() { printf 'fetch-key: %s\n' "$*" >&2; exit 1; }
WANT=$(awk 'NR == 1 {print $1}' agent/platform-cert.sha256)
mkdir -p "$KEYS"
chmod 700 "$KEYS"
if [[ ${1:-} != --check ]]; then
    for f in platform.pk8 platform.x509.pem; do
        [[ -s $KEYS/$f ]] && continue
        # gitiles serves raw files base64-encoded with ?format=TEXT.
        curl -fsSL --max-time 60 "$BASE/$f?format=TEXT" | openssl base64 -d -A >"$KEYS/$f.part" ||
            { rm -f -- "$KEYS/$f.part"; fail "cannot fetch $f from $BASE (no network? fetch it by hand: see NOTICE)"; }
        mv -f -- "$KEYS/$f.part" "$KEYS/$f"
        chmod 600 "$KEYS/$f"
    done
fi
[[ -s $KEYS/platform.pk8 && -s $KEYS/platform.x509.pem ]] || fail "missing $KEYS/platform.{pk8,x509.pem}"
GOT=$(openssl x509 -in "$KEYS/platform.x509.pem" -outform DER | shasum -a 256 | awk '{print $1}')
[[ $GOT == "$WANT" ]] || fail "platform.x509.pem is $GOT, not the pinned $WANT"
CERT_PUB=$(openssl x509 -in "$KEYS/platform.x509.pem" -noout -pubkey | shasum -a 256 | awk '{print $1}')
KEY_PUB=$(openssl pkey -inform DER -in "$KEYS/platform.pk8" -pubout | shasum -a 256 | awk '{print $1}')
[[ $CERT_PUB == "$KEY_PUB" ]] || fail 'platform.pk8 is not the key of platform.x509.pem'
printf 'fetch-key: %s/platform.{pk8,x509.pem} in place, certificate %s\n' "$KEYS" "$GOT"
