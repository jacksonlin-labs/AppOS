#!/usr/bin/env bash
set -o igncr 2>/dev/null || true # Git Bash: tolerate a CRLF checkout.
set -euo pipefail

[[ $# == 1 ]] || { printf 'usage: bash tools/x86-rust-test.sh <crate|all>\n' >&2; exit 2; }
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
APPOS_UKERNEL_ENV_ONLY=1 source "$ROOT/ukernel/build.sh"
cd -- "$ROOT"

metadata=$(cargo metadata --manifest-path ukernel/Cargo.toml --no-deps --format-version 1)
package=$(printf '%s' "$metadata" | appos_ukernel_python -c '
import json, pathlib, sys
metadata = json.load(sys.stdin)
query = sys.argv[1]
if query == "all":
    sys.exit(0)
members = set(metadata["workspace_members"])
matches = [p["name"] for p in metadata["packages"]
           if p["id"] in members and query in (p["name"], pathlib.Path(p["manifest_path"]).parent.name)]
if len(matches) != 1:
    print(f"x86-rust-test: unknown or ambiguous crate: {query}", file=sys.stderr)
    sys.exit(2)
print(matches[0])
' "$1") || exit $?
selection=(--workspace)
if [[ "$1" != all ]]; then selection=(-p "$package"); fi

out="$ROOT/ukernel/out/x86_64/rust-test"
# Only this fixed, generated directory is cleared; never follow a directory link.
appos_ukernel_python - "$out" <<'PY'
import pathlib, shutil, sys
out = pathlib.Path(sys.argv[1])
assert out.is_absolute() and out.resolve() == out, f'refusing redirected output directory: {out}'
assert not out.is_symlink() and not getattr(out, 'is_junction', lambda: False)(), f'refusing linked output directory: {out}'
if out.exists():
    shutil.rmtree(out)
out.mkdir(parents=True)
PY
if cargo test --manifest-path ukernel/Cargo.toml "${selection[@]}" --no-run --release \
    --target x86_64-unknown-linux-musl --message-format=json > "$out/cargo.json"; then
    :
else
    status=$?
    appos_ukernel_python - "$out/cargo.json" <<'PY'
import json, pathlib, sys
for line in pathlib.Path(sys.argv[1]).read_text(encoding='utf-8').splitlines():
    event = json.loads(line)
    if event.get('reason') == 'compiler-message':
        print(event['message'].get('rendered', ''), file=sys.stderr, end='')
PY
    exit "$status"
fi
appos_ukernel_python - "$out" <<'PY'
import json, pathlib, shutil, sys
out = pathlib.Path(sys.argv[1])
executables = set()
for line in (out / 'cargo.json').read_text(encoding='utf-8').splitlines():
    artifact = json.loads(line)
    if artifact.get('profile', {}).get('test') is True and artifact.get('executable'):
        # CARGO_BIN_EXE_* is a host path fixed at compile time, so appos-unpack's
        # CLI tests cannot spawn it in the container; native cargo test runs them.
        if 'test' in artifact['target']['kind'] and '/unpack#' in artifact['package_id']:
            continue
        executables.add(artifact['executable'])
if not executables:
    sys.exit('x86-rust-test: cargo produced no test binaries')
names = []
for executable in sorted(executables):
    src = pathlib.Path(executable)
    if src.name in names:
        sys.exit(f'x86-rust-test: duplicate test binary name: {src.name}')
    shutil.copy2(src, out / src.name)
    names.append(src.name)
(out / 'binaries.txt').write_text(''.join(name + '\n' for name in names), encoding='utf-8')
(out / 'Dockerfile').write_text('FROM alpine:3\nCOPY . /t/\nRUN chmod +x /t/*\n', encoding='utf-8')
(out / 'cargo.json').unlink()
PY

image="appos-rust-test:run-$$"
trap 'MSYS_NO_PATHCONV=1 docker image rm "$image" >/dev/null 2>&1 || true' EXIT
MSYS_NO_PATHCONV=1 docker build -t "$image" "$(appos_native_path "$out")"
count=0
failed=0
while IFS= read -r binary; do
    if MSYS_NO_PATHCONV=1 docker run --rm "$image" "/t/$binary"; then
        count=$((count + 1))
    else
        printf 'x86-rust-test: failed binary: %s\n' "$binary" >&2
        failed=1
    fi
done < "$out/binaries.txt"
[[ "$failed" == 0 ]] || exit 1
printf 'x86-rust-test: %s binaries passed\n' "$count"
