#!/usr/bin/env bash
set -euo pipefail
set -E # Report failures inside run() as well as at the top level.
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
STEP=arguments
trap 'status=$?; printf "ci-local: FAILED [%s] (exit %s)\n" "$STEP" "$status" >&2; exit "$status"' ERR

case "${1:-}" in
    --lint)
        [[ $# == 1 ]] || { printf 'usage: bash tools/ci-local.sh [--lint]\n' >&2; exit 2; }
        STEP='workflow lint'
        ruby -ryaml -e '
          text = File.read(ARGV.fetch(0))
          workflow = YAML.load(text)
          abort "ci-local lint: missing on/jobs" unless workflow.is_a?(Hash) &&
            (workflow.key?("on") || workflow.key?(true)) && workflow.key?("jobs")
          jobs = workflow["jobs"]
          abort "ci-local lint: jobs must be nonempty" unless jobs.is_a?(Hash) && !jobs.empty?
          jobs.each do |name, job|
            abort "ci-local lint: invalid job #{name}" unless job.is_a?(Hash) &&
              job.key?("runs-on") && job["steps"].is_a?(Array) && !job["steps"].empty?
          end
          abort "ci-local lint: secret reference forbidden" if text.include?("secrets.")
          puts "ci-local: workflow lint OK"
        ' .github/workflows/ci.yml
        exit 0 ;;
    '') [[ $# == 0 ]] || { printf 'usage: bash tools/ci-local.sh [--lint]\n' >&2; exit 2; } ;;
    *) printf 'usage: bash tools/ci-local.sh [--lint]\n' >&2; exit 2 ;;
esac

run() {
    STEP=$1
    shift
    printf '\nci-local: %s\n' "$STEP"
    "$@"
}

# Inherited APPOS_GFX_PREBUILT is deliberately left untouched for both APKs.
run 'toolchain check' bash tools/toolchain.sh --check
run 'toolchain summary' bash tools/toolchain.sh --summary
run 'loader aarch64' bash loader/build.sh aarch64
run 'ukernel all' bash ukernel/build.sh all
run 'licenses check' bash tools/licenses.sh --check
if [[ ${APPOS_CI_SKIP_DOCKER:-0} == 1 ]]; then
    printf '\nci-local: SKIP x86 Rust and loader suites (APPOS_CI_SKIP_DOCKER=1; local self-check only)\n'
else
    run 'x86 Rust all' bash tools/x86-rust-test.sh all
    run 'x86 loader all' bash tools/x86-test.sh all
fi
# Build debug first: its cleanup of loader/out/app must precede publication.
# Release intermediates use app-release; the final APK has a distinct filename.
run 'unsigned debug APK' env APPOS_UNSIGNED=1 bash loader/app/build.sh
run 'unsigned release APK' env APPOS_UNSIGNED=1 bash loader/app/build.sh --release
run 'release check' bash tools/release-check.sh --unsigned loader/out/app/appos-release.apk
STEP='debug APK must fail release check'
printf '\nci-local: %s\n' "$STEP"
if bash tools/release-check.sh --unsigned loader/out/app/appos-m1.apk; then
    printf 'ci-local: FAILED [%s]: debug APK was accepted\n' "$STEP" >&2
    exit 1
fi
printf 'ci-local: debug APK rejected as expected\n'

STEP='release SHA-256'
printf '\nci-local: %s\n' "$STEP"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum loader/out/app/appos-release.apk > loader/out/app/appos-release.apk.sha256
else
    shasum -a 256 loader/out/app/appos-release.apk > loader/out/app/appos-release.apk.sha256
fi
printf 'ci-local: OK\n'
