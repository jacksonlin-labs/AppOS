#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
"${CXX:-clang++}" -std=c++17 -Wall -Wextra -Werror -I gfx/entry gfx/tests/compose_scan_test.cpp -o "${TMPDIR:-/tmp}/appos_compose_scan_test"
"${TMPDIR:-/tmp}/appos_compose_scan_test"
