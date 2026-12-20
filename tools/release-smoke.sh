#!/usr/bin/env bash
# Release-shape acceptance (docs/12 sections 14.1, 15.3): install the
# release-debuggable APK, launch from LAUNCHER and read files/release-smoke/.
# Only installs, starts and reads: no root, no settings writes.
# Checks: boot (the guest reached sys.boot_completed=1); inetgate (M5-06, docs/12
# section 4.0: the same boot, the App itself holds INTERNET, and the host's listening
# sockets after the boot are the ones before it, none of them the App's uid's);
# download (M5-10, docs/12 sections 7.2, 7.3: no store and no consent record, a .part of
# the official zip staged with the server's validator so the App resumes it over the
# network; the license page and both of its buttons, "Disagree" leading nowhere near
# the image, "Agree", "Download", then the App's own fetch of the rest, both digests and
# the unpack; meanwhile no guest process of the App's uid, CR M5-06-2);
# import (M5-11, docs/12 sections 7.2, 7.4, docs/11 F-IMG-06: the official zip in the
# host's Download folder, pushed there once; no store and no consent record; the same
# walk through the license, then "Import" and the system picker, which opens in
# Download, and the file tapped there by its name; the App reads it twice through the
# picker's Uri, checks size, sha1, sha256, unpacks it without a copy; no guest meanwhile).
# selfcheck (M5-12, docs/12 section 10.1, docs/11 F-ONB-03..09): the App's cached device check
# (files/selfcheck.json) removed, a launch with the store in place runs the check again
# before the boot: every row passes, memory is the 8 GB tier (no prompt), the device is on
# the support list, and the loader's mechanism self-test exits 0 with its pass line.
# data (M5-14 / M9-06, docs/12 sections 14.9, 7.5, docs/11 F-SET-02..04, 01-方案 D4, D13):
# with the store in place and a marker file in files/systems/<id>/rw/, the boot, then through
# the panel's Settings the three data actions, each confirmed in its dialog: "Reset guest data"
# while the guest runs (it is shut down first; rw/ goes, the store stays), "Delete image"
# (the whole files/systems/<id>/ directory including store-<n>, store.current, rw/ and
# files/image/<id>.zip* go) and the wizard's download / import page after it (through the check
# page when there is no cached check, and the license page when no agreement was on record),
# then from the setup page's Settings "Clear everything" (also settings, the agreement, the
# cached check, systems/ and legacy guest/) and the wizard's welcome page after it. It deletes
# the device's store: restore it afterwards with bash tools/device-guest.sh <serial>.
# diag (M5-15, docs/12 section 14.7, docs/11 F-ABT-04): with the store in place, the boot; then
# in the guest's /data/tombstones a file and a link to a file of the App's own (both removed
# afterwards), the App uid's rx / tx byte counters, and through the panel's Settings the About
# page's "Export diagnostics": the dialog lists the zip's entries, "Save" and the system
# picker's Save into Download. The zip is read back from Download (then deleted there): its
# entries are the App's record's, manifest, device information, console log, device check and
# the tombstone list (the file as a file, the link as a link, neither's content), and the
# counters are what they were before the export: the App sent nothing.
# ctl (M6-07, docs/12 sections 6.2, 4.8): the same boot; then the App over its control channel
# (the service connected to it before the guest ran: its hello, the peer's uid is the App's)
# asks open-local tcp 5555 and speaks adb on the fd it gets, `id` in the guest's adbd shell;
# open-local of a port nobody listens on, of udp, and open-pipe of a name no bridge serves
# give their errors; and, as for inetgate, the host's listening sockets after it are the ones
# before it: the stream to the guest's adbd went through no host port.
# devmode (M6-09, docs/12 section 12, docs/11 F-DBG-01..03): the same boot; through the panel's
# Settings the developer mode switch, off; tapped, its dialog holds the risk sentence and two
# buttons of one kind; "Cancel" leaves it off; tapped again and "Turn on", the page shows
# adb connect 127.0.0.1:<port>; the host listens on that port on 127.0.0.1 only (netstat,
# /proc/net/tcp*), as the App's uid; from this computer adb forward to that port and
# adb connect reach the guest's adbd (uid 2000, the guest's model, not the host's), adb root
# gives uid 0; the switch off closes the port and drops the connection, a new one fails;
# on again, the display shows the developer mode notice (and, when the App may post them,
# the notification bar does); the panel's Shut down, and that port is gone too; nothing
# about it is kept in shared_prefs. The adb connection and the forward are removed after.
# install (M6-10, docs/12 sections 6.3-6.5, docs/11 F-APP-01, F-APP-03, F-APP-04): the test APKs
# (tools/testdata/apks/build.sh) pushed into the host's Download: appos-test-hello.apk (p0/hello),
# appos-test-noarm64.apk and the folder appos-test-split/ (base, config.arm64_v8a, config.zh);
# the same boot; then three times the panel's "Install apps" and "Choose APK files" in the
# system picker: p0/hello (pm install -r; the guest's pm lists it, one path), "Open" (the guest's
# activity manager resumes dev.appos.p0.hello/.Main, its process lives, the App's page goes
# back to the display); the three splits selected together (install-create / write / commit;
# three paths; "Open": dev.appos.testsplit/.Main lives, which it does only with the arm64
# split's library); appos-test-noarm64.apk (refused by the App's own check before any push,
# the page says 64-bit and armeabi-v7a); every staging directory is gone; and, as for
# inetgate, the host's listening sockets after it are the ones before it. The pushed files are
# removed from Download after.
# clipboard (M6-11, docs/12 section 11.1, docs/11 F-FILE-04..06): the host has no shell command
# for the clipboard, so research/m6/m6-11/cliptool/AppOSClipTool.java (built here, run by
# app_process as the shell user) sets a clip or prints the digest of the current one, on the host
# and in the guest; it never prints a clip's text. The host's clip is replaced by a synthetic one
# before the App starts and both switches are reset to their defaults; the same boot; through the
# panel's Settings: both switches on, each with its privacy sentence; developer mode on and adb
# connect through a forward to reach the guest (as devmode does); back on the display: a copy in
# the guest reaches the host's clip and one on the host reaches the guest's; then no clipboard
# line is added on either side for 8 s (no echo loop, P0-17); "phone -> guest" off: the guest's
# copy still arrives, the host's does not (10 s); that one on and "guest -> phone" off: the
# reverse; both off closes the App's stream, both on opens a new one; and once more both ways.
# The host's clipboard is left holding a synthetic test string.
# background (M6-12, docs/12 sections 9.2, 9.5): 后台继续运行 on, then off, each with a heartbeat
# in the guest and the App pushed behind two host apps for 600 s: on, no gap over 3 s; off, a
# gap of 60 s or more and the guest back within 10 s; see bg_round below.
# sockopt (M6-05, docs/12 section 4.6, P0-04): the outbound-gate test build (appos-outbound-open.apk,
# bash loader/app/build.sh --outbound-open) to the Launcher; through the panel's Settings developer
# mode, this computer's adb into the guest only to start one program there (research/m6/m6-05/cnxn.c):
# a guest bionic socket(AF_INET) is AF_INET and TCP, its connect to 127.0.0.1:5555 reaches the
# guest's adbd through the port table with netd's fwmarkd marking it (SO_MARK reads back the
# mark), CNXN gets the device banner, the connection held 5 s answers OPEN shell:echo. The
# default debug APK (appos-m1.apk) goes back on the device afterwards.
# agent (M7-04, docs/12 sections 5.2, 5.3, 6.2, docs/11 F-NET-05): the guest's data reset (rw/data,
# rw/metadata, as a first boot has them) and the connectivity check setting at its default; the
# same boot, with no reboot: the App's record (files/release-smoke/agent.json) says the agent was
# not in the guest, was pushed, pm-installed (versionCode the App's own) and started, said hello
# with that version over pipe:appos.agent, registered its network, and the guest's
# `dumpsys connectivity` has it as the active default network; private_dns_mode is off, the probe
# URLs are the image's. Then an upgrade: the same App rebuilt with versionCode + 1
# (APPOS_VERSION_FILE, built here into loader/out/app-agent-upgrade/ unless APPOS_AGENT_UPGRADE_APK
# names one) installed over it, the next boot replaces the agent (action upgrade, from the old
# code to the new), starts it, and the network is the default again. Afterwards the tested APK
# goes back with -r -d; the guest keeps the newer agent until the App's next boot puts the bundled
# one back (downgrade). Evidence: research/m7/m7-04 by default.
# netsetting (M7-06, docs/12 sections 4.0, 5.6, docs/11 F-NET-07, F-NET-09): 客户机联网 at its
# default and its notice never seen, as after a fresh install; the launch shows the notice page
# before any boot (no boot record yet) and it names the VPN; 知道了, and the boot's gate is open
# (boot.json outbound_gate); developer mode on and this computer's adb into the guest: p0/hello's
# .Net against targets this phone itself reaches passes its four lines (active network, DNS,
# TCP, HTTP 204), and the guest pings the phone's LAN gateway (recorded: docs/12 section 5.6's
# question whether Android 17 asks for leave). Then 客户机联网 off through Settings (its
# sentence says next boot), the instance restarted (force-stop, launch): no notice, the gate
# shut; in the guest research/m6/security/netprobe.c's connect / sendto to an external address,
# the LAN peer and the DNS server 10.0.2.3:53 are ENETUNREACH, and .Net's DNS, TCP and HTTP
# fail. 客户机联网 on again, restarted: no notice, the gate open, .Net's four lines pass again.
# files (M7-08, docs/12 section 8.4, docs/11 F-FILE-02, F-FILE-03): a test image made here
# (appos-files-import-<nonce>.png, random pixels) pushed into the host's Download; the same boot,
# then developer mode and this computer's adb into the guest (as sockopt does) only to make the
# file to export (appos-files-export-<nonce>.bin, random bytes, in the guest's /sdcard/Download)
# and to look: the panel's "Files", "Import files", the system picker (opening in Download) and
# the test image tapped there by its name; the App's record names the file it wrote; in the guest
# that file's sha256 is the pushed one's, it shows as media_rw's (0660) with the label
# media_rw_data_file, and MediaStore lists it (content query, within 60 s). Then "Export files",
# Download, the export file, the system save dialog's Save into the host's Download: the App's
# record's sha256 and the host file's are the guest file's. The picker and the App's listing are
# never kept (their dumps hold the user's file names); every test file is removed on both sides.
# All checks but netsetting, egress and diag start with 客户机联网 at its default (on) and
# the notice confirmed (net_prefs); egress and diag with it off (diag checks the App's uid
# traffic counter stays unchanged during export, free of guest background probes); netsetting as above.
# Exit codes: 0 pass, 1 failure, 2 usage, 3 preflight.
set -euo pipefail
export LC_CTYPE=C
usage() {
    printf 'usage: bash tools/release-smoke.sh <serial> <label> <check>\n       bash tools/release-smoke.sh --verify <check> <json-file>\n       bash tools/release-smoke.sh --compare <before> <after> <uid>\n       bash tools/release-smoke.sh --selftest\n' >&2
    exit 2
}
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
IMAGE_ID=${APPOS_IMAGE_ID:-aosp34-arm64-r04}
[[ $IMAGE_ID =~ ^[a-z0-9][a-z0-9.-]{0,63}$ && $IMAGE_ID != *..* ]] || {
    printf 'release-smoke: invalid APPOS_IMAGE_ID: %s\n' "$IMAGE_ID" >&2
    exit 2
}
GUEST_ROOT="systems/$IMAGE_ID"
native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}
case "${1:-}" in
    --verify)
        [[ $# == 3 && $2 =~ ^[a-z][a-z0-9_]*$ ]] || usage
        bash tools/py.sh - "$2" "$(native_path "$3")" <<'PY'
import json
import sys

check, path = sys.argv[1:]
def fail(reason):
    print(f"release-smoke: verify: {reason}")

try:
    with open(path, encoding="utf-8") as stream:
        data = json.load(stream)
except (OSError, ValueError) as error:
    fail(f"cannot read JSON: {error}")
    sys.exit(1)
if not isinstance(data, dict):
    fail("top level must be an object")
    sys.exit(1)
errors = []
for key, expected in (("check", check), ("result", "pass"),
                      ("variant", "release-debuggable")):
    if data.get(key) != expected:
        errors.append(f"{key} must equal {expected!r}")
for key in ("flavor_release", "debuggable"):
    if data.get(key) is not True:
        errors.append(f"{key} must be true")
if check in ("boot", "inetgate"):
    value = data.get("sys.boot_completed")
    if type(value) is not int or value != 1:
        errors.append("sys.boot_completed must be integer 1")
    for key in ("boot_ms", "launch_to_boot_ms"):
        value = data.get(key)
        if type(value) is not int or value <= 0:
            errors.append(f"{key} must be a positive integer")
if check == "download":
    if data.get("phase") != "done":
        errors.append("phase must equal 'done'")
    if data.get("digests_ok") is not True:
        errors.append("digests_ok must be true")
    for key in ("guest_seen", "guest_running_at_end"):
        if data.get(key) is not False:
            errors.append(f"{key} must be false (no guest during the download)")
    for key in ("resumed_from", "size"):
        value = data.get(key)
        if type(value) is not int or value < 0:
            errors.append(f"{key} must be a non-negative integer")
    value = data.get("fetched")
    if type(value) is not int or value <= 0:
        errors.append("fetched must be a positive integer (the App's own download)")
    if data.get("http") not in (200, 206):
        errors.append("http must be 200 or 206")
    store = data.get("store_current")
    if not isinstance(store, str) or not store.startswith("store-") or store != data.get("store"):
        errors.append("store_current must name the new store")
if check == "import":
    if data.get("phase") != "done":
        errors.append("phase must equal 'done'")
    if data.get("check_end") != "ok" or data.get("digests_ok") is not True:
        errors.append("check_end must equal 'ok' and digests_ok be true")
    size = data.get("size")
    if type(size) is not int or size <= 0 or data.get("read") != size:
        errors.append("read must equal size (the whole zip, once)")
    if data.get("seekable") is not True:
        errors.append("seekable must be true")
    for key in ("guest_seen", "guest_running_at_end", "zip_in_files"):
        if data.get(key) is not False:
            errors.append(f"{key} must be false")
    if data.get("authority") not in ("com.android.externalstorage.documents",
                                     "com.android.providers.downloads.documents"):
        errors.append("authority must be the system picker's storage or downloads provider")
    store = data.get("store_current")
    if not isinstance(store, str) or not store.startswith("store-") or store != data.get("store"):
        errors.append("store_current must name the new store")
if check == "selfcheck":
    if data.get("verdict") != "PASS":
        errors.append("verdict must equal 'PASS'")
    items = data.get("items")
    keys = ("ABI", "PAGE_SIZE", "HOST_SDK", "KERNEL", "MECHANISM", "DEVICE", "MEMORY", "STORAGE")
    if not isinstance(items, dict):
        errors.append("items must be an object")
        items = {}
    for key in keys:
        row = items.get(key)
        if not isinstance(row, dict) or row.get("tier") != "PASS":
            errors.append(f"items.{key}.tier must equal 'PASS'")
    if data.get("memory") != "GB8":
        errors.append("memory must equal 'GB8' (no memory prompt)")
    if data.get("official") is not True:
        errors.append("official must be true")
    if type(data.get("mechanism_exit")) is not int or data.get("mechanism_exit") != 0:
        errors.append("mechanism_exit must be integer 0")
    value = data.get("mechanism_ms")
    if type(value) is not int or value < 0 or value > 5000:
        errors.append("mechanism_ms must be an integer in 0..5000")
    line = data.get("mechanism_line")
    if not isinstance(line, str) or '"case":"selfcheck"' not in line or '"result":"pass"' not in line:
        errors.append("mechanism_line must be the loader's selfcheck pass line")
    if data.get("ppk") != "off":
        errors.append("ppk must equal 'off'")
if check == "data":
    # The App's records of its three actions and what the script saw around them.
    obs = data.get("observed")
    if not isinstance(obs, dict):
        errors.append("observed must be an object")
        obs = {}
    for name in ("reset", "image", "all"):
        rec = data.get(name)
        if not isinstance(rec, dict):
            errors.append(f"{name} must be the App's data_{name} record")
            continue
        if rec.get("check") != f"data_{name}" or rec.get("action") != name:
            errors.append(f"{name}.check must equal 'data_{name}' and {name}.action {name!r}")
        if rec.get("result") != "pass":
            errors.append(f"{name}.result must equal 'pass'")
        if rec.get("remaining") != []:
            errors.append(f"{name}.remaining must be empty (all the action names is gone)")
        if rec.get("guest_running_at_end") is not False:
            errors.append(f"{name}.guest_running_at_end must be false")
        deleted = rec.get("deleted")
        if not isinstance(deleted, list):
            errors.append(f"{name}.deleted must be a list")
            rec["deleted"] = []
    reset, image, every = (data.get(k) if isinstance(data.get(k), dict) else {} for k in ("reset", "image", "all"))
    if reset.get("guest_was_running") is not True:
        errors.append("reset.guest_was_running must be true (the reset ran over a running guest)")
    if type(reset.get("shutdown_ms")) is not int or reset.get("shutdown_ms") <= 0:
        errors.append("reset.shutdown_ms must be a positive integer")
    image_id = reset.get("image_id") or image.get("image_id") or "aosp34-arm64-r04"
    if not isinstance(image_id, str) or not image_id or ".." in image_id or "/" in image_id:
        errors.append("image_id must be a valid system image id")
        image_id = "aosp34-arm64-r04"
    prefix = f"systems/{image_id}"
    if reset.get("deleted") != [f"{prefix}/rw"]:
        errors.append(f"reset.deleted must be exactly ['{prefix}/rw']")
    before = obs.get("store_before")
    if not isinstance(before, str) or not before.startswith("store-") or reset.get("store_current") != before:
        errors.append("reset.store_current must equal observed.store_before (the store stays)")
    if image.get("guest_was_running") is not False:
        errors.append("image.guest_was_running must be false")
    gone = image.get("deleted") or []
    if f"{prefix}/store.current" not in gone or not any(str(p).startswith(f"{prefix}/store-") for p in gone):
        errors.append(f"image.deleted must name {prefix}/store.current and a {prefix}/store-<n>")
    if f"{prefix}/rw" not in gone or prefix not in gone:
        errors.append(f"image.deleted must remove {prefix}/rw and {prefix}")
    for name, rec in (("image", image), ("all", every)):
        if rec.get("store_current") is not None:
            errors.append(f"{name}.store_current must be null")
    if every.get("prefs_settings") is not False or every.get("prefs_consent") is not False:
        errors.append("all.prefs_settings and all.prefs_consent must be false")
    for key in ("reset_marker_gone", "reset_store_kept", "reset_no_guest", "reset_confirm_shutdown",
                "image_marker_gone", "image_files_gone", "image_page_reached",
                "all_files_gone", "all_welcome_reached"):
        if obs.get(key) is not True:
            errors.append(f"observed.{key} must be true")
    if obs.get("consent_asked_again") is not False:
        errors.append("observed.consent_asked_again must be false (an agreement on record is kept)")
if check == "diag":
    obs = data.get("observed")
    if not isinstance(obs, dict):
        errors.append("observed must be an object")
        obs = {}
    if data.get("route") != "save":
        errors.append("route must equal 'save'")
    if data.get("authority") not in ("com.android.externalstorage.documents",
                                     "com.android.providers.downloads.documents"):
        errors.append("authority must be the system picker's storage or downloads provider")
    entries = data.get("entries")
    if not isinstance(entries, list) or entries[:3] != ["manifest.txt", "device.txt", "systems.txt"] \
            or entries[-1:] != ["tombstones.txt"] or "instance.log" not in entries \
            or "last-run.json" not in entries \
            or not set(entries) <= {"manifest.txt", "device.txt", "systems.txt", "instance.log",
                                    "last-run.json", "selfcheck.json", "tombstones.txt"}:
        errors.append("entries must be manifest.txt, device.txt, systems.txt, instance.log, last-run.json[, selfcheck.json], tombstones.txt")
    if obs.get("zip_entries") != entries:
        errors.append("observed.zip_entries must equal the App's entries (the zip in Download)")
    sha = data.get("sha256")
    if not isinstance(sha, str) or len(sha) != 64 or obs.get("zip_sha256") != sha:
        errors.append("sha256 must be the saved zip's (observed.zip_sha256)")
    if type(data.get("bytes")) is not int or data.get("bytes") <= 0:
        errors.append("bytes must be a positive integer")
    if data.get("diag_dir_entries") != 0:
        errors.append("diag_dir_entries must be 0 (a save keeps nothing in files/diag)")
    for key in ("dialog_listed", "dialog_share", "manifest_ok", "device_ok", "systems_ok", "log_present",
                "last_run_ok", "tombstone_listed", "link_listed_as_link", "no_secret", "no_tombstone_content",
                "net_unchanged"):
        if obs.get(key) is not True:
            errors.append(f"observed.{key} must be true")
    if "selfcheck.json" in (entries or []) and obs.get("selfcheck_ok") is not True:
        errors.append("observed.selfcheck_ok must be true when selfcheck.json is in the zip")
    for key in ("net_before", "net_after"):
        value = obs.get(key)
        if not (isinstance(value, list) and len(value) == 2 and all(type(v) is int and v >= 0 for v in value)):
            errors.append(f"observed.{key} must be two non-negative integers")
if check == "ctl":
    expect = {"local_tcp_5555": "ok", "refused_port": "ECONNREFUSED",
              "bad_proto": "EPROTONOSUPPORT", "unknown_pipe": "ENOENT", "adb_exit": 0,
              "peer_uid_ok": True}
    for key, want in expect.items():
        if data.get(key) != want or type(data.get(key)) is not type(want):
            errors.append(f"{key} must equal {want!r}")
    value = data.get("hello_pid")
    if type(value) is not int or value <= 0:
        errors.append("hello_pid must be a positive integer")
    name = data.get("ctl_name")
    if not (isinstance(name, str) and name.startswith("com.jacksonlin.labs.appos.ctl.")):
        errors.append("ctl_name must start with 'com.jacksonlin.labs.appos.ctl.'")
    ident = data.get("adb_id")
    if not (isinstance(ident, str) and "uid=2000(shell)" in ident):
        errors.append("adb_id must hold 'uid=2000(shell)' (the guest adbd's shell)")
if check == "clipboard":
    obs = data.get("observed")
    if not isinstance(obs, dict):
        errors.append("observed must be an object")
        obs = {}
    for key in ("default_on_both", "privacy_texts", "tool_host", "tool_guest", "both_g2h", "both_h2g",
                "no_loop", "h2g_off_g2h", "h2g_off_h2g", "g2h_off_g2h", "g2h_off_h2g", "both_off_closed",
                "reopened", "again_g2h", "again_h2g"):
        if obs.get(key) is not True:
            errors.append(f"observed.{key} must be true")
    for key, want in (("both_g2h_arrived", "1"), ("both_h2g_arrived", "1"), ("h2g_off_g2h_arrived", "1"),
                      ("h2g_off_h2g_arrived", "0"), ("g2h_off_g2h_arrived", "0"), ("g2h_off_h2g_arrived", "1")):
        if obs.get(key) != want:
            errors.append(f"observed.{key} must be {want!r}")
if check == "background":
    obs = data.get("observed")
    if not isinstance(obs, dict):
        errors.append("observed must be an object")
        obs = {}
    for key in ("default_on", "text_on", "text_off", "heartbeat", "on_fgs", "on_back", "on_wakeup",
                "off_fgs_gone", "off_back", "off_wakeup"):
        if obs.get(key) is not True:
            errors.append(f"observed.{key} must be true")
    def num(key):
        value = obs.get(key)
        if type(value) is not int:
            errors.append(f"observed.{key} must be an integer")
            return None
        return value
    for mode in ("on", "off"):
        window, ticks, answer = num(f"{mode}_window_s"), num(f"{mode}_ticks"), num(f"{mode}_answer_s")
        if window is not None and window < 540:
            errors.append(f"observed.{mode}_window_s must be 540 or more (600 s behind two apps)")
        if answer is not None and not 0 <= answer <= 10:
            errors.append(f"observed.{mode}_answer_s must be 0..10 (the guest answers within 10 s)")
    gap, ticks, window = num("on_max_gap"), num("on_ticks"), num("on_window_s")
    if gap is not None and gap > 3:
        errors.append("observed.on_max_gap must be 3 or less (no heartbeat gap over 3 s)")
    if ticks is not None and window and ticks < 0.75 * window:
        errors.append("observed.on_ticks must cover 75% of the window (the heartbeat ran)")
    gap = num("off_max_gap")
    if gap is not None and gap < 60:
        errors.append("observed.off_max_gap must be 60 or more (the host paused the guest)")
    # CR M6-12-1: in place of "as many processes after as before" (the guest's own app processes
    # come and go in 10 minutes, "on" included): nothing but those lost, and no host kill.
    for mode in ("on", "off"):
        lost, kills, zygotes = num(f"{mode}_lost_core"), num(f"{mode}_host_kills"), num(f"{mode}_zygotes")
        if lost is not None and lost != 0:
            errors.append(f"observed.{mode}_lost_core must be 0 (a guest process other than an app's is gone: "
                          f"{obs.get(f'{mode}_lost_core_names')})")
        if kills is not None and kills != 0:
            errors.append(f"observed.{mode}_host_kills must be 0 (the host killed a process of the App's)")
        if zygotes is not None and zygotes <= 0:
            errors.append(f"observed.{mode}_zygotes must be positive (the guest's zygote was seen)")
        seen = num(f"{mode}_core_seen")
        if seen is not None and seen < 20:
            errors.append(f"observed.{mode}_core_seen must be 20 or more (the guest's core processes were seen)")
if check == "devmode":
    obs = data.get("observed")
    if not isinstance(obs, dict):
        errors.append("observed must be an object")
        obs = {}
    for key in ("default_off", "switch_enabled", "dialog_risk", "dialog_buttons_alike", "cancel_kept_off",
                "listen_loopback_only", "listen_app_uid", "adb_connected", "guest_not_host",
                "off_ui", "port_gone_after_off", "existing_dropped", "reconnect_refused",
                "banner_seen", "notification_ok", "shutdown_port_gone", "not_kept"):
        if obs.get(key) is not True:
            errors.append(f"observed.{key} must be true")
    for key in ("port", "port2"):
        value = obs.get(key)
        if type(value) is not int or not 0 < value < 65536:
            errors.append(f"observed.{key} must be a port number")
    for key, want in (("guest_id", "uid=2000(shell)"), ("root_id", "uid=0(root)")):
        value = obs.get(key)
        if not (isinstance(value, str) and want in value):
            errors.append(f"observed.{key} must hold {want!r}")
if check == "install":
    obs = data.get("observed")
    if not isinstance(obs, dict):
        errors.append("observed must be an object")
        obs = {}
    for key in ("hello_installed", "hello_one_path", "hello_opened", "hello_back_to_display",
                "split_installed", "split_three_paths", "split_opened", "noarm64_refused",
                "noarm64_page_says_why", "stages_cleaned"):
        if obs.get(key) is not True:
            errors.append(f"observed.{key} must be true")
    for key, want in (("hello_step", "install"), ("split_step", "install-commit"),
                      ("noarm64_problem", "NO_ARM64")):
        if obs.get(key) != want:
            errors.append(f"observed.{key} must equal {want!r}")
if check == "agent":
    first, second = data.get("first"), data.get("second")
    code = data.get("version_code")
    if type(code) is not int or code <= 0:
        errors.append("version_code must be a positive integer")
        code = -10
    if not isinstance(first, dict) or not isinstance(second, dict):
        errors.append("first and second must be objects")
        first, second = first or {}, second or {}
    for name, rec, action, before, version in (("first", first, "install", -1, code),
                                               ("second", second, "upgrade", code, code + 1)):
        for key, want in (("install", "pass"), ("action", action), ("installed_before", before),
                          ("bundled", version), ("hello_version", version), ("started", True),
                          ("registered", True), ("bad", 0), ("guest_private_dns_mode", "off")):
            if rec.get(key) != want or type(rec.get(key)) is not type(want):
                errors.append(f"{name}.{key} must equal {want!r}")
        if not (isinstance(rec.get("default_network"), str) and rec["default_network"].isdigit()):
            errors.append(f"{name}.default_network must be the agent's netId")
        if type(rec.get("links")) is not int or rec.get("links") < 1:
            errors.append(f"{name}.links must be at least 1")
    for key in ("guest_probe_http", "guest_probe_https"):
        if first.get(key) not in ("null", ""):
            errors.append(f"first.{key} must be the image's default (null)")
if check == "sockopt":
    obs = data.get("observed")
    if not isinstance(obs, dict):
        errors.append("observed must be an object")
        obs = {}
    for key, want in (("so_domain", 2), ("so_protocol", 6), ("connect", 0), ("peername", "127.0.0.1:5555"),
                      ("nodelay", 1), ("cnxn_reply", "CNXN"), ("banner_device", 1), ("held_s", 5),
                      ("open_okay", 1), ("shell_echo", 1), ("done", 1)):
        if obs.get(key) != want or type(obs.get(key)) is not type(want):
            errors.append(f"observed.{key} must equal {want!r}")
    if not str(obs.get("sockname", "")).startswith("127.0.0.1:"):
        errors.append("observed.sockname must be 127.0.0.1:<port>")
    mark = obs.get("so_mark")
    if type(mark) is not int or mark == 0:
        errors.append("observed.so_mark must be the non-zero mark netd set")
    elif obs.get("so_mark_after") != mark:
        errors.append("observed.so_mark_after must equal observed.so_mark")
if check in ("security", "egress", "netsetting"):
    # M6-13: every judgement compose made is true, and none is missing.
    need = ["boot", "ctl_builtin_adb", "guest_cnxn_localhost_5555", "host_nc_refused_on", "host_nc_refused_off",
            "devmode_port_gone", "host_as_before_off", "hello_net_ran", "lan_reachable"]
    if check == "security":
        need += ["host_as_before_on", "lan_scan_before", "lan_scan_on_nothing_new", "lan_scan_off_nothing_new",
                 "udp_relay_port_seen", "udp_peer_echo_received", "udp_probe_not_received", "mdns_silent",
                 "gate_open_by_setting"]
    elif check == "egress":
        need += ["egress_tcp_connect", "egress_tcp6_mapped_connect", "egress_udp_sendto", "egress_udp_connect",
                 "egress_icmp", "peer_log_read", "peer_marker_seen", "peer_nothing_from_phone",
                 "gate_shut_by_setting", "dns_tcp_connect", "dns_udp_sendto", "dns_udp_connect"]
    else:
        # M7-06: netsetting's own judgements (netsetting_compose).
        need = ["notice_first", "notice_before_boot", "notice_names_vpn", "gate_on1_open", "hello_on1_four",
                "switch_off", "gate_off_shut", "notice_not_again_off", "external_unreachable_off",
                "lan_unreachable_off", "dns_unreachable_off", "hello_off_no_dns", "hello_off_no_tcp",
                "switch_on", "gate_on2_open", "notice_not_again_on2", "hello_on2_four", "targets_reachable"]
    if data.get("control"):
        errors.append("the P0 discrimination control: this run must fail")
    checks = data.get("checks")
    if not isinstance(checks, dict):
        errors.append("checks must be an object")
        checks = {}
    for key in need:
        if checks.get(key) is not True:
            errors.append(f"checks.{key} must be true")
if check == "files":
    # M7-08: files_compose's judgements, every one true.
    need = ["boot", "import_record_pass", "import_name", "guest_sha256", "guest_owner", "guest_label",
            "mediastore_listed", "export_record_pass", "export_record_sha256", "host_sha256"]
    checks = data.get("checks")
    if not isinstance(checks, dict):
        errors.append("checks must be an object")
        checks = {}
    for key in need:
        if checks.get(key) is not True:
            errors.append(f"checks.{key} must be true")
if check == "inetgate":
    # The App's own answer: with INTERNET it has inet sockets, so the guest's EACCES and
    # an unchanged host are the gate's doing, not a permission the App lacks.
    for key in ("host_inet", "host_inet6"):
        if data.get(key) != "ok":
            errors.append(f"{key} must equal 'ok' (the App holds INTERNET)")
for error in errors:
    fail(error)
if errors:
    sys.exit(1)
print(f"release-smoke: verify OK {check}")
PY
        exit $? ;;
    --compare)
        # Snapshots are what snapshot() below writes: "== <source>" headers, then that
        # source's lines (netstat -ltn, netstat -lun, /proc/net/<proto>).
        [[ $# == 4 && $4 =~ ^[0-9]+$ ]] || usage
        bash tools/py.sh - "$(native_path "$2")" "$(native_path "$3")" "$4" <<'PY'
import sys

before_path, after_path, uid = sys.argv[1], sys.argv[2], sys.argv[3]

def sections(path):
    out, name = {}, None
    with open(path, encoding="utf-8", errors="replace") as stream:
        for raw in stream:
            line = raw.rstrip("\r\n")
            if line.startswith("== "):
                name = line[3:].strip()
                out[name] = []
            elif name is not None and line.strip():
                out[name].append(line)
    return out

def listeners(rows):
    """netstat rows as proto, local, foreign, state: the queue counters move by themselves.
    Servers only: TCP in LISTEN, UDP not connected. Some toybox builds (Pixel 5, A14) list
    every TCP state under -l, and a connected UDP socket is a client; any socket the App's
    uid holds, in any state, is the /proc/net check's."""
    out = []
    for row in rows:
        f = row.split()
        if not f or f[0] not in ("tcp", "tcp6", "udp", "udp6"):
            continue
        if len(f) < 5:
            out.append(("?", row))
            continue
        state = f[5] if len(f) > 5 else ""
        if f[0].startswith("udp") and state == "ESTABLISHED":
            continue
        if f[0].startswith("tcp") and state != "LISTEN":
            continue
        out.append((f[0], f[3], f[4], state))
    return sorted(out)

def owned(rows):
    """/proc/net/<proto> entries whose uid column (8th) is the App's: any state."""
    out = []
    for row in rows:
        f = row.split()
        if len(f) > 7 and f[0].endswith(":") and f[7] == uid:
            out.append(row.strip())
    return out

before, after = sections(before_path), sections(after_path)
errors = []
for name in ("netstat -ltn", "netstat -lun"):
    if name not in before or name not in after:
        errors.append(f"missing section {name!r}")
        continue
    b, a = listeners(before[name]), listeners(after[name])
    for row in sorted(set(a) - set(b)):
        errors.append(f"{name}: new after boot: {' '.join(row)}")
    for row in sorted(set(b) - set(a)):
        errors.append(f"{name}: gone after boot: {' '.join(row)}")
procs = [n for n in after if n.startswith("/proc/net/")]
if not procs:
    errors.append("no /proc/net section after boot")
for name in procs:
    for row in owned(after[name]):
        errors.append(f"{name}: socket of uid {uid}: {row}")
for error in errors:
    print(f"release-smoke: compare: {error}")
if errors:
    sys.exit(1)
print("release-smoke: compare OK (host listeners unchanged, none of uid " + uid + ")")
PY
        exit $? ;;
    --selftest)
        [[ $# == 1 ]] || usage
        mkdir -p loader/out
        TMP=$(mktemp -d "$ROOT/loader/out/release-smoke-selftest.XXXXXX")
        trap 'rm -rf -- "$TMP"' EXIT
        bash tools/py.sh - "$(native_path "$TMP")" <<'PY'
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
good = {"check": "boot", "result": "pass", "sys.boot_completed": 1,
        "boot_ms": 21000, "launch_to_boot_ms": 23000, "guest_uptime_ms": 20500,
        "variant": "release-debuggable", "flavor_release": True,
        "debuggable": True, "sdk": 34, "device": "redfin", "pid": 1234}
(out / "good.json").write_text(json.dumps(good), encoding="utf-8")
changes = [("result", "fail"), ("sys.boot_completed", 0),
           ("flavor_release", False), ("variant", "release"),
           ("debuggable", False), ("boot_ms", None), ("boot_ms", 0),
           ("check", "other")]
for index, (key, value) in enumerate(changes, 1):
    bad = good.copy()
    if value is None:
        del bad[key]
    else:
        bad[key] = value
    (out / f"bad-{index}.json").write_text(json.dumps(bad), encoding="utf-8")
(out / "bad-9.json").write_text("not JSON", encoding="utf-8")
(out / "bad-10.json").write_text("", encoding="utf-8")
ctl = dict(good, check="ctl", ctl_name="com.jacksonlin.labs.appos.ctl.5f0c2a9e1b", hello_pid=8123,
           peer_uid_ok=True, local_tcp_5555="ok", adb_id="uid=2000(shell) gid=2000(shell)",
           adb_exit=0, refused_port="ECONNREFUSED", bad_proto="EPROTONOSUPPORT",
           unknown_pipe="ENOENT")
(out / "ctl-good.json").write_text(json.dumps(ctl), encoding="utf-8")
for index, (key, value) in enumerate([("local_tcp_5555", "ECONNREFUSED"), ("adb_exit", 1),
        ("adb_id", "uid=0(root)"), ("hello_pid", 0), ("peer_uid_ok", False),
        ("refused_port", "ok"), ("unknown_pipe", None), ("ctl_name", "com.jacksonlin.labs.appos.gfx"),
        ("result", "fail"), ("bad_proto", "EINVAL")], 1):
    bad = dict(ctl)
    if value is None:
        del bad[key]
    else:
        bad[key] = value
    (out / f"ctl-bad-{index}.json").write_text(json.dumps(bad), encoding="utf-8")
dev_obs = {k: True for k in ("default_off", "switch_enabled", "dialog_risk", "dialog_buttons_alike",
           "cancel_kept_off", "listen_loopback_only", "listen_app_uid", "adb_connected", "guest_not_host",
           "off_ui", "port_gone_after_off", "existing_dropped", "reconnect_refused", "banner_seen",
           "notification_ok", "shutdown_port_gone", "not_kept")}
dev_obs.update(port=40123, port2=40125, guest_id="uid=2000(shell) gid=2000(shell)",
               root_id="uid=0(root) gid=0(root)")
dev = dict(good, check="devmode", observed=dev_obs)
(out / "devmode-good.json").write_text(json.dumps(dev), encoding="utf-8")
for index, (key, value) in enumerate([("default_off", False), ("dialog_risk", None),
        ("listen_loopback_only", False), ("root_id", "uid=2000(shell)"), ("port", 0),
        ("reconnect_refused", False), ("guest_not_host", False), ("port_gone_after_off", None)], 1):
    bad_obs = dict(dev_obs)
    if value is None:
        del bad_obs[key]
    else:
        bad_obs[key] = value
    (out / f"devmode-bad-{index}.json").write_text(json.dumps(dict(dev, observed=bad_obs)), encoding="utf-8")
(out / "devmode-bad-9.json").write_text(json.dumps(dict(dev, result="fail")), encoding="utf-8")
clip_obs = {k: True for k in ("default_on_both", "privacy_texts", "tool_host", "tool_guest", "both_g2h",
            "both_h2g", "no_loop", "h2g_off_g2h", "h2g_off_h2g", "g2h_off_g2h", "g2h_off_h2g",
            "both_off_closed", "reopened", "again_g2h", "again_h2g")}
clip_obs.update(both_g2h_arrived="1", both_h2g_arrived="1", h2g_off_g2h_arrived="1", h2g_off_h2g_arrived="0",
                g2h_off_g2h_arrived="0", g2h_off_h2g_arrived="1", again_g2h_arrived="1", again_h2g_arrived="1",
                lines_settled="12 9", lines_later="12 9", guest_id="uid=2000(shell) gid=2000(shell)")
clip = dict(good, check="clipboard", observed=clip_obs)
(out / "clipboard-good.json").write_text(json.dumps(clip), encoding="utf-8")
for index, (key, value) in enumerate([("default_on_both", False), ("privacy_texts", None), ("no_loop", False),
        ("h2g_off_h2g_arrived", "1"), ("g2h_off_g2h_arrived", "1"), ("both_h2g", False),
        ("reopened", None)], 1):
    bad_obs = dict(clip_obs)
    if value is None:
        del bad_obs[key]
    else:
        bad_obs[key] = value
    (out / f"clipboard-bad-{index}.json").write_text(json.dumps(dict(clip, observed=bad_obs)), encoding="utf-8")
(out / "clipboard-bad-8.json").write_text(json.dumps(dict(clip, result="fail")), encoding="utf-8")
bg_obs = {k: True for k in ("default_on", "text_on", "text_off", "heartbeat", "on_fgs", "on_back", "on_wakeup",
          "off_fgs_gone", "off_back", "off_wakeup")}
bg_obs.update(on_window_s=611, on_ticks=590, on_max_gap=2, on_gaps_over_3=0, on_answer_s=1, on_procs_before=104,
              on_procs_after=105, off_window_s=612, off_ticks=14, off_max_gap=588, off_gaps_over_3=1,
              off_answer_s=2, off_procs_before=105, off_procs_after=101, on_lost=10, on_lost_core=0,
              on_host_kills=0, on_zygotes=1, off_lost=4, off_lost_core=0, off_host_kills=0, off_zygotes=1,
              on_lost_core_names="-", off_lost_core_names="-", off_lost_other_names="com.android.music,sleep",
              on_core_seen=68, off_core_seen=68)
bgj = dict(good, check="background", observed=bg_obs)
(out / "background-good.json").write_text(json.dumps(bgj), encoding="utf-8")
for index, (key, value) in enumerate([("on_max_gap", 4), ("off_max_gap", 59), ("off_answer_s", 11),
        ("off_answer_s", -1), ("off_lost_core", 1), ("on_fgs", False), ("off_fgs_gone", None),
        ("text_off", False), ("on_window_s", 120), ("on_ticks", 100), ("off_wakeup", False),
        ("on_max_gap", "2")], 1):
    bad_obs = dict(bg_obs)
    if value is None:
        del bad_obs[key]
    else:
        bad_obs[key] = value
    (out / f"background-bad-{index}.json").write_text(json.dumps(dict(bgj, observed=bad_obs)), encoding="utf-8")
(out / "background-bad-13.json").write_text(json.dumps(dict(bgj, result="fail")), encoding="utf-8")
for index, (key, value) in enumerate([("off_host_kills", 1), ("on_lost_core", 2), ("off_zygotes", 0),
                                      ("on_host_kills", None), ("off_core_seen", 3)], 14):
    bad_obs = dict(bg_obs)
    if value is None:
        del bad_obs[key]
    else:
        bad_obs[key] = value
    (out / f"background-bad-{index}.json").write_text(json.dumps(dict(bgj, observed=bad_obs)), encoding="utf-8")
ins_obs = {k: True for k in ("hello_installed", "hello_one_path", "hello_opened", "hello_back_to_display",
           "split_installed", "split_three_paths", "split_opened", "noarm64_refused",
           "noarm64_page_says_why", "stages_cleaned")}
ins_obs.update(hello_step="install", split_step="install-commit", noarm64_problem="NO_ARM64")
ins = dict(good, check="install", observed=ins_obs)
(out / "install-good.json").write_text(json.dumps(ins), encoding="utf-8")
for index, (key, value) in enumerate([("hello_installed", False), ("split_three_paths", None),
        ("split_step", "install"), ("noarm64_problem", "MIN_SDK"), ("stages_cleaned", False),
        ("hello_opened", False), ("noarm64_page_says_why", None)], 1):
    bad_obs = dict(ins_obs)
    if value is None:
        del bad_obs[key]
    else:
        bad_obs[key] = value
    (out / f"install-bad-{index}.json").write_text(json.dumps(dict(ins, observed=bad_obs)), encoding="utf-8")
(out / "install-bad-8.json").write_text(json.dumps(dict(ins, result="fail")), encoding="utf-8")
so_obs = dict(harness_id="uid=2000(shell) gid=2000(shell)", so_domain=2, so_protocol=6, connect=0, so_mark=786432,
              sockname="127.0.0.1:40123", peername="127.0.0.1:5555", nodelay_set=0, nodelay=1, cnxn_reply="CNXN",
              banner_device=1, held_s=5, so_mark_after=786432, open_okay=1, shell_echo=1, done=1)
soj = dict(good, check="sockopt", observed=so_obs)
(out / "sockopt-good.json").write_text(json.dumps(soj), encoding="utf-8")
for index, (key, value) in enumerate([("so_domain", 1), ("connect", -1), ("so_mark", 0), ("so_mark_after", 0),
        ("peername", "127.0.0.1:5556"), ("cnxn_reply", "other"), ("shell_echo", 0), ("sockname", "10.0.2.15:1"),
        ("held_s", None), ("so_protocol", "6")], 1):
    bad_obs = dict(so_obs)
    if value is None:
        del bad_obs[key]
    else:
        bad_obs[key] = value
    (out / f"sockopt-bad-{index}.json").write_text(json.dumps(dict(soj, observed=bad_obs)), encoding="utf-8")
(out / "sockopt-bad-11.json").write_text(json.dumps(dict(soj, result="fail")), encoding="utf-8")
gate = dict(good, check="inetgate", host_inet="ok", host_inet6="ok")
(out / "gate-good.json").write_text(json.dumps(gate), encoding="utf-8")
for index, (key, value) in enumerate([("host_inet", "EACCES"), ("host_inet6", None),
                                      ("sys.boot_completed", 0), ("check", "boot")], 1):
    bad = gate.copy()
    if value is None:
        del bad[key]
    else:
        bad[key] = value
    (out / f"gate-bad-{index}.json").write_text(json.dumps(bad), encoding="utf-8")
down = dict(good, check="download", phase="done", digests_ok=True, guest_seen=False,
            guest_running_at_end=False, resumed_from=671088640, size=705115396,
            fetched=34026756, http=206, store="store-2", store_current="store-2")
for key in ("sys.boot_completed", "boot_ms", "launch_to_boot_ms", "guest_uptime_ms"):
    del down[key]
(out / "down-good.json").write_text(json.dumps(down), encoding="utf-8")
for index, (key, value) in enumerate([("phase", "failed"), ("digests_ok", False), ("guest_seen", True),
                                      ("guest_running_at_end", True), ("fetched", 0), ("http", 416),
                                      ("store_current", None), ("store", "store-3"), ("resumed_from", -1)], 1):
    bad = down.copy()
    if value is None:
        del bad[key]
    else:
        bad[key] = value
    (out / f"down-bad-{index}.json").write_text(json.dumps(bad), encoding="utf-8")
imp = dict(good, check="import", phase="done", check_end="ok", digests_ok=True,
           authority="com.android.externalstorage.documents", size=705115396, declared_size=705115396,
           read=705115396, seekable=True, store="store-2", store_current="store-2",
           zip_in_files=False, guest_seen=False, guest_running_at_end=False)
for key in ("sys.boot_completed", "boot_ms", "launch_to_boot_ms", "guest_uptime_ms"):
    del imp[key]
(out / "imp-good.json").write_text(json.dumps(imp), encoding="utf-8")
for index, (key, value) in enumerate([("phase", "mismatch"), ("check_end", "sha256"), ("read", 705115395),
                                      ("seekable", False), ("guest_seen", True),
                                      ("zip_in_files", True), ("authority", "dev.appos.evil"),
                                      ("store_current", None), ("store", "store-3")], 1):
    bad = imp.copy()
    if value is None:
        del bad[key]
    else:
        bad[key] = value
    (out / f"imp-bad-{index}.json").write_text(json.dumps(bad), encoding="utf-8")
rows = {k: {"tier": "PASS", "value": "1", "reason": "ok"} for k in
        ("ABI", "PAGE_SIZE", "HOST_SDK", "KERNEL", "MECHANISM", "DEVICE", "MEMORY", "STORAGE")}
sc = dict(good, check="selfcheck", verdict="PASS", items=rows, memory="GB8", official=True,
          mechanism_exit=0, mechanism_ms=12, ppk="off",
          mechanism_line='{"check":"M5-12","case":"selfcheck","result":"pass","detail":{}}')
for key in ("sys.boot_completed", "boot_ms", "launch_to_boot_ms", "guest_uptime_ms"):
    del sc[key]
(out / "sc-good.json").write_text(json.dumps(sc), encoding="utf-8")
memtry = dict(rows, MEMORY={"tier": "TRY", "value": "6800000000", "reason": "memory_untested"})
nomech = {k: v for k, v in rows.items() if k != "MECHANISM"}
for index, (key, value) in enumerate([("verdict", "TRY"), ("memory", "GB6"), ("items", memtry),
                                      ("items", nomech), ("official", False), ("mechanism_exit", 4),
                                      ("mechanism_ms", 9000), ("mechanism_line", '{"case":"boot","result":"pass"}'),
                                      ("ppk", "on"), ("result", "fail"), ("mechanism_exit", False)], 1):
    bad = sc.copy()
    bad[key] = value
    (out / f"sc-bad-{index}.json").write_text(json.dumps(bad), encoding="utf-8")
base = {k: good[k] for k in ("result", "variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
def rec(name, **kw):
    return dict(base, check=f"data_{name}", action=name, remaining=[], guest_running_at_end=False, **kw)
dgood = dict(base, check="data",
             reset=rec("reset", image_id="aosp34-arm64-r04", guest_was_running=True, shutdown_ms=4100,
                       deleted=["systems/aosp34-arm64-r04/rw"], store_current="store-1"),
             image=rec("image", image_id="aosp34-arm64-r04", guest_was_running=False, shutdown_ms=-1, store_current=None,
                       deleted=["systems/aosp34-arm64-r04/store.current", "systems/aosp34-arm64-r04/store-1",
                                "systems/aosp34-arm64-r04/rw", "systems/aosp34-arm64-r04"]),
             all=rec("all", image_id="aosp34-arm64-r04", guest_was_running=False, shutdown_ms=-1, store_current=None,
                     prefs_settings=False, prefs_consent=False,
                     deleted=["systems/aosp34-arm64-r04/rw", "systems", "selfcheck.json", "instance.log"]),
             observed={"store_before": "store-1", "reset_marker_gone": True, "reset_store_kept": True,
                       "reset_no_guest": True, "reset_confirm_shutdown": True, "image_marker_gone": True,
                       "image_files_gone": True, "image_page_reached": True, "all_files_gone": True,
                       "all_welcome_reached": True, "consent_asked_again": False})
(out / "data-good.json").write_text(json.dumps(dgood), encoding="utf-8")
def dbad(path, value):
    bad = json.loads(json.dumps(dgood))
    node = bad
    for key in path[:-1]:
        node = node[key]
    if value is None:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return bad
for index, (path, value) in enumerate([(("reset", "result"), "fail"), (("reset", "guest_was_running"), False),
                                       (("reset", "deleted"), ["systems/aosp34-arm64-r04/rw", "systems/aosp34-arm64-r04/store-1"]),
                                       (("reset", "deleted"), ["guest/rw"]),
                                       (("reset", "store_current"), None), (("image", "remaining"), ["systems/aosp34-arm64-r04/store-1"]),
                                       (("image", "deleted"), ["image"]),
                                       (("image", "deleted"), ["systems/aosp34-arm64-r04/store.current", "systems/aosp34-arm64-r04/store-1"]),
                                       (("image", "store_current"), "store-1"),
                                       (("all", "prefs_consent"), True), (("all",), None),
                                       (("observed", "image_marker_gone"), False),
                                       (("observed", "image_page_reached"), False),
                                       (("observed", "consent_asked_again"), True),
                                       (("observed", "all_files_gone"), None), (("check",), "boot")], 1):
    (out / f"data-bad-{index}.json").write_text(json.dumps(dbad(path, value)), encoding="utf-8")
diag = dict(base, check="diag", route="save", authority="com.android.externalstorage.documents",
            name="appos-diag-20261112-201500.zip", bytes=81234, sha256="ab" * 32, diag_dir_entries=0,
            entries=["manifest.txt", "device.txt", "systems.txt", "instance.log", "last-run.json", "selfcheck.json", "tombstones.txt"],
            observed={"zip_entries": ["manifest.txt", "device.txt", "systems.txt", "instance.log", "last-run.json", "selfcheck.json", "tombstones.txt"],
                      "zip_sha256": "ab" * 32, "dialog_listed": True, "dialog_share": True, "manifest_ok": True,
                      "device_ok": True, "systems_ok": True, "log_present": True, "last_run_ok": True,
                      "selfcheck_ok": True, "tombstone_listed": True,
                      "link_listed_as_link": True, "no_secret": True, "no_tombstone_content": True,
                      "net_before": [20788706, 461701], "net_after": [20788706, 461701], "net_unchanged": True})
(out / "diag-good.json").write_text(json.dumps(diag), encoding="utf-8")
for index, (path, value) in enumerate([(("route",), "share"), (("authority",), "com.jacksonlin.labs.appos.diag"),
                                       (("entries",), ["manifest.txt", "device.txt", "instance.log", "tombstones.txt"]),
                                       (("entries",), ["manifest.txt", "device.txt", "systems.txt", "tombstones.txt"]),
                                       (("entries",), ["manifest.txt", "device.txt", "systems.txt", "instance.log", "tombstones.txt"]),
                                       (("entries",), ["manifest.txt", "device.txt", "systems.txt", "instance.log", "last-run.json", "secret", "tombstones.txt"]),
                                       (("observed", "zip_sha256"), "cd" * 32), (("diag_dir_entries",), 1),
                                       (("observed", "systems_ok"), False),
                                       (("observed", "last_run_ok"), False),
                                       (("observed", "no_secret"), False), (("observed", "link_listed_as_link"), False),
                                       (("observed", "net_unchanged"), False), (("observed", "net_after"), [-1, -1]),
                                       (("observed", "selfcheck_ok"), False), (("observed", "dialog_listed"), None),
                                       (("result",), "fail"), (("check",), "data")], 1):
    bad = json.loads(json.dumps(diag))
    node = bad
    for key in path[:-1]:
        node = node[key]
    if value is None:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    (out / f"diag-bad-{index}.json").write_text(json.dumps(bad), encoding="utf-8")
head = "Proto Recv-Q Send-Q Local Address           Foreign Address         State"
tcp = ["tcp6       0      0 [::]:6270               [::]:*                  LISTEN"]
udp = ["udp        0      0 0.0.0.0:53822           0.0.0.0:*",
       "udp     4352      0 192.168.31.214:68       192.168.31.1:67         ESTABLISHED"]
proc = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        "   0: 00000000:187E 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10321        0 5429718 1"]
def snap(name, tcp_rows, udp_rows, proc_rows):
    text = ["== netstat -ltn", head] + tcp_rows + ["== netstat -lun", head] + udp_rows
    text += ["== /proc/net/tcp"] + proc_rows
    (out / name).write_text("\n".join(text) + "\n", encoding="utf-8")
snap("before.txt", tcp, udp, proc)
# Queue counters and connected UDP move by themselves: still the same.
snap("after-good.txt", tcp + ["tcp        0      0 10.0.0.5:48642          1.12.12.12:853          TIME_WAIT"],
     ["udp      512      0 0.0.0.0:53822           0.0.0.0:*"], proc)
listen = "tcp6       0      0 [::]:5555               [::]:*                  LISTEN"
snap("after-bad-1.txt", tcp + [listen], udp, proc)
snap("after-bad-2.txt", [], udp, proc)
snap("after-bad-3.txt", tcp, udp + ["udp6       0      0 [::]:5353               [::]:*"], proc)
owned = "   1: 00000000:15B3 00000000:0000 06 00000000:00000000 00:00000000 00000000 10336        0 0 1"
snap("after-bad-4.txt", tcp, udp, proc + [owned])
(out / "after-bad-5.txt").write_text("== netstat -ltn\n" + head + "\n", encoding="utf-8")
PY
        if ! bash tools/release-smoke.sh --verify boot "$TMP/good.json"; then
            printf 'release-smoke: selftest rejected valid boot JSON\n' >&2
            exit 1
        fi
        REJECTED=0
        for BAD in "$TMP"/bad-*.json; do
            if bash tools/release-smoke.sh --verify boot "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify ctl "$TMP/ctl-good.json"; then
            printf 'release-smoke: selftest rejected valid ctl JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/ctl-bad-*.json; do
            if bash tools/release-smoke.sh --verify ctl "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify devmode "$TMP/devmode-good.json"; then
            printf 'release-smoke: selftest rejected valid devmode JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/devmode-bad-*.json; do
            if bash tools/release-smoke.sh --verify devmode "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify clipboard "$TMP/clipboard-good.json"; then
            printf 'release-smoke: selftest rejected valid clipboard JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/clipboard-bad-*.json; do
            if bash tools/release-smoke.sh --verify clipboard "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify background "$TMP/background-good.json"; then
            printf 'release-smoke: selftest rejected valid background JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/background-bad-*.json; do
            if bash tools/release-smoke.sh --verify background "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify install "$TMP/install-good.json"; then
            printf 'release-smoke: selftest rejected valid install JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/install-bad-*.json; do
            if bash tools/release-smoke.sh --verify install "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify sockopt "$TMP/sockopt-good.json"; then
            printf 'release-smoke: selftest rejected valid sockopt JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/sockopt-bad-*.json; do
            if bash tools/release-smoke.sh --verify sockopt "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify inetgate "$TMP/gate-good.json"; then
            printf 'release-smoke: selftest rejected valid inetgate JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/gate-bad-*.json; do
            if bash tools/release-smoke.sh --verify inetgate "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify download "$TMP/down-good.json"; then
            printf 'release-smoke: selftest rejected valid download JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/down-bad-*.json; do
            if bash tools/release-smoke.sh --verify download "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify import "$TMP/imp-good.json"; then
            printf 'release-smoke: selftest rejected valid import JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/imp-bad-*.json; do
            if bash tools/release-smoke.sh --verify import "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify selfcheck "$TMP/sc-good.json"; then
            printf 'release-smoke: selftest rejected valid selfcheck JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/sc-bad-*.json; do
            if bash tools/release-smoke.sh --verify selfcheck "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify data "$TMP/data-good.json"; then
            printf 'release-smoke: selftest rejected valid data JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/data-bad-*.json; do
            if bash tools/release-smoke.sh --verify data "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --verify diag "$TMP/diag-good.json"; then
            printf 'release-smoke: selftest rejected valid diag JSON\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/diag-bad-*.json; do
            if bash tools/release-smoke.sh --verify diag "$BAD"; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        if ! bash tools/release-smoke.sh --compare "$TMP/before.txt" "$TMP/after-good.txt" 10336; then
            printf 'release-smoke: selftest rejected an unchanged host\n' >&2
            exit 1
        fi
        for BAD in "$TMP"/after-bad-*.txt; do
            if bash tools/release-smoke.sh --compare "$TMP/before.txt" "$BAD" 10336; then
                printf 'release-smoke: selftest unexpectedly accepted %s\n' "${BAD##*/}" >&2
                exit 1
            fi
            REJECTED=$((REJECTED+1))
        done
        printf 'release-smoke: selftest OK (%s rejected)\n' "$REJECTED"
        exit 0 ;;
esac
[[ $# == 3 ]] || usage
SERIAL=$1
LABEL=$2
CHECK=$3
[[ $SERIAL =~ ^[a-zA-Z0-9][a-zA-Z0-9._:-]*$ &&
   $LABEL =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ &&
   $CHECK =~ ^[a-z][a-z0-9_]*$ ]] || usage
bash tools/py.sh -c 'import json,sys; ids={e["id"] for e in json.load(open(sys.argv[1],encoding="utf-8"))}; sys.exit(0 if sys.argv[2] in ids else f"release-smoke: unknown APPOS_IMAGE_ID in images.json: {sys.argv[2]}")' \
    loader/app/res/raw/images.json "$IMAGE_ID" || exit 2
if [[ ( $CHECK == download || $CHECK == import ) && $IMAGE_ID != aosp34-arm64-r04 ]]; then
    printf 'release-smoke: %s fixtures target aosp34-arm64-r04 only (got APPOS_IMAGE_ID=%s)\n' "$CHECK" "$IMAGE_ID" >&2
    exit 2
fi
PACKAGE=com.jacksonlin.labs.appos
APK=loader/out/app/appos-release-debuggable.apk
BUILD_HINT=--release-debuggable
# M6-05: sockopt runs the outbound-gate test build (never shipped, never left installed).
if [[ $CHECK == sockopt ]]; then APK=loader/out/app/appos-outbound-open.apk; BUILD_HINT=--outbound-open; fi
# M6-13: security ran the outbound-gate test build. M7-06: the release shape now, its gate open
# by 客户机联网 at its default (or, as the discrimination control, the P0 probe build).
if [[ $CHECK == security && -n ${APPOS_SECURITY_APK:-} ]]; then APK=$APPOS_SECURITY_APK; BUILD_HINT=; fi
[[ -f "$APK" ]] || { printf 'Build first: bash loader/app/build.sh %s\n' "$BUILD_HINT" >&2; exit 1; }
# M7-04: agent's upgrade, the same tree with versionCode + 1, built before the device is touched.
AGENT_CODE=
AGENT_UP_APK=
if [[ $CHECK == agent ]]; then
    AGENT_CODE=$(bash loader/app/version.sh | awk '{print $1}')
    AGENT_UP_APK=${APPOS_AGENT_UPGRADE_APK:-loader/out/app-agent-upgrade/appos-release-debuggable.apk}
    if [[ -z ${APPOS_AGENT_UPGRADE_APK:-} ]]; then
        mkdir -p loader/out/app-agent-upgrade
        VNAME=$(bash loader/app/version.sh | awk '{print $2}')
        printf 'versionCode=%s\nversionName=%s\n' "$((AGENT_CODE + 1))" "${VNAME%%-*}-agentsmoke" \
            >loader/out/app-agent-upgrade/VERSION
        printf 'release-smoke: agent: building the upgrade (versionCode %s)\n' "$((AGENT_CODE + 1))"
        APPOS_VERSION_FILE=loader/out/app-agent-upgrade/VERSION APPOS_APK_OUT="$AGENT_UP_APK" \
            bash loader/app/build.sh --release-debuggable >loader/out/app-agent-upgrade/build.txt 2>&1 ||
            { printf 'cannot build the upgrade APK (loader/out/app-agent-upgrade/build.txt)\n' >&2; exit 1; }
    fi
    [[ -f $AGENT_UP_APK ]] || { printf 'no upgrade APK %s\n' "$AGENT_UP_APK" >&2; exit 1; }
fi
if ! ADB=$(command -v adb); then
    ADB="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
fi
DEVICE=("$ADB" -s "$SERIAL")
# Device paths and component names must reach adb unconverted on Git Bash.
export MSYS_NO_PATHCONV=1

"${DEVICE[@]}" get-state >/dev/null || { printf 'preflight: device unavailable\n' >&2; exit 3; }
WINDOW=$("${DEVICE[@]}" shell dumpsys window | tr -d '\r')
POWER=$("${DEVICE[@]}" shell dumpsys power | tr -d '\r')
grep -q 'mWakefulness=Awake' <<<"$POWER" || { printf 'preflight: screen is off\n' >&2; exit 3; }
if grep -q 'isKeyguardShowing=true' <<<"$WINDOW"; then printf 'preflight: device is locked\n' >&2; exit 3; fi
FOCUS=$(sed -n 's/.*mFocusedApp=ActivityRecord{[^ ]* [^ ]* \([^ /}]*\).*/\1/p' <<<"$WINDOW" | head -n 1)
case "$FOCUS" in
    ''|dev.appos.*|com.jacksonlin.labs.appos*|*launcher*|*Launcher*) ;;
    *) [[ ${APPOS_ALLOW_FOREGROUND:-0} == 1 ]] ||
        { printf 'preflight: %s is in the foreground; set APPOS_ALLOW_FOREGROUND=1 to run anyway\n' "$FOCUS" >&2; exit 3; } ;;
esac
# The App's own answer (Power.phantomMonitor): a non-empty Settings.Global value wins,
# else the fflag property, else on; only "true" (any case) is on (Boolean.parseBoolean).
PHANTOM=$("${DEVICE[@]}" shell settings get global settings_enable_monitor_phantom_procs | tr -d '\r')
if [[ -z $PHANTOM || $PHANTOM == null ]]; then
    PHANTOM=$("${DEVICE[@]}" shell getprop persist.sys.fflag.override.settings_enable_monitor_phantom_procs | tr -d '\r')
    [[ -n $PHANTOM ]] || PHANTOM=true
fi
if [[ $(tr 'A-Z' 'a-z' <<<"$PHANTOM") == true ]]; then
    printf 'preflight: phantom process killer is on (settings_enable_monitor_phantom_procs=%s)\n' "$PHANTOM" >&2
    exit 3
fi

EVIDENCE_DEFAULT=research/m5/release-smoke
[[ $CHECK == security || $CHECK == egress ]] && EVIDENCE_DEFAULT=research/m6/security
[[ $CHECK == netsetting ]] && EVIDENCE_DEFAULT=research/m7/security
[[ $CHECK == agent ]] && EVIDENCE_DEFAULT=research/m7/m7-04
[[ $CHECK == files ]] && EVIDENCE_DEFAULT=research/m7/m7-08
BASE="${APPOS_EVIDENCE_DIR:-$EVIDENCE_DEFAULT}/$LABEL-$(date +%Y%m%d)"
mkdir -p "$BASE"
N=1
# mkdir arbitrates concurrent collectors; never overwrite a previous run.
until mkdir "$BASE/$CHECK-run$N" 2>/dev/null; do
    [[ -d "$BASE/$CHECK-run$N" ]] || { printf 'Cannot create run directory\n' >&2; exit 1; }
    N=$((N+1))
done
OUT="$BASE/$CHECK-run$N"
# M6-14: whatever path the run ends on, the kept evidence is the App's and its guest's only:
# logcat, dumpsys package and the host's socket tables are cut down to the App's own rows
# (tools/evidence-filter.sh) once every check has read them; the checks read the full data.
source tools/evidence-filter.sh
evidence_finalize() {
    local uid=${APP_UID:-}
    if [[ -z $uid ]]; then
        uid=$("${DEVICE[@]}" shell pm list packages -U "$PACKAGE" 2>/dev/null | tr -d '\r' |
            sed -n "s/^package:$PACKAGE uid:\([0-9][0-9]*\).*/\1/p" | head -n 1) || uid=
    fi
    evidence_filter "$uid" "$OUT" ||
        rm -f -- "$OUT"/logcat*.txt "$OUT"/package*.txt "$OUT"/netstat*.txt
}
trap evidence_finalize EXIT
SHA256=$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$(native_path "$APK")")
{
    printf 'serial=%s\nlabel=%s\ncheck=%s\napk_sha256=%s\n' "$SERIAL" "$LABEL" "$CHECK" "$SHA256"
    printf 'getenforce=%s\n' "$("${DEVICE[@]}" shell getenforce | tr -d '\r')"
    printf 'uname=%s\n' "$("${DEVICE[@]}" shell uname -a | tr -d '\r')"
    printf 'fingerprint=%s\n' "$("${DEVICE[@]}" shell getprop ro.build.fingerprint | tr -d '\r')"
    printf 'foreground_before=%s\n' "$FOCUS"
} >"$OUT/env.txt"
# M6-13 (M6-16's Pixel 7 boot): an install over the App while it is in front lets Android 17's
# CorePackageUpdate restart Main with an intent of its own, which takes the place of this run's
# start (LaunchState UNKNOWN, no boot). So the App is stopped and the home screen is in front
# before the install, as for a cold start.
"${DEVICE[@]}" shell am force-stop "$PACKAGE" || :
"${DEVICE[@]}" shell input keyevent KEYCODE_HOME || :
INSTALL_FLAGS=(-r)
# M6-13: the P0 probe build is an older versionCode: a debuggable package may go back (-d).
[[ $CHECK == security && ${APPOS_SECURITY_CONTROL:-0} == 1 ]] && INSTALL_FLAGS=(-r -d)
# M7-04: an earlier agent run may have left its upgrade (versionCode + 1) installed.
[[ $CHECK == agent ]] && INSTALL_FLAGS=(-r -d)
if ! "${DEVICE[@]}" install "${INSTALL_FLAGS[@]}" "$APK" >"$OUT/install.txt" 2>&1; then
    printf 'Install failed; see %s/install.txt. If signatures differ, do not uninstall; ask the user to handle it.\n' "$OUT" >&2
    exit 1
fi
"${DEVICE[@]}" shell dumpsys package "$PACKAGE" >"$OUT/package.txt"
if ! grep 'pkgFlags=' "$OUT/package.txt" | grep -w -q DEBUGGABLE; then
    printf 'installed package is not debuggable\n' >&2
    exit 1
fi
# M9-06: refuse to touch files/systems/<id>/ while a migration is in progress or unmigrated
# legacy files/guest/ data exists for Android 14 (prevents M9-05 Migrate conflict).
if "${DEVICE[@]}" shell run-as "$PACKAGE" test -e files/systems/.migrating -o -L files/systems/.migrating 2>/dev/null; then
    printf 'release-smoke: migration in progress (files/systems/.migrating exists); open the App first\n' >&2
    exit 1
fi
if [[ $IMAGE_ID == aosp34-arm64-r04 ]]; then
    LEGACY_ENTRIES=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" ls -A files/guest 2>/dev/null | tr -d '\r' | grep -x -E 'store|store\.current|store\.current\.tmp|store-[0-9]+|rw' || true)
    if [[ -n $LEGACY_ENTRIES ]]; then
        printf 'release-smoke: unmigrated legacy files/guest/ exists (%s); launch the App once to migrate first\n' "$(tr '\n' ' ' <<<"$LEGACY_ENTRIES")" >&2
        exit 1
    fi
fi
# exec-out never carries the remote exit status; shell (protocol v2) does.
# M9-06 (CR M5-09-1): the store is the one files/systems/<id>/store.current names, nothing else.
STORE_NOW=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/store.current" 2>/dev/null | tr -d '\r\n') || STORE_NOW=
if [[ $CHECK != download && $CHECK != import ]] && { [[ ! $STORE_NOW =~ ^store-[1-9][0-9]*$ ]] ||
        ! "${DEVICE[@]}" shell run-as "$PACKAGE" test -f "files/$GUEST_ROOT/$STORE_NOW/index.jsonl" ||
        ! "${DEVICE[@]}" shell run-as "$PACKAGE" test -f "files/$GUEST_ROOT/$STORE_NOW/layout.json"; }; then
    printf 'no guest store on device (files/%s/store.current): bash tools/device-guest.sh %s %s\n' "$GUEST_ROOT" "$SERIAL" "$IMAGE_ID" >&2
    exit 1
fi
"${DEVICE[@]}" shell am force-stop "$PACKAGE"
# inetgate: the host's sockets before the App starts. adb shell (protocol v2) carries the
# exit status; each source is read whole, under its own header.
snapshot() {
    local source
    for source in "netstat -ltn" "netstat -lun"; do
        printf '== %s\n' "$source"
        "${DEVICE[@]}" shell "$source" | tr -d '\r'
    done
    for source in tcp tcp6 udp udp6 raw raw6 icmp icmp6; do
        if "${DEVICE[@]}" shell test -r "/proc/net/$source"; then
            printf '== /proc/net/%s\n' "$source"
            "${DEVICE[@]}" shell cat "/proc/net/$source" | tr -d '\r'
        fi
    done
}
# download: the App starts with no store and no consent record, and a .part of the
# official zip (all but its last APPOS_SMOKE_TAIL bytes, default 4 MiB: the test hosts'
# VPNs give the App tens of KB/s; the resume still crosses a 4 MiB checkpoint) with the
# server's validator, so its first request is a resume (Range + If-Range) and both
# digests cover bytes from adb and from the network alike. APPOS_SMOKE_TAIL=all
# stages nothing: the whole file comes over the network.
DL_ID=aosp34-arm64-r04
DL_URL=https://dl.google.com/android/repository/sys-img/android/arm64-v8a-34_r04.zip
DL_SIZE=705115396
DL_OFFSET=0
if [[ $CHECK == download ]]; then
    ZIP=${APPOS_SMOKE_ZIP:-research/image/arm64-v8a-34_r04.zip}
    TAIL=${APPOS_SMOKE_TAIL:-4194304}
    if "${DEVICE[@]}" shell run-as "$PACKAGE" test -d files/guest/store -a ! -L files/guest/store; then
        printf 'files/guest/store is a directory (pre-M5-09); run bash tools/device-guest.sh %s first\n' "$SERIAL" >&2
        exit 1
    fi
    printf 'store_before=%s\n' "$("${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/store.current" 2>/dev/null | tr -d '\r\n')" >>"$OUT/env.txt"
    # The host machine's view of the validator (the App's own request decides; this only
    # labels the .part). The spec's measured value when the host cannot reach it.
    ETAG=$(curl -sSI --max-time 20 "$DL_URL" 2>/dev/null | tr -d '\r' | sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' | head -n 1) || ETAG=
    [[ -n $ETAG ]] || ETAG='"21178b7"'
    printf 'etag=%s\ntail=%s\n' "$ETAG" "$TAIL" >>"$OUT/env.txt"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f "files/image/$IMAGE_ID.zip" "files/image/$IMAGE_ID.zip.part" "files/image/$IMAGE_ID.zip.part.state" "files/image/$IMAGE_ID.zip.part.state.tmp"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -rf shared_prefs/consent.xml "files/$GUEST_ROOT/store.current"
    if [[ $TAIL != all ]]; then
        [[ $TAIL =~ ^[0-9]+$ && $TAIL -gt 0 && $TAIL -lt $DL_SIZE ]] || { printf 'APPOS_SMOKE_TAIL must be 1..%s or all\n' "$((DL_SIZE-1))" >&2; exit 2; }
        [[ -f $ZIP ]] || { printf 'no official zip at %s (APPOS_SMOKE_ZIP)\n' "$ZIP" >&2; exit 1; }
        [[ $(wc -c <"$ZIP" | tr -d ' ') == "$DL_SIZE" ]] || { printf '%s is not %s bytes\n' "$ZIP" "$DL_SIZE" >&2; exit 1; }
        DL_OFFSET=$((DL_SIZE-TAIL))
        mkdir -p loader/out
        PART=loader/out/release-smoke-download.part
        head -c "$DL_OFFSET" "$ZIP" >"$PART"
        printf '%s\n%s\n' "$DL_OFFSET" "$ETAG" >"$PART.state"
        STAGE=/data/local/tmp/appos-release-smoke-download
        "${DEVICE[@]}" push "$PART" "$STAGE.part" >/dev/null
        "${DEVICE[@]}" push "$PART.state" "$STAGE.state" >/dev/null
        rm -f -- "$PART" "$PART.state"
        "${DEVICE[@]}" exec-out run-as "$PACKAGE" mkdir -p files/image
        "${DEVICE[@]}" exec-out run-as "$PACKAGE" cp "$STAGE.part" "files/image/$DL_ID.zip.part"
        "${DEVICE[@]}" exec-out run-as "$PACKAGE" cp "$STAGE.state" "files/image/$DL_ID.zip.part.state"
        "${DEVICE[@]}" shell rm -f "$STAGE.part" "$STAGE.state"
        "${DEVICE[@]}" exec-out run-as "$PACKAGE" chmod 600 "files/image/$DL_ID.zip.part" "files/image/$DL_ID.zip.part.state"
        HAVE=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" stat -c %s "files/image/$DL_ID.zip.part" | tr -d '\r')
        [[ $HAVE == "$DL_OFFSET" ]] || { printf 'staged .part is %s bytes, expected %s\n' "$HAVE" "$DL_OFFSET" >&2; exit 1; }
    fi
    printf 'staged_offset=%s\n' "$DL_OFFSET" >>"$OUT/env.txt"
fi
# import: the official zip in the host's Download folder (pushed once, kept there; its
# digest checked on the device so a pass means the official file), then no store, no
# consent record and no files/image/: the App starts where a new user would.
IMPORT_NAME=arm64-v8a-34_r04.zip
IMPORT_PATH=/sdcard/Download/$IMPORT_NAME
IMPORT_SHA256=1447958a4c6747c44390ac5f5f4c894be6d1dfce93868a0385a95c5f0ae4c339
if [[ $CHECK == import ]]; then
    if "${DEVICE[@]}" shell run-as "$PACKAGE" test -d files/guest/store -a ! -L files/guest/store; then
        printf 'files/guest/store is a directory (pre-M5-09); run bash tools/device-guest.sh %s first\n' "$SERIAL" >&2
        exit 1
    fi
    HAVE=$("${DEVICE[@]}" shell stat -c %s "$IMPORT_PATH" 2>/dev/null | tr -d '\r') || HAVE=
    if [[ $HAVE != "$DL_SIZE" ]]; then
        ZIP=${APPOS_SMOKE_ZIP:-research/image/arm64-v8a-34_r04.zip}
        [[ -f $ZIP && $(wc -c <"$ZIP" | tr -d ' ') == "$DL_SIZE" ]] || { printf 'no official zip at %s (APPOS_SMOKE_ZIP)\n' "$ZIP" >&2; exit 1; }
        printf 'pushing %s to %s\n' "$ZIP" "$IMPORT_PATH" >&2
        "${DEVICE[@]}" push "$ZIP" "$IMPORT_PATH" >"$OUT/push.txt" 2>&1
        printf 'pushed=1\n' >>"$OUT/env.txt"
    fi
    SUM=$("${DEVICE[@]}" shell sha256sum "$IMPORT_PATH" | tr -d '\r' | awk '{print $1}')
    [[ $SUM == "$IMPORT_SHA256" ]] || { printf '%s is not the official zip (sha256 %s)\n' "$IMPORT_PATH" "$SUM" >&2; exit 1; }
    IMPORT_STAT=$("${DEVICE[@]}" shell stat -c %s,%Y "$IMPORT_PATH" | tr -d '\r')
    printf 'import_zip=%s\nimport_zip_sha256=%s\nimport_zip_stat_before=%s\n' "$IMPORT_PATH" "$SUM" "$IMPORT_STAT" >>"$OUT/env.txt"
    printf 'store_before=%s\n' "$("${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/store.current" 2>/dev/null | tr -d '\r\n')" >>"$OUT/env.txt"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f "files/image/$IMAGE_ID.zip" "files/image/$IMAGE_ID.zip.part" "files/image/$IMAGE_ID.zip.part.state" "files/image/$IMAGE_ID.zip.part.state.tmp"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -rf shared_prefs/consent.xml "files/$GUEST_ROOT/store.current"
fi
if [[ $CHECK == download || $CHECK == import || $CHECK == data ]]; then
    APP_USER=$("${DEVICE[@]}" shell run-as "$PACKAGE" id -un | tr -d '\r')
    printf 'app_user=%s\n' "$APP_USER" >>"$OUT/env.txt"
fi
# data: the store in use, whether an agreement and a cached check are on record (they decide
# the wizard's pages after "Delete image"), and a marker beside the guest's data.
if [[ $CHECK == data ]]; then
    DATA_STORE_BEFORE=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/store.current" 2>/dev/null | tr -d '\r\n') || DATA_STORE_BEFORE=
    [[ $DATA_STORE_BEFORE =~ ^store-[1-9][0-9]*$ ]] ||
        { printf 'data: no files/%s/store.current naming a store: bash tools/device-guest.sh %s %s\n' "$GUEST_ROOT" "$SERIAL" "$IMAGE_ID" >&2; exit 1; }
    DATA_CONSENT_BEFORE=0
    "${DEVICE[@]}" shell run-as "$PACKAGE" test -f shared_prefs/consent.xml && DATA_CONSENT_BEFORE=1
    DATA_SELFCHECK_BEFORE=0
    "${DEVICE[@]}" shell run-as "$PACKAGE" test -f files/selfcheck.json && DATA_SELFCHECK_BEFORE=1
    printf 'store_before=%s\nconsent_before=%s\nselfcheck_before=%s\n' "$DATA_STORE_BEFORE" \
        "$DATA_CONSENT_BEFORE" "$DATA_SELFCHECK_BEFORE" >>"$OUT/env.txt"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" sh -c "mkdir -p files/$GUEST_ROOT/rw && echo m5-14 > files/$GUEST_ROOT/rw/appos-smoke-marker"
fi
# install: the test APKs, built when missing, into the host's Download (removed at the end).
INS_DL=/sdcard/Download
INS_SPLIT_DIR=$INS_DL/appos-test-split
INS_PUSHED=0
if [[ $CHECK == install ]]; then
    TA=loader/out/testapks
    if [[ ! -f $TA/p0-hello.apk || ! -f $TA/noarm64.apk || ! -f $TA/split/base.apk ||
          ! -f $TA/split/split_config.arm64_v8a.apk || ! -f $TA/split/split_config.zh.apk ]]; then
        bash tools/testdata/apks/build.sh >"$OUT/testapks-build.txt" 2>&1 ||
            { printf 'install: bash tools/testdata/apks/build.sh failed (testapks-build.txt)\n' >&2; exit 1; }
    fi
    INS_PUSHED=1
    "${DEVICE[@]}" shell rm -rf "$INS_SPLIT_DIR" >/dev/null 2>&1 || :
    "${DEVICE[@]}" shell mkdir -p "$INS_SPLIT_DIR"
    {
        "${DEVICE[@]}" push "$TA/p0-hello.apk" "$INS_DL/appos-test-hello.apk"
        "${DEVICE[@]}" push "$TA/noarm64.apk" "$INS_DL/appos-test-noarm64.apk"
        for f in base split_config.arm64_v8a split_config.zh; do
            "${DEVICE[@]}" push "$TA/split/$f.apk" "$INS_SPLIT_DIR/$f.apk"
        done
    } >"$OUT/push.txt" 2>&1
    for f in "$TA/p0-hello.apk" "$TA/noarm64.apk" "$TA"/split/*.apk; do
        printf 'testapk %s sha256=%s\n' "${f#"$TA"/}" \
            "$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$(native_path "$f")")"
    done >>"$OUT/env.txt"
fi
# files (M7-08): the test image, made here, into the host's Download (removed at the end).
FX_NONCE=$(date +%s)$RANDOM
FX_IMPORT=appos-files-import-$FX_NONCE.png
FX_EXPORT=appos-files-export-$FX_NONCE.bin
FX_IMPORT_SHA=
FX_EXPORT_SHA=
FX_IMPORTED=
FX_PUSHED=0
FX_GUEST=0
if [[ $CHECK == files ]]; then
    mkdir -p loader/out
    FX_IMPORT_SHA=$(bash tools/py.sh - "$(native_path "loader/out/$FX_IMPORT")" <<'PY'
import hashlib, os, struct, sys, zlib
w = h = 64
raw = b"".join(b"\0" + os.urandom(w * 3) for _ in range(h))
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) \
    + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
print(hashlib.sha256(png).hexdigest())
PY
) || { printf 'files: cannot make the test image\n' >&2; exit 1; }
    FX_PUSHED=1
    "${DEVICE[@]}" push "loader/out/$FX_IMPORT" "$INS_DL/$FX_IMPORT" >"$OUT/push.txt" 2>&1 ||
        { printf 'files: cannot push the test image (push.txt)\n' >&2; exit 1; }
    rm -f -- "loader/out/$FX_IMPORT"
    printf 'files_import=%s\nfiles_import_sha256=%s\nfiles_export=%s\n' "$FX_IMPORT" "$FX_IMPORT_SHA" "$FX_EXPORT" >>"$OUT/env.txt"
fi
# The UI, through uiautomator: the node with a resource-id, as "x y w h" (its centre and
# size), or nothing.
ui_dump() {
    rm -f -- "$OUT/ui.xml"
    "${DEVICE[@]}" shell rm -f /data/local/tmp/appos-release-smoke-ui.xml
    "${DEVICE[@]}" shell uiautomator dump /data/local/tmp/appos-release-smoke-ui.xml >/dev/null 2>&1 || return 1
    "${DEVICE[@]}" exec-out cat /data/local/tmp/appos-release-smoke-ui.xml >"$OUT/ui.xml" 2>/dev/null || return 1
}
ui_find() {
    bash tools/py.sh - "$(native_path "$OUT/ui.xml")" "$1" 2>/dev/null <<'PY'
import re
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    sys.exit(1)
for node in root.iter("node"):
    if node.get("resource-id") == sys.argv[2] and node.get("enabled") == "true":
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            print((x1 + x2) // 2, (y1 + y2) // 2, x2 - x1, y2 - y1)
            sys.exit(0)
sys.exit(1)
PY
}
ui_tap() {
    local at
    at=$(ui_find "$1") || return 1
    read -r X Y _ _ <<<"$at"
    "${DEVICE[@]}" shell input tap "$X" "$Y"
    printf '%s tap %s at %s %s\n' "$(date +%T)" "$1" "$X" "$Y" >>"$OUT/ui-steps.txt"
}
ui_has_text() { grep -q -F "$1" "$OUT/ui.xml"; }
# import: a node of the system picker (DocumentsUI, either package name) whose text is
# exactly $1, as "x y", or nothing.
ui_find_picker_text() {
    bash tools/py.sh - "$(native_path "$OUT/ui.xml")" "$1" 2>/dev/null <<'PY'
import re
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    sys.exit(1)
for node in root.iter("node"):
    if node.get("package", "").endswith(".documentsui") and node.get("text") == sys.argv[2]:
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            print((x1 + x2) // 2, (y1 + y2) // 2)
            sys.exit(0)
sys.exit(1)
PY
}
ui_tap_picker_text() {
    local at
    at=$(ui_find_picker_text "$1") || return 1
    read -r X Y <<<"$at"
    "${DEVICE[@]}" shell input tap "$X" "$Y"
    printf '%s tap picker "%s" at %s %s\n' "$(date +%T)" "$1" "$X" "$Y" >>"$OUT/ui-steps.txt"
}
# Android 17 shows a debuggable App's "Android App Compatibility" notice (16 KB page
# alignment) over its first page: closed with its "OK" (never "Don't Show Again", which
# would write a setting). Only a system ("android") dialog's button is tapped.
ui_close_system_notice() {
    local at
    at=$(bash tools/py.sh - "$(native_path "$OUT/ui.xml")" 2>/dev/null <<'PY'
import re
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    sys.exit(1)
texts = " ".join(n.get("text", "") for n in root.iter("node") if n.get("package") == "android")
if "Compatibility" not in texts and "兼容" not in texts:
    sys.exit(1)
for node in root.iter("node"):
    if (node.get("package") == "android" and node.get("class") == "android.widget.Button"
            and node.get("text") in ("OK", "确定")):
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            print((x1 + x2) // 2, (y1 + y2) // 2)
            sys.exit(0)
sys.exit(1)
PY
) || return 1
    read -r X Y <<<"$at"
    cp "$OUT/ui.xml" "$OUT/ui-system-notice.xml"
    "${DEVICE[@]}" shell input tap "$X" "$Y"
    printf '%s tap system notice OK at %s %s\n' "$(date +%T)" "$X" "$Y" >>"$OUT/ui-steps.txt"
}
# One step of the download check's walk through the pages, as the page on screen allows.
DL_STEP=consent
DL_DECLINED=0
PICKER_TRIES=0
download_step() {
    ui_dump || return 0
    ui_close_system_notice && return 0
    case $DL_STEP in
        consent)
            local agree disagree
            # M5-12: with no store and no agreement the wizard starts at its welcome page when
            # there is no cached check (files/selfcheck.json), else at the license: "Start"
            # there, then the check page's "Continue" once the check has passed.
            if ui_tap "$PACKAGE:id/wizard_welcome_start"; then
                printf 'wizard_welcome_tapped=1\n' >>"$OUT/env.txt"
                return 0
            fi
            if ui_tap "$PACKAGE:id/wizard_continue"; then
                printf 'wizard_check_continued=1\n' >>"$OUT/env.txt"
                return 0
            fi
            # M10-02: the wizard ends on the home screen; the license comes with the first
            # 下载 / 导入 zip there (the library's first 下载 is the recommended Android 14).
            if ! ui_find "$PACKAGE:id/consent_agree" >/dev/null; then
                ui_find "$PACKAGE:id/image_import" >/dev/null || return 0
                [[ -s "$OUT/ui-image.xml" ]] || cp "$OUT/ui.xml" "$OUT/ui-image.xml"
                if [[ $CHECK == import ]]; then
                    ui_has_text "$PACKAGE:id/image_download" || { DL_FAIL='the home screen has no Download beside Import'; return 0; }
                    ui_tap "$PACKAGE:id/image_import"
                else
                    ui_tap "$PACKAGE:id/image_download"
                fi
                return 0
            fi
            agree=$(ui_find "$PACKAGE:id/consent_agree") || return 0
            disagree=$(ui_find "$PACKAGE:id/consent_disagree") || return 0
            cp "$OUT/ui.xml" "$OUT/ui-consent.xml"
            read -r _ _ AW AH <<<"$agree"
            read -r _ _ DW DH <<<"$disagree"
            printf 'consent_agree_size=%sx%s\nconsent_disagree_size=%sx%s\n' "$AW" "$AH" "$DW" "$DH" >>"$OUT/env.txt"
            if [[ $AW != "$DW" || $AH != "$DH" ]]; then DL_FAIL="the two consent buttons differ in size"; return 0; fi
            ui_has_text 'Android SDK License' || { DL_FAIL='no license heading on the consent page'; return 0; }
            ui_has_text '2019-01-16' || ui_has_text 'January 16, 2019' || { DL_FAIL='no license date on the consent page'; return 0; }
            if [[ $DL_DECLINED == 0 ]]; then
                ui_tap "$PACKAGE:id/consent_disagree"
                DL_STEP=declined
            else
                # The home screen goes on with what was tapped: the picker, or the download.
                ui_tap "$PACKAGE:id/consent_agree"
                if [[ $CHECK == import ]]; then DL_STEP=picker; else DL_STEP=running; fi
            fi ;;
        declined)
            ui_find "$PACKAGE:id/declined_back" >/dev/null || return 0
            ui_find "$PACKAGE:id/declined_home" >/dev/null || { DL_FAIL='declined sheet missing Back to home'; return 0; }
            cp "$OUT/ui.xml" "$OUT/ui-declined.xml"
            if grep -q -E "id/(image_download|image_import|consent_agree|declined_exit)\"" "$OUT/ui.xml"; then
                DL_FAIL='the page after Disagree offers a way to the image or legacy exit'
                return 0
            fi
            DL_DECLINED=1
            ui_tap "$PACKAGE:id/declined_back"
            DL_STEP=consent ;;
        picker)
            # The notification permission comes first; then the picker, opened in Download.
            ui_tap com.android.permissioncontroller:id/permission_allow_button && return 0
            grep -q 'documentsui' "$OUT/ui.xml" || return 0
            # The picker lists the user's own files: its dumps are not kept (privacy).
            if ui_tap_picker_text "$IMPORT_NAME"; then
                DL_STEP=running
                return 0
            fi
            PICKER_TRIES=$((PICKER_TRIES+1))
            if (( PICKER_TRIES > 12 )); then DL_FAIL="the picker never showed $IMPORT_NAME"; return 0; fi
            if grep -q -E 'text="(Files in Download|Download 中的文件|“Download”中的文件)"|id/breadcrumb_text" [^>]*text="Download"|text="Download" [^>]*id/breadcrumb_text"' "$OUT/ui.xml"; then
                # In Download, the file below the first screen (folders come first): scroll.
                read -r W H < <("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
                "${DEVICE[@]}" shell input swipe "$((W/2))" "$((H*3/4))" "$((W/2))" "$((H/4))" 400
                printf '%s swipe up in the picker\n' "$(date +%T)" >>"$OUT/ui-steps.txt"
            else
                # The picker remembered another place: its Downloads root.
                ui_tap_picker_text Downloads || ui_tap_picker_text 下载 || ui_tap_picker_text Download || :
            fi
            ;;
        running)
            ui_tap com.android.permissioncontroller:id/permission_allow_button && return 0
            # A metered network (a VPN without NOT_METERED counts): the page's one-time
            # allowance, as a user would give it (docs/11 F-IMG-04).
            if ui_tap "$PACKAGE:id/image_allow_metered"; then
                cp "$OUT/ui.xml" "$OUT/ui-metered.xml"
                printf 'metered_allowed_by_tap=1\n' >>"$OUT/env.txt"
            fi ;;
    esac
}
# Any process of the App's user but the App itself, the unpacker it runs and this
# script's own run-as tools is a guest's (the loader, the kernel service, init and the
# rest). NAME is argv[0]: compared by its last path element.
download_ps() {
    local rows
    rows=$("${DEVICE[@]}" shell ps -A -o USER,PID,PPID,NAME 2>/dev/null | tr -d '\r' | awk -v u="$APP_USER" '$1 == u' ) || return 0
    printf '== %s\n%s\n' "$(date +%T)" "$rows" >>"$OUT/ps-during.txt"
    if awk '{ n = $4; sub(/.*\//, "", n); print n }' <<<"$rows" |
        grep -v -x -E "$PACKAGE|libapposunpack\.so|ps|sh|cat|stat|id|ls|run-as|toybox|uiautomator" | grep -q .; then
        DL_GUEST=1
    fi
}
# data: the walk through the boot, the panel, Settings and the three actions, one step a call.
DATA_STEP=boot
DATA_FAIL=
DATA_TRIES=0
DATA_DUMP_FAILS=0
DATA_CHECK_PAGE=0
DATA_CONSENT_TAPPED=0
data_obs() { printf '%s=%s\n' "$1" "$2" >>"$OUT/data-observed.txt"; }
data_exists() { "${DEVICE[@]}" shell run-as "$PACKAGE" test -e "$1" -o -L "$1" 2>/dev/null; }
# Another poll for $1; past $2 polls (2 s each) the walk fails.
data_try() {
    DATA_TRIES=$((DATA_TRIES+1))
    (( DATA_TRIES <= ${2:-30} )) || DATA_FAIL="step $DATA_STEP: no $1"
}
data_next() { DATA_STEP=$1; DATA_TRIES=0; }
# Tap the App's control $1, then step $2.
data_tap() {
    ui_dump || { data_try "$1"; return 0; }
    ui_close_system_notice && return 0
    if ui_tap "$PACKAGE:id/$1"; then data_next "$2"; else data_try "$1"; fi
}
# The confirmation dialog of action $2: kept, says it cannot be undone; its positive button,
# then step $1. If ConsentActivity's background license fetch still holds Exclusive.APP,
# dismiss the busy notice and retry $2 until idle.
DATA_BUSY_TRIES=0
data_confirm() {
    ui_dump || { data_try 'the confirmation'; return 0; }
    local btn=android:id/button1
    if [[ $2 == reset ]]; then btn="$PACKAGE:id/detail_reset_confirm"
    elif [[ $2 == image ]]; then btn="$PACKAGE:id/detail_delete_confirm"
    fi
    ui_find "$btn" >/dev/null || { data_try 'the confirmation'; return 0; }
    cp "$OUT/ui.xml" "$OUT/ui-data-$2-confirm.xml"
    if [[ $2 == all ]] && grep -q -E 'in progress|正在进行' "$OUT/ui.xml"; then
        ui_tap "$btn" || :
        DATA_BUSY_TRIES=$((DATA_BUSY_TRIES+1))
        if (( DATA_BUSY_TRIES > 15 )); then
            DATA_FAIL="the $2 action stayed busy after retries"
            return 0
        fi
        sleep 2
        data_next "$2"
        return 0
    fi
    grep -q -E 'cannot be undone|无法恢复|不能恢复' "$OUT/ui.xml" || { DATA_FAIL="the $2 confirmation does not say it cannot be undone"; return 0; }
    if [[ $2 == reset ]]; then
        if grep -q -E 'shut down first|先关机' "$OUT/ui.xml"; then data_obs reset_confirm_shutdown 1; else data_obs reset_confirm_shutdown 0; fi
    fi
    ui_tap "$btn" && data_next "$1"
}
# The App's record files/release-smoke/$1.json, whole, as $OUT/$1.json; 1 while it is not
# there (exec-out carries run-as's own complaint on stdout: only JSON counts).
data_record() {
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/release-smoke/$1.json" >"$OUT/$1.json.part" 2>/dev/null || :
    [[ -s "$OUT/$1.json.part" ]] || return 1
    bash tools/py.sh - "$(native_path "$OUT/$1.json.part")" 2>/dev/null <<'PY' || return 1
import json
import sys
json.load(open(sys.argv[1], encoding="utf-8"))
PY
    mv -f "$OUT/$1.json.part" "$OUT/$1.json"
}
# The panel's button over the guest's display, by where Main puts it (48 dp, 12 dp from the
# right edge, status bar + 12 dp from top), for when uiautomator cannot dump the display's window.
data_toggle_at() {
    local w h d
    read -r w h < <("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
    d=$("${DEVICE[@]}" shell wm density | tr -d '\r' | sed -n 's/.*: \([0-9]*\)$/\1/p' | tail -n 1)
    [[ -n $w && -n $d ]] || return 1
    "${DEVICE[@]}" shell input tap "$(( w - 36 * d / 160 ))" "$(( 60 * d / 160 ))"
    printf '%s tap guest_guest_panel_toggle by position\n' "$(date +%T)" >>"$OUT/ui-steps.txt"
}
data_step() {
    case $DATA_STEP in
        boot)
            data_record boot || { data_try 'boot record' 200; return 0; }
            if grep -q '"result": *"pass"' "$OUT/boot.json"; then data_next panel
            else DATA_FAIL='the boot before the data actions did not complete (boot.json)'; fi ;;
        panel)
            if ui_dump; then
                ui_close_system_notice && return 0
                if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next panel_home; return 0; fi
                data_try guest_panel_toggle
            else
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                if (( DATA_DUMP_FAILS >= 3 )) && data_toggle_at; then data_next panel_home; return 0; fi
                data_try 'a UI dump'
            fi ;;
        panel_home) data_tap guest_home detail ;;
        detail) data_tap system_card_more reset ;;
        reset)
            ui_dump || { data_try detail_reset; return 0; }
            ui_close_system_notice && return 0
            if ui_tap "$PACKAGE:id/detail_reset"; then data_next reset_confirm; return 0; fi
            read -r W H < <("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
            "${DEVICE[@]}" shell input swipe "$((W/2))" "$((H*3/4))" "$((W/2))" "$((H/4))" 300
            data_try detail_reset ;;
        reset_confirm) data_confirm reset_wait reset ;;
        reset_wait)
            data_record data_reset || { data_try 'data_reset.json' 60; return 0; }
            if data_exists "files/$GUEST_ROOT/rw/appos-smoke-marker"; then data_obs reset_marker_gone 0; else data_obs reset_marker_gone 1; fi
            local now
            now=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/store.current" 2>/dev/null | tr -d '\r\n') || now=
            if [[ $now == "$DATA_STORE_BEFORE" ]] && "${DEVICE[@]}" shell run-as "$PACKAGE" test -f "files/$GUEST_ROOT/$now/index.jsonl"; then
                data_obs reset_store_kept 1
            else
                data_obs reset_store_kept 0
            fi
            DL_GUEST=0
            download_ps
            data_obs reset_no_guest "$(( DL_GUEST == 0 ))"
            # For "Delete image" (M9-05 D13): guest data under systems/<id>/rw goes with the image.
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" sh -c "mkdir -p files/$GUEST_ROOT/rw && echo m5-14 > files/$GUEST_ROOT/rw/appos-smoke-marker"
            data_next image ;;
        image)
            ui_dump || { data_try detail_delete; return 0; }
            ui_close_system_notice && return 0
            if ui_tap "$PACKAGE:id/detail_delete"; then data_next image_confirm; return 0; fi
            read -r W H < <("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
            "${DEVICE[@]}" shell input swipe "$((W/2))" "$((H*3/4))" "$((W/2))" "$((H/4))" 300
            data_try detail_delete ;;
        image_confirm) data_confirm image_wait image ;;
        image_wait)
            data_record data_image || { data_try 'data_image.json' 60; return 0; }
            if data_exists "files/$GUEST_ROOT/rw/appos-smoke-marker"; then data_obs image_marker_gone 0; else data_obs image_marker_gone 1; fi
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" ls -a files/systems >"$OUT/data-image-systems.txt" 2>&1 || :
            if data_exists "files/$GUEST_ROOT" ||
                data_exists "files/image/$IMAGE_ID.zip" ||
                data_exists "files/image/$IMAGE_ID.zip.part" ||
                data_exists "files/image/$IMAGE_ID.zip.part.state" ||
                data_exists "files/image/$IMAGE_ID.zip.part.state.tmp"; then
                data_obs image_files_gone 0
            else
                data_obs image_files_gone 1
            fi
            data_next image_page ;;
        image_page)
            ui_dump || { data_try 'the wizard' 60; return 0; }
            ui_close_system_notice && return 0
            if ui_find "$PACKAGE:id/image_import" >/dev/null && ui_find "$PACKAGE:id/image_download" >/dev/null; then
                cp "$OUT/ui.xml" "$OUT/ui-data-image-page.xml"
                data_obs image_page_reached 1
                # M10-02: the image page is the home screen; its settings button is on it.
                data_next all_settings
                return 0
            fi
            if ui_find "$PACKAGE:id/consent_agree" >/dev/null; then
                cp "$OUT/ui.xml" "$OUT/ui-data-consent.xml"
                if [[ $DATA_CONSENT_BEFORE == 1 ]]; then
                    data_obs consent_asked_again 1
                    DATA_FAIL='the license was asked again after "Delete image" with an agreement on record'
                    return 0
                fi
                ui_tap "$PACKAGE:id/consent_agree" && DATA_CONSENT_TAPPED=1
                return 0
            fi
            if ui_tap "$PACKAGE:id/wizard_continue"; then DATA_CHECK_PAGE=1; return 0; fi
            data_try 'the image page' 90 ;;
        all_settings) data_tap home_settings all ;;
        all)
            # 全部清除 is near the end of Settings: scroll to it.
            clip_find data_clear_all || { ui_dump && ui_close_system_notice && return 0; data_try data_clear_all; return 0; }
            if ui_find "$PACKAGE:id/data_reset" >/dev/null || ui_find "$PACKAGE:id/data_delete_image" >/dev/null; then
                DATA_FAIL='Settings still exposes per-version data_reset or data_delete_image (D13)'
                return 0
            fi
            if ui_tap "$PACKAGE:id/data_clear_all"; then data_next all_confirm; else data_try data_clear_all; fi ;;
        all_confirm) data_confirm all_wait all ;;
        all_wait)
            data_record data_all || { data_try 'data_all.json' 60; return 0; }
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" ls -a files >"$OUT/data-all-files.txt" 2>&1 || :
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" ls -a shared_prefs >"$OUT/data-all-prefs.txt" 2>&1 || :
            if grep -q -x -E 'systems|guest|image|selfcheck\.json|instance\.log|diag' <(tr -d '\r' <"$OUT/data-all-files.txt") ||
                grep -q -x -E 'settings\.xml|consent\.xml|diag_pending\.xml' <(tr -d '\r' <"$OUT/data-all-prefs.txt"); then
                data_obs all_files_gone 0
            else
                data_obs all_files_gone 1
            fi
            data_next all_page ;;
        all_page)
            ui_dump || { data_try 'the wizard' 60; return 0; }
            ui_close_system_notice && return 0
            if ui_find "$PACKAGE:id/wizard_welcome_start" >/dev/null; then
                cp "$OUT/ui.xml" "$OUT/ui-data-welcome.xml"
                data_obs all_welcome_reached 1
                data_compose
                data_next done
                return 0
            fi
            data_try 'the welcome page' 60 ;;
    esac
}
# data: the App's three records and the walk's observations, as one JSON for --verify.
data_compose() {
    data_obs store_before "$DATA_STORE_BEFORE"
    data_obs check_page "$DATA_CHECK_PAGE"
    data_obs consent_tapped "$DATA_CONSENT_TAPPED"
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" <<'PY'
import json
import pathlib
import sys

out, result = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
records = {}
for name in ("reset", "image", "all"):
    records[name] = json.loads((out / f"data_{name}.json").read_text(encoding="utf-8"))
observed = {}
for line in (out / "data-observed.txt").read_text(encoding="utf-8").splitlines():
    key, _, value = line.partition("=")
    observed[key] = value
flags = {k: v == "1" for k, v in observed.items() if v in ("0", "1") and k != "store_before"}
flags["store_before"] = observed.get("store_before", "")
flags.setdefault("consent_asked_again", False)
first = records["reset"]
data = {k: first.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
data.update(check="data", result="pass" if all(r.get("result") == "pass" for r in records.values()) else "fail",
            observed=flags, **records)
result.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
PY
}
# diag: after the boot, two tombstone fixtures in the guest's /data/tombstones (a file whose
# content must not leave, a link to a file of the App's own that must not be followed), the
# App uid's traffic counters, then the panel, Settings, About, 导出诊断, the dialog's list,
# 保存 and the system picker's Save (the App proposes Download); the zip the App wrote is
# read back from Download and checked, and the counters again.
DIAG_TOMB="files/$GUEST_ROOT/rw/data/tombstones"
DIAG_SECRET=M5-15-SECRET-NOT-EXPORTED
DIAG_TOMB_CONTENT=M5-15-TOMBSTONE-CONTENT-NOT-EXPORTED
DIAG_CREATED_TOMB=0
DIAG_NET_BEFORE=
DIAG_NET_AFTER=
DIAG_ZIP_PATH=
# The App uid's cumulative rx and tx bytes from the kernel's per-uid counters (the BPF map
# netd keeps; live, not netstats' polled history), as "rx tx", or nothing.
diag_net() {
    "${DEVICE[@]}" shell dumpsys netstats detail 2>/dev/null | tr -d '\r' |
        awk -v u="$APP_UID" '/mAppUidStatsMap:/ { f = 1; next } f && /^  m/ { f = 0 } f && $1 == u { print $2, $4; exit }'
}
diag_plant() {
    local out
    out=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" sh -c "
        d=$DIAG_TOMB
        if [ ! -d \$d ]; then mkdir -p \$d && echo created; fi
        echo $DIAG_TOMB_CONTENT > \$d/appos-smoke-tombstone_00 &&
        echo $DIAG_SECRET > files/release-smoke/appos-smoke-secret &&
        ln -sfn /data/data/$PACKAGE/files/release-smoke/appos-smoke-secret \$d/appos-smoke-link &&
        echo planted" 2>&1 | tr -d '\r') || :
    printf '%s\n' "$out" >"$OUT/diag-plant.txt"
    grep -q -x created <<<"$out" && DIAG_CREATED_TOMB=1
    grep -q -x planted <<<"$out"
}
diag_unplant() {
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f "$DIAG_TOMB/appos-smoke-tombstone_00" "$DIAG_TOMB/appos-smoke-link" \
        files/release-smoke/appos-smoke-secret 2>/dev/null || :
    [[ $DIAG_CREATED_TOMB == 1 ]] && "${DEVICE[@]}" exec-out run-as "$PACKAGE" rmdir "$DIAG_TOMB" 2>/dev/null || :
}
diag_step() {
    case $DATA_STEP in
        boot)
            data_record boot || { data_try 'boot record' 200; return 0; }
            grep -q '"result": *"pass"' "$OUT/boot.json" || { DATA_FAIL='the boot before the export did not complete (boot.json)'; return 0; }
            diag_plant || { DATA_FAIL="cannot plant the tombstone fixtures (diag-plant.txt)"; return 0; }
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" ls -la "$DIAG_TOMB" >"$OUT/diag-tombstones-device.txt" 2>&1 || :
            DIAG_NET_BEFORE=$(diag_net)
            [[ $DIAG_NET_BEFORE =~ ^[0-9]+\ [0-9]+$ ]] || DIAG_NET_BEFORE='0 0'
            data_obs net_before "$DIAG_NET_BEFORE"
            data_next panel ;;
        panel)
            if ui_dump; then
                ui_close_system_notice && return 0
                if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next settings; return 0; fi
                data_try guest_panel_toggle
            else
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                if (( DATA_DUMP_FAILS >= 3 )) && data_toggle_at; then data_next settings; return 0; fi
                data_try 'a UI dump'
            fi ;;
        settings) data_tap guest_tool_settings about ;;
        # M6-13 / M9-06: Settings & About grow past 1080px height in landscape: scroll to find both.
        about)
            if clip_find settings_about && ui_tap "$PACKAGE:id/settings_about"; then data_next export
            else data_try settings_about 5; fi ;;
        export)
            if clip_find about_export && ui_tap "$PACKAGE:id/about_export"; then data_next dialog
            else data_try about_export 5; fi ;;
        dialog)
            ui_dump || { data_try 'the export dialog'; return 0; }
            ui_find android:id/button1 >/dev/null || { data_try 'the export dialog'; return 0; }
            cp "$OUT/ui.xml" "$OUT/ui-diag-dialog.xml"
            local name listed=1
            for name in manifest.txt device.txt systems.txt instance.log last-run.json tombstones.txt; do
                ui_has_text "$name" || listed=0
            done
            data_obs dialog_listed "$listed"
            ui_find android:id/button3 >/dev/null && data_obs dialog_share 1 || data_obs dialog_share 0
            ui_tap android:id/button1 && data_next picker ;;
        picker)
            ui_dump || { data_try 'the picker'; return 0; }
            local label
            for label in SAVE Save 保存; do
                if ui_tap_picker_text "$label"; then data_next wait; return 0; fi
            done
            data_try "the picker's Save" ;;
        wait)
            data_record diag || { data_try 'diag.json' 60; return 0; }
            local name
            name=$(bash tools/py.sh -c 'import json,sys;print(json.load(open(sys.argv[1],encoding="utf-8")).get("name") or "")' \
                "$(native_path "$OUT/diag.json")" | tr -d '\r')
            [[ $name =~ ^appos-diag-[0-9]{8}-[0-9]{6}\.zip$ ]] || { DATA_FAIL="diag.json names no zip ($name)"; return 0; }
            DIAG_ZIP_PATH=/sdcard/Download/$name
            if ! "${DEVICE[@]}" shell test -f "$DIAG_ZIP_PATH"; then
                DIAG_ZIP_PATH=$("${DEVICE[@]}" shell find /sdcard/ -maxdepth 3 -name "${name%.zip}*.zip" 2>/dev/null | tr -d '\r' | head -n 1)
            fi
            [[ -n $DIAG_ZIP_PATH ]] || { DATA_FAIL="the saved $name is not under /sdcard"; return 0; }
            printf 'diag_zip=%s\n' "$DIAG_ZIP_PATH" >>"$OUT/env.txt"
            DIAG_NET_AFTER=$(diag_net)
            [[ $DIAG_NET_AFTER =~ ^[0-9]+\ [0-9]+$ ]] || DIAG_NET_AFTER='-1 -1'
            data_obs net_after "$DIAG_NET_AFTER"
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" ls -a files/diag >"$OUT/diag-dir.txt" 2>&1 || :
            mkdir -p loader/out
            "${DEVICE[@]}" pull "$DIAG_ZIP_PATH" loader/out/release-smoke-diag.zip >/dev/null 2>&1 ||
                { DATA_FAIL="cannot pull $DIAG_ZIP_PATH"; return 0; }
            diag_compose
            rm -f loader/out/release-smoke-diag.zip
            data_next done ;;
    esac
}
# diag: the App's record, the zip as the user would get it, and the walk's observations.
diag_compose() {
    local model
    model=$("${DEVICE[@]}" shell getprop ro.product.model | tr -d '\r')
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path loader/out/release-smoke-diag.zip)" \
        "$(native_path "$RESULT.part")" "$model" "$DIAG_SECRET" "$DIAG_TOMB_CONTENT" "$IMAGE_ID" <<'PY'
import hashlib
import json
import pathlib
import sys
import zipfile

out, zpath, result = map(pathlib.Path, sys.argv[1:4])
model, secret, content, image_id = sys.argv[4:8]
data = json.loads((out / "diag.json").read_text(encoding="utf-8"))
obs = {}
for line in (out / "data-observed.txt").read_text(encoding="utf-8").splitlines():
    key, _, value = line.partition("=")
    obs[key] = value
flags = {k: v == "1" for k, v in obs.items() if v in ("0", "1")}
def pair(text):
    try:
        rx, tx = (int(x) for x in text.split())
        return rx, tx
    except ValueError:
        return -1, -1
before, after = pair(obs.get("net_before", "")), pair(obs.get("net_after", ""))
blob = zpath.read_bytes()
flags["zip_sha256"] = hashlib.sha256(blob).hexdigest()
with zipfile.ZipFile(zpath) as z:
    names = z.namelist()
    texts = {n: z.read(n) for n in names}
listing = [f"{i.filename}\t{i.file_size}\t{i.compress_size}" for i in zipfile.ZipFile(zpath).infolist()]
(out / "diag-zip-listing.txt").write_text("\n".join(listing) + "\n", encoding="utf-8")
for name in ("manifest.txt", "device.txt", "systems.txt", "last-run.json", "tombstones.txt"):
    if name in texts:
        (out / f"diag-{name}").write_bytes(texts[name])
manifest = texts.get("manifest.txt", b"").decode("utf-8", "replace").splitlines()
device = texts.get("device.txt", b"").decode("utf-8", "replace").splitlines()
systems = texts.get("systems.txt", b"").decode("utf-8", "replace").splitlines()
tombs = [l.split("\t") for l in texts.get("tombstones.txt", b"").decode("utf-8", "replace").splitlines()]
flags["zip_entries"] = names
flags["manifest_ok"] = bool(manifest) and manifest[0] == "appos-diag 1"
flags["device_ok"] = f"build.model={model}" in device and any(l.startswith("page_size=") for l in device) \
    and any(l.startswith("uname.release=") for l in device) and any(l.startswith("mem.total_bytes=") for l in device) \
    and any(l.startswith("app.version_name=") for l in device)
flags["systems_ok"] = f"active={image_id}" in systems and any(l.startswith(f"{image_id}\t") for l in systems)
flags["log_present"] = len(texts.get("instance.log", b"")) > 0
if "last-run.json" in texts:
    try:
        lr = json.loads(texts["last-run.json"].decode("utf-8"))
        flags["last_run_ok"] = (
            isinstance(lr, dict)
            and lr.get("version") == 1
            and lr.get("image_id") == image_id
            and lr.get("outcome") == "completed"
            and lr.get("stage") == "boot_completed"
            and lr.get("reason") is None
            and isinstance(lr.get("app_version"), str)
            and bool(lr.get("app_version"))
        )
    except ValueError:
        flags["last_run_ok"] = False
else:
    flags["last_run_ok"] = False
if "selfcheck.json" in texts:
    try:
        json.loads(texts["selfcheck.json"].decode("utf-8"))
        flags["selfcheck_ok"] = True
    except ValueError:
        flags["selfcheck_ok"] = False
else:
    flags["selfcheck_ok"] = False
flags["tombstone_listed"] = any(len(t) == 4 and t[0] == "appos-smoke-tombstone_00" and t[3] == "file" for t in tombs)
flags["link_listed_as_link"] = any(len(t) == 4 and t[0] == "appos-smoke-link" and t[3] == "link" for t in tombs)
flags["no_secret"] = all(secret.encode() not in b for b in texts.values()) and secret.encode() not in blob
flags["no_tombstone_content"] = all(content.encode() not in b for b in texts.values())
flags["net_before"], flags["net_after"] = list(before), list(after)
flags["net_unchanged"] = before[0] >= 0 and before == after
data["observed"] = flags
result.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
PY
}
# devmode: the walk through Settings' developer mode, then this computer's adb through a
# forward to the port the page shows, the switch off, on again, the display's notice and
# the panel's Shut down. Observations go to data-observed.txt; devmode_compose makes the JSON.
DEV_PORT=
DEV_PORT2=
DEV_LOCAL=
DEV_SERIAL=
# A command with a time limit (macOS has no timeout(1)).
with_timeout() {
    local secs=$1
    shift
    perl -e 'alarm shift; exec @ARGV or exit 127' "$secs" "$@"
}
# The node with resource-id $1 in ui.xml: "checked enabled height class<TAB>text", or nothing.
ui_node() {
    bash tools/py.sh - "$(native_path "$OUT/ui.xml")" "$1" 2>/dev/null <<'PY'
import re
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    sys.exit(1)
for node in root.iter("node"):
    if node.get("resource-id") == sys.argv[2]:
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        h = int(m.group(4)) - int(m.group(2)) if m else -1
        print(node.get("checked"), node.get("enabled"), h, node.get("class", "") + "\t" + node.get("text", ""))
        sys.exit(0)
sys.exit(1)
PY
}
# The developer mode dialog in ui.xml: "risk alike" (1 or 0 each), or nothing when it is not up.
dev_dialog() {
    bash tools/py.sh - "$(native_path "$OUT/ui.xml")" 2>/dev/null <<'PY'
import re
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    sys.exit(1)
nodes = {n.get("resource-id"): n for n in root.iter("node")}
b1, b2, msg = nodes.get("android:id/button1"), nodes.get("android:id/button2"), nodes.get("android:id/message")
if b1 is None or b2 is None or msg is None:
    sys.exit(1)
text = msg.get("text", "")
risk = ("任何有网络权限的 App 都能连这个端口并拿到客户机的 root shell" in text
        or "any app on this phone with network access can connect to this port and get a root shell" in text)
def box(n):
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", n.get("bounds", ""))
    return (int(m.group(3)) - int(m.group(1)), int(m.group(4)) - int(m.group(2))) if m else (-1, -1)
# The same widget class, the same height, both enabled; 开启 not wider than twice 取消 (text length).
w1, h1 = box(b1)
w2, h2 = box(b2)
alike = (b1.get("class") == b2.get("class") and h1 == h2 and h1 > 0
         and b1.get("enabled") == b2.get("enabled") == "true" and 0 < w1 <= 2 * max(w2, 1))
print(int(risk), int(alike))
PY
}
# Listeners on port $2 in snapshot file $1: "netstat_count netstat_loopback_only proc_count proc_loopback_only proc_uid_ok".
dev_listeners() {
    bash tools/py.sh - "$(native_path "$1")" "$2" "$APP_UID" <<'PY'
import sys
path, port, uid = sys.argv[1], int(sys.argv[2]), sys.argv[3]
section = None
ns = []
proc = []
for line in open(path, encoding="utf-8", errors="replace"):
    line = line.rstrip("\n")
    if line.startswith("== "):
        section = line[3:]
        continue
    f = line.split()
    if section and section.startswith("netstat -ltn") and len(f) >= 6 and f[0].startswith("tcp") and f[-1] == "LISTEN":
        addr, _, p = f[3].rpartition(":")
        if p == str(port):
            ns.append(addr)
    if section in ("/proc/net/tcp", "/proc/net/tcp6") and len(f) >= 8 and f[0].endswith(":"):
        addr, _, p = f[1].partition(":")
        if f[3] == "0A" and int(p, 16) == port:
            proc.append((addr, f[7]))
loop = {"127.0.0.1", "::ffff:127.0.0.1"}
loop_hex = {"0100007F", "0000000000000000FFFF00000100007F"}
print(len(ns), int(bool(ns) and all(a in loop for a in ns)),
      len(proc), int(bool(proc) and all(a in loop_hex for a, _ in proc)),
      int(bool(proc) and all(u == uid for _, u in proc)))
PY
}
# Polls (2 s each) until port $1 has no listener, at most $2 polls; 0 once it is gone.
dev_wait_gone() {
    local i counts
    for ((i = 0; i < $2; i++)); do
        snapshot >"$OUT/netstat-devmode-$3.txt"
        counts=$(dev_listeners "$OUT/netstat-devmode-$3.txt" "$1") || counts=
        [[ $counts == "0 0 0 0 0" ]] && return 0
        sleep 2
    done
    return 1
}
DEV_POKE=
# The command's text on the Settings page, tapped: a touch with no effect (plain selectable
# text) that keeps the screen from timing out while this computer's adb works.
dev_poke() {
    [[ -n $DEV_POKE ]] || return 0
    "${DEVICE[@]}" shell input tap $DEV_POKE >/dev/null 2>&1 || :
}
# The guest's `id` through this computer's adb, once it answers (adb connect first); or nothing.
dev_guest_id() {
    local i out
    for ((i = 0; i < $1; i++)); do
        dev_poke
        with_timeout 15 "$ADB" connect "$DEV_SERIAL" >>"$OUT/devmode-adb.txt" 2>&1 || :
        if out=$(with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell id 2>>"$OUT/devmode-adb.txt" | tr -d '\r') &&
                [[ $out == uid=* ]]; then
            printf '%s\n' "$out"
            return 0
        fi
        with_timeout 10 "$ADB" disconnect "$DEV_SERIAL" >>"$OUT/devmode-adb.txt" 2>&1 || :
        sleep 2
    done
    return 1
}
# The adb part, all at once: listeners, forward, connect, id, model, root.
dev_host_checks() {
    local counts n1 l1 n2 l2 u2 out host_model guest_model
    snapshot >"$OUT/netstat-devmode-on.txt"
    counts=$(dev_listeners "$OUT/netstat-devmode-on.txt" "$DEV_PORT") || counts='0 0 0 0 0'
    read -r n1 l1 n2 l2 u2 <<<"$counts"
    data_obs listen_counts "$counts"
    # netstat must list it, on 127.0.0.1 only; /proc/net/tcp* (when shell may read it) agrees.
    if [[ $n1 -ge 1 && $l1 == 1 ]] && { [[ $n2 == 0 ]] || [[ $l2 == 1 ]]; }; then data_obs listen_loopback_only 1
    else data_obs listen_loopback_only 0; fi
    if [[ $n2 -ge 1 && $u2 == 1 ]] || [[ $n2 == 0 && $n1 -ge 1 ]]; then data_obs listen_app_uid 1
    else data_obs listen_app_uid 0; fi
    DEV_LOCAL=$(with_timeout 20 "${DEVICE[@]}" forward tcp:0 "tcp:$DEV_PORT" | tr -d '\r') || DEV_LOCAL=
    [[ $DEV_LOCAL =~ ^[0-9]+$ ]] || { DATA_FAIL="adb forward tcp:0 tcp:$DEV_PORT gave '$DEV_LOCAL'"; return 0; }
    DEV_SERIAL=127.0.0.1:$DEV_LOCAL
    printf 'forward=tcp:%s tcp:%s\n' "$DEV_LOCAL" "$DEV_PORT" >>"$OUT/env.txt"
    if out=$(dev_guest_id 10); then
        data_obs adb_connected 1
        data_obs guest_id "$out"
    else
        data_obs adb_connected 0
        DATA_FAIL='adb connect through the forward did not reach the guest (devmode-adb.txt)'
        return 0
    fi
    host_model=$("${DEVICE[@]}" shell getprop ro.product.model | tr -d '\r')
    guest_model=$(with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell getprop ro.product.model 2>>"$OUT/devmode-adb.txt" | tr -d '\r') || guest_model=
    data_obs host_model "$host_model"
    data_obs guest_model "$guest_model"
    if [[ -n $guest_model && $guest_model != "$host_model" ]]; then data_obs guest_not_host 1; else data_obs guest_not_host 0; fi
    with_timeout 30 "$ADB" -s "$DEV_SERIAL" root >>"$OUT/devmode-adb.txt" 2>&1 || :
    sleep 3
    local i
    for ((i = 0; i < 12; i++)); do
        with_timeout 10 "$ADB" disconnect "$DEV_SERIAL" >>"$OUT/devmode-adb.txt" 2>&1 || :
        if out=$(dev_guest_id 1) && [[ $out == uid=0\(* ]]; then break; fi
        out=
        sleep 3
    done
    data_obs root_id "${out:-none}"
}
dev_cleanup() {
    [[ -n $DEV_SERIAL ]] && { with_timeout 10 "$ADB" disconnect "$DEV_SERIAL" >>"$OUT/devmode-adb.txt" 2>&1 || :; }
    [[ -n $DEV_LOCAL ]] && { with_timeout 10 "${DEVICE[@]}" forward --remove "tcp:$DEV_LOCAL" >>"$OUT/devmode-adb.txt" 2>&1 || :; }
    return 0
}
# A fresh dump with no system notice over it (Android 17's App Compatibility dialog for a
# debuggable app can come up over any page): 1 when there is none, or a notice was closed.
dev_dump() {
    ui_dump || return 1
    if ui_close_system_notice; then sleep 1; return 1; fi
    return 0
}
# The switch's "checked enabled ..." from a fresh dump, or nothing.
dev_switch() {
    # Settings is taller than the screen (权限 and 外观 come first): scroll to it.
    clip_find devmode_switch || return 1
    ui_node "$PACKAGE:id/devmode_switch"
}
devmode_step() {
    local node checked enabled rest dialog risk alike text
    case $DATA_STEP in
        boot)
            data_record boot || { data_try 'boot record' 200; return 0; }
            if grep -q '"result": *"pass"' "$OUT/boot.json"; then data_next panel
            else DATA_FAIL='the boot before developer mode did not complete (boot.json)'; fi ;;
        panel)
            if ui_dump; then
                ui_close_system_notice && return 0
                if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next settings; return 0; fi
                data_try guest_panel_toggle
            else
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                if (( DATA_DUMP_FAILS >= 3 )) && data_toggle_at; then data_next settings; return 0; fi
                data_try 'a UI dump'
            fi ;;
        settings) data_tap guest_tool_settings initial ;;
        initial)
            node=$(dev_switch) || { data_try 'the developer mode switch'; return 0; }
            read -r checked enabled _ <<<"$node"
            cp "$OUT/ui.xml" "$OUT/ui-devmode-initial.xml"
            if [[ $checked == false ]]; then data_obs default_off 1; else data_obs default_off 0; fi
            if [[ $enabled == true ]]; then data_obs switch_enabled 1; else data_obs switch_enabled 0; fi
            ui_tap "$PACKAGE:id/devmode_switch" && data_next cancel_dialog ;;
        cancel_dialog)
            dev_dump || { data_try 'the developer mode dialog'; return 0; }
            dialog=$(dev_dialog) || { data_try 'the developer mode dialog'; return 0; }
            read -r risk alike <<<"$dialog"
            cp "$OUT/ui.xml" "$OUT/ui-devmode-dialog.xml"
            "${DEVICE[@]}" exec-out screencap -p >"$OUT/devmode-dialog.png" 2>/dev/null || :
            data_obs dialog_risk "$risk"
            data_obs dialog_buttons_alike "$alike"
            # 取消 first: it must stay off.
            ui_tap android:id/button2 && data_next after_cancel ;;
        after_cancel)
            node=$(dev_switch) || { data_try 'the switch after Cancel'; return 0; }
            ui_find android:id/button2 >/dev/null && { data_try 'the dialog to close'; return 0; }
            read -r checked _ <<<"$node"
            if [[ $checked == false ]] && ! ui_node "$PACKAGE:id/devmode_command" >/dev/null; then data_obs cancel_kept_off 1
            else data_obs cancel_kept_off 0; fi
            ui_tap "$PACKAGE:id/devmode_switch" && data_next confirm_dialog ;;
        confirm_dialog)
            dev_dump || { data_try 'the developer mode dialog'; return 0; }
            dev_dialog >/dev/null || { data_try 'the developer mode dialog'; return 0; }
            ui_tap android:id/button1 && data_next on ;;
        on)
            clip_find devmode_command || { data_try 'the page with the port'; return 0; }
            node=$(ui_node "$PACKAGE:id/devmode_command") || { data_try 'the adb connect command' 15; return 0; }
            text=${node#*$'\t'}
            [[ $text =~ ^adb\ connect\ 127\.0\.0\.1:([0-9]+)$ ]] || { DATA_FAIL="the page shows '$text'"; return 0; }
            DEV_PORT=${BASH_REMATCH[1]}
            data_obs port "$DEV_PORT"
            DEV_POKE=$(ui_find "$PACKAGE:id/devmode_command" | awk '{print $1, $2}') || DEV_POKE=
            cp "$OUT/ui.xml" "$OUT/ui-devmode-on.xml"
            "${DEVICE[@]}" exec-out screencap -p >"$OUT/devmode-on.png" 2>/dev/null || :
            dev_host_checks
            # The page changes once it is off: no more taps on where the command was.
            DEV_POKE=
            [[ -n $DATA_FAIL ]] && return 0
            clip_find devmode_switch && ui_tap "$PACKAGE:id/devmode_switch" && data_next off ;;
        off)
            node=$(dev_switch) || { data_try 'the switch after turning it off'; return 0; }
            read -r checked _ <<<"$node"
            [[ $checked == false ]] || { data_try 'the switch to show off' 10; return 0; }
            if ui_node "$PACKAGE:id/devmode_command" >/dev/null; then data_obs off_ui 0; else data_obs off_ui 1; fi
            if dev_wait_gone "$DEV_PORT" 10 off; then data_obs port_gone_after_off 1; else data_obs port_gone_after_off 0; fi
            # The connection made while it was on is gone, and a new one reaches nothing.
            if with_timeout 15 "$ADB" -s "$DEV_SERIAL" shell echo alive >>"$OUT/devmode-adb.txt" 2>&1; then data_obs existing_dropped 0
            else data_obs existing_dropped 1; fi
            with_timeout 10 "$ADB" disconnect "$DEV_SERIAL" >>"$OUT/devmode-adb.txt" 2>&1 || :
            if dev_guest_id 2 >/dev/null; then data_obs reconnect_refused 0; else data_obs reconnect_refused 1; fi
            clip_find devmode_switch && ui_tap "$PACKAGE:id/devmode_switch" && data_next again_dialog ;;
        again_dialog)
            dev_dump || { data_try 'the dialog, again'; return 0; }
            dev_dialog >/dev/null || { data_try 'the dialog, again'; return 0; }
            ui_tap android:id/button1 && data_next again_on ;;
        again_on)
            clip_find devmode_command || { data_try 'the port, again'; return 0; }
            node=$(ui_node "$PACKAGE:id/devmode_command") || { data_try 'the command, again' 15; return 0; }
            text=${node#*$'\t'}
            [[ $text =~ ^adb\ connect\ 127\.0\.0\.1:([0-9]+)$ ]] || { DATA_FAIL="the page shows '$text'"; return 0; }
            DEV_PORT2=${BASH_REMATCH[1]}
            data_obs port2 "$DEV_PORT2"
            "${DEVICE[@]}" shell input keyevent KEYCODE_BACK
            data_next banner ;;
        banner)
            if ! ui_dump; then
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                (( DATA_DUMP_FAILS < 6 )) || { DATA_FAIL='no UI dump of the display'; }
                return 0
            fi
            if ui_close_system_notice; then return 0; fi
            node=$(ui_node "$PACKAGE:id/devmode_banner") || { data_try 'the developer mode notice' 15; return 0; }
            text=${node#*$'\t'}
            cp "$OUT/ui.xml" "$OUT/ui-devmode-banner.xml"
            "${DEVICE[@]}" exec-out screencap -p >"$OUT/devmode-banner.png" 2>/dev/null || :
            if [[ $text == *"$DEV_PORT2"* ]] && [[ $text == *开发者模式已开* || $text == *"Developer mode is on"* ]]; then data_obs banner_seen 1
            else data_obs banner_seen 0; fi
            data_obs banner_text "$text"
            # The notification: posted when the App may post them, which the user decides.
            local allowed=0 posted=0
            # Only the App's own records are kept: the rest is the user's other apps'.
            "${DEVICE[@]}" shell dumpsys notification --noredact | tr -d '\r' |
                grep -F "pkg=$PACKAGE " >"$OUT/notifications.txt" 2>/dev/null || :
            # DevMode.NOTIFICATION is 0x6d09 = 27913.
            grep -q -E "pkg=$PACKAGE .*id=27913( |$)" "$OUT/notifications.txt" && posted=1
            # (From the file: grep -q in a pipe would fail the pipe under pipefail.)
            "${DEVICE[@]}" shell dumpsys package "$PACKAGE" | tr -d '\r' >"$OUT/package-after.txt" 2>&1 || :
            grep -q 'android.permission.POST_NOTIFICATIONS: granted=true' "$OUT/package-after.txt" && allowed=1
            data_obs notification_allowed "$allowed"
            data_obs notification_posted "$posted"
            if [[ $allowed == 0 || $posted == 1 ]]; then data_obs notification_ok 1; else data_obs notification_ok 0; fi
            data_next shut_panel ;;
        shut_panel)
            dev_dump || { data_try 'a UI dump'; return 0; }
            if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next shut; else data_try guest_panel_toggle; fi ;;
        shut) data_tap guest_shutdown shut_confirm ;;
        shut_confirm)
            dev_dump || { data_try 'the shutdown confirmation'; return 0; }
            ui_tap android:id/button1 && data_next shut_wait ;;
        shut_wait)
            if dev_wait_gone "$DEV_PORT2" 45 shutdown; then data_obs shutdown_port_gone 1; else data_obs shutdown_port_gone 0; fi
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" sh -c 'cat shared_prefs/*.xml 2>/dev/null' >"$OUT/shared-prefs.txt" 2>&1 || :
            if grep -q -i 'devmode\|developer' "$OUT/shared-prefs.txt"; then data_obs not_kept 0; else data_obs not_kept 1; fi
            devmode_compose
            data_next done ;;
    esac
}
# devmode: the boot record and the walk's observations, as one JSON for --verify.
devmode_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" <<'PY'
import json
import pathlib
import sys

out, result = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
boot = json.loads((out / "boot.json").read_text(encoding="utf-8"))
observed = {}
for line in (out / "data-observed.txt").read_text(encoding="utf-8").splitlines():
    key, _, value = line.partition("=")
    observed[key] = value
flags = {}
for key, value in observed.items():
    if key in ("port", "port2"):
        flags[key] = int(value) if value.isdigit() else value
    elif value in ("0", "1") and key not in ("listen_counts",):
        flags[key] = value == "1"
    else:
        flags[key] = value
data = {k: boot.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
need = ("default_off", "switch_enabled", "dialog_risk", "dialog_buttons_alike", "cancel_kept_off",
        "listen_loopback_only", "listen_app_uid", "adb_connected", "guest_not_host", "off_ui",
        "port_gone_after_off", "existing_dropped", "reconnect_refused", "banner_seen",
        "notification_ok", "shutdown_port_gone", "not_kept")
ok = all(flags.get(k) is True for k in need) and "uid=0(root)" in str(flags.get("root_id", ""))
data.update(check="devmode", result="pass" if ok else "fail", observed=flags)
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# install: three passes through the panel's "Install apps" (hello, split, noarm64); each
# pass's App records (install.json, install-open.json, by their seq) are kept per pass and
# install_compose makes the JSON. The picker's own dumps are never kept (the user's files).
INS_PHASE=hello
INS_SEQ=1
INS_PHASES=(hello split noarm64)
# The seq in the App's record $1 (files/release-smoke/$1.json) as $OUT/$1.json, or nothing.
ins_seq() {
    data_record "$1" || return 1
    bash tools/py.sh - "$(native_path "$OUT/$1.json")" 2>/dev/null <<'PY'
import json
import sys
print(json.load(open(sys.argv[1], encoding="utf-8")).get("seq", -1))
PY
}
# The picker's "Select" (either DocumentsUI package).
ins_select() {
    ui_tap com.google.android.documentsui:id/action_menu_select || ui_tap com.android.documentsui:id/action_menu_select
}
# A picker node by its exact text, scrolling the list a little every third miss.
ins_picker_tap() {
    if ui_tap_picker_text "$1"; then return 0; fi
    if (( DATA_TRIES % 3 == 2 )); then
        local w h
        read -r w h < <("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
        [[ -n $w ]] && "${DEVICE[@]}" shell input swipe "$((w / 2))" "$((h * 3 / 4))" "$((w / 2))" "$((h * 2 / 5))" 300
    fi
    return 1
}
ins_focus() { "${DEVICE[@]}" shell dumpsys window | tr -d '\r' | sed -n 's/.*mFocusedApp=ActivityRecord{[^ ]* [^ ]* \([^ }]*\).*/\1/p' | head -n 1; }
install_step() {
    local at seq node text
    case $DATA_STEP in
        boot)
            data_record boot || { data_try 'boot record' 200; return 0; }
            if grep -q '"result": *"pass"' "$OUT/boot.json"; then data_next panel
            else DATA_FAIL='the boot before the installs did not complete (boot.json)'; fi ;;
        panel)
            if ui_dump; then
                ui_close_system_notice && return 0
                if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next menu; return 0; fi
                data_try guest_panel_toggle
            else
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                if (( DATA_DUMP_FAILS >= 3 )) && data_toggle_at; then DATA_DUMP_FAILS=0; data_next menu; return 0; fi
                data_try 'a UI dump'
            fi ;;
        menu) data_tap guest_tool_install page ;;
        page) data_tap install_pick picker ;;
        picker)
            ui_dump || { data_try 'the picker'; return 0; }
            grep -q 'documentsui' "$OUT/ui.xml" || { data_try 'the picker'; return 0; }
            case $INS_PHASE in
                hello) ins_picker_tap appos-test-hello.apk && data_next record && return 0 ;;
                noarm64) ins_picker_tap appos-test-noarm64.apk && data_next record && return 0 ;;
                split) ins_picker_tap appos-test-split && data_next split_first && return 0 ;;
            esac
            data_try "the $INS_PHASE file in the picker" ;;
        split_first)
            ui_dump || { data_try 'the split folder'; return 0; }
            at=$(ui_find_picker_text base.apk) || { data_try 'base.apk in the split folder'; return 0; }
            read -r X Y <<<"$at"
            # A long press starts the picker's selection.
            "${DEVICE[@]}" shell input swipe "$X" "$Y" "$X" "$Y" 900
            printf '%s long-press picker "base.apk" at %s %s\n' "$(date +%T)" "$X" "$Y" >>"$OUT/ui-steps.txt"
            data_next split_rest ;;
        split_rest)
            ui_dump || { data_try 'the selection'; return 0; }
            grep -q -E '1 selected|已选择 1|1 项' "$OUT/ui.xml" || { data_try 'the first selection'; return 0; }
            ui_tap_picker_text split_config.arm64_v8a.apk && data_next split_last || data_try 'split_config.arm64_v8a.apk' ;;
        split_last)
            ui_dump || { data_try 'the selection'; return 0; }
            grep -q -E '2 selected|已选择 2|2 项' "$OUT/ui.xml" || { data_try 'the second selection'; return 0; }
            ui_tap_picker_text split_config.zh.apk && data_next split_select || data_try 'split_config.zh.apk' ;;
        split_select)
            ui_dump || { data_try 'the selection'; return 0; }
            grep -q -E '3 selected|已选择 3|3 项' "$OUT/ui.xml" || { data_try 'three selected'; return 0; }
            ins_select && data_next record ;;
        record)
            seq=$(ins_seq install) || { data_try 'the install record' 60; return 0; }
            [[ $seq == "$INS_SEQ" ]] || { data_try "install record $INS_SEQ" 60; return 0; }
            cp "$OUT/install.json" "$OUT/install-$INS_PHASE.json"
            data_next result ;;
        result)
            ui_dump || { data_try 'the install page'; return 0; }
            node=$(ui_node "$PACKAGE:id/install_message") || { data_try 'the install message'; return 0; }
            text=${node#*$'\t'}
            [[ -n $text ]] || { data_try 'the install message'; return 0; }
            data_obs "${INS_PHASE}_page_message" "$text"
            cp "$OUT/ui.xml" "$OUT/ui-install-$INS_PHASE.xml"
            if [[ $INS_PHASE == noarm64 ]]; then
                install_compose
                data_next done
                return 0
            fi
            ui_tap "$PACKAGE:id/install_open" && data_next opened || data_try 'the Open button' ;;
        opened)
            seq=$(ins_seq install-open) || { data_try 'the open record' 60; return 0; }
            [[ $seq == "$INS_SEQ" ]] || { data_try "open record $INS_SEQ" 60; return 0; }
            cp "$OUT/install-open.json" "$OUT/install-open-$INS_PHASE.json"
            sleep 2
            text=$(ins_focus)
            data_obs "${INS_PHASE}_focus_after_open" "$text"
            "${DEVICE[@]}" exec-out screencap -p >"$OUT/install-open-$INS_PHASE.png" 2>/dev/null || :
            if [[ $INS_PHASE == hello ]]; then INS_PHASE=split; else INS_PHASE=noarm64; fi
            INS_SEQ=$((INS_SEQ+1))
            data_next panel ;;
    esac
}
# install: the passes' records and what the pages showed, as one JSON for --verify.
install_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" <<'PY'
import json
import pathlib
import re
import sys

out, result = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
def load(name):
    try:
        return json.loads((out / name).read_text(encoding="utf-8"))
    except Exception:
        return {}
boot = load("boot.json")
page = {}
for line in (out / "data-observed.txt").read_text(encoding="utf-8").splitlines():
    key, _, value = line.partition("=")
    page[key] = value
hello, hello_open = load("install-hello.json"), load("install-open-hello.json")
split, split_open = load("install-split.json"), load("install-open-split.json")
noarm = load("install-noarm64.json")
def installed(rec, pkg, step):
    g = rec.get("guest") or {}
    return (rec.get("result") == "pass" and rec.get("kind") == "OK" and rec.get("package") == pkg
            and rec.get("pm_step") == step and g.get("pm_list") == "package:" + pkg)
def opened(rec, pkg):
    comp = pkg + "/.Main"
    return (rec.get("result") == "pass" and rec.get("component") == comp and rec.get("am_exit") == 0
            and comp in str(rec.get("guest_resumed", "")) and re.fullmatch(r"[0-9]+( [0-9]+)*", str(rec.get("guest_pid", ""))) is not None)
paths = (split.get("guest") or {}).get("pm_path") or []
names = sorted(p.rsplit("/", 1)[-1] for p in paths if isinstance(p, str))
msg = page.get("noarm64_page_message", "")
obs = {
    "hello_installed": installed(hello, "dev.appos.p0.hello", "install"),
    "hello_one_path": len((hello.get("guest") or {}).get("pm_path") or []) == 1,
    "hello_opened": opened(hello_open, "dev.appos.p0.hello"),
    "hello_back_to_display": page.get("hello_focus_after_open") == "com.jacksonlin.labs.appos/.Main",
    "split_installed": installed(split, "dev.appos.testsplit", "install-commit"),
    "split_three_paths": names == ["base.apk", "split_config.arm64_v8a.apk", "split_config.zh.apk"],
    "split_opened": opened(split_open, "dev.appos.testsplit"),
    "noarm64_refused": noarm.get("result") == "fail" and noarm.get("kind") == "CHECK",
    "noarm64_page_says_why": ("64" in msg and "armeabi-v7a" in msg and msg == noarm.get("message")),
    "stages_cleaned": all(r.get("cleaned") is True for r in (hello, split, noarm))
                      and all((r.get("guest") or {}).get("stage_left") is False for r in (hello, split)),
    "hello_step": hello.get("pm_step"), "split_step": split.get("pm_step"),
    "noarm64_problem": noarm.get("problem"),
    "split_back_to_display": page.get("split_focus_after_open") == "com.jacksonlin.labs.appos/.Main",
    "noarm64_page_message": msg,
    "guest_log_hello": hello_open.get("guest_log", ""), "guest_log_split": split_open.get("guest_log", ""),
}
data = {k: boot.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
need = [k for k, v in obs.items() if isinstance(v, bool) and k != "split_back_to_display"]
ok = all(obs[k] for k in need) and obs["hello_step"] == "install" and obs["split_step"] == "install-commit" \
    and obs["noarm64_problem"] == "NO_ARM64"
data.update(check="install", result="pass" if ok else "fail", observed=obs)
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# agent (M7-04): two boots, each waited for through the App's record files/release-smoke/agent.json
# (written as the install and the link go: "pending", then "pass" or "fail" once the guest's
# default network was read); between them the upgrade APK over the App.
AGENT_PHASE=1
AGENT_UPGRADED=0
# The App's record as $OUT/agent-record.json ($OUT/agent.json is this check's result), once it
# is whole JSON and final for this boot: the install failed, or the default network was read.
agent_record() {
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat files/release-smoke/agent.json >"$OUT/agent-record.part" 2>/dev/null || :
    [[ -s "$OUT/agent-record.part" ]] || return 1
    bash tools/py.sh - "$(native_path "$OUT/agent-record.part")" 2>/dev/null <<'PY' || return 1
import json
import sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if d.get("install") == "fail" or d.get("default_network") not in (None, "") else 1)
PY
    mv -f "$OUT/agent-record.part" "$OUT/agent-record.json"
}
agent_step() {
    local name
    case $DATA_STEP in
        boot)
            agent_record || { data_try "the agent record of boot $AGENT_PHASE with the guest's default network" 300; return 0; }
            if [[ $AGENT_PHASE == 1 ]]; then name=agent-first.json; else name=agent-second.json; fi
            mv -f "$OUT/agent-record.json" "$OUT/$name"
            if [[ $AGENT_PHASE == 1 ]]; then data_next upgrade; else agent_compose; data_next done; fi ;;
        upgrade)
            "${DEVICE[@]}" shell am force-stop "$PACKAGE" || :
            "${DEVICE[@]}" shell input keyevent KEYCODE_HOME || :
            if ! "${DEVICE[@]}" install -r "$AGENT_UP_APK" >"$OUT/install-upgrade.txt" 2>&1; then
                DATA_FAIL="the upgrade APK did not install (install-upgrade.txt)"; return 0
            fi
            AGENT_UPGRADED=1
            "${DEVICE[@]}" shell dumpsys package "$PACKAGE" | tr -d '\r' | grep -m 1 -E '^ *versionCode=' >"$OUT/upgrade-version.txt" || :
            grep -q "versionCode=$((AGENT_CODE + 1)) " "$OUT/upgrade-version.txt" ||
                { DATA_FAIL="the installed App is not versionCode $((AGENT_CODE + 1)) (upgrade-version.txt)"; return 0; }
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -rf files/release-smoke || :
            AGENT_PHASE=2
            LAST_START=$SECONDS
            "${DEVICE[@]}" shell am start -W "${START[@]}" >>"$OUT/start.txt" 2>&1 || :
            data_next boot ;;
    esac
}
agent_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" "$AGENT_CODE" <<'PY'
import json
import pathlib
import sys

out, result, code = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3])
def load(name):
    try:
        return json.loads((out / name).read_text(encoding="utf-8"))
    except Exception:
        return {}
keys = ("install", "action", "installed_before", "bundled", "started", "error", "hello_version",
        "registered", "validated", "links", "bad", "default_network", "guest_private_dns_mode",
        "guest_probe_http", "guest_probe_https", "probe_http", "probe_https")
first, second = load("agent-first.json"), load("agent-second.json")
data = {k: second.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
data["first"] = {k: first.get(k) for k in keys}
data["second"] = {k: second.get(k) for k in keys}
data["version_code"] = code
ok = (first.get("result") == "pass" and second.get("result") == "pass"
      and first.get("action") == "install" and second.get("action") == "upgrade")
data.update(check="agent", result="pass" if ok else "fail")
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# clipboard (M6-11): the walk through Settings (the two switches and developer mode, which is
# how this computer reaches the guest's adbd), then rounds of one copy each way with the
# helper research/m6/m6-11/cliptool/AppOSClipTool.java run by app_process as the shell user on
# the host and in the guest. The helper prints only a length and a SHA-256: no clip's text
# reaches a log here, and the only texts ever set are this run's synthetic strings (the host's
# own clip is overwritten before the App starts, so nothing of the user's is read).
CLIP_JAR=
CLIP_TOOL=/data/local/tmp/appos-cliptool.jar
CLIP_NONCE=$RANDOM$RANDOM
CLIP_ROUND=
CLIP_PHASE=
clip_build() {
    local dir="$OUT/cliptool"
    mkdir -p "$dir/cls"
    (
        source tools/android-env.sh >/dev/null
        "$JAVA_HOME/bin/javac" -source 8 -target 8 -Xlint:-options -encoding UTF-8 -d "$dir/cls" \
            -classpath "$APPOS_JAR" research/m6/m6-11/cliptool/AppOSClipTool.java &&
        "$APPOS_BUILD_TOOLS/d8" --min-api 34 --lib "$APPOS_JAR" --output "$dir/appos-cliptool.jar" "$dir"/cls/*.class
    ) >"$dir/build.txt" 2>&1 || return 1
    CLIP_JAR="$dir/appos-cliptool.jar"
}
# The helper on the host ($1 = host) or in the guest ($1 = guest), the rest its arguments.
clip_tool() {
    local where=$1
    shift
    if [[ $where == host ]]; then
        with_timeout 20 "${DEVICE[@]}" shell CLASSPATH=$CLIP_TOOL app_process /system/bin AppOSClipTool "$@" | tr -d '\r'
    else
        with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell CLASSPATH=$CLIP_TOOL app_process /system/bin AppOSClipTool "$@" 2>>"$OUT/clipboard-adb.txt" | tr -d '\r'
    fi
}
clip_text() { printf 'AppOS 剪贴板 smoke %s %s %s' "$1" "$2" "$CLIP_NONCE"; }
clip_sha() { printf '%s' "$1" | bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'; }
clip_set() { clip_tool "$1" set "$(printf '%s' "$2" | base64 | tr -d '\n')" >>"$OUT/clipboard-tool.txt"; }
# Polls $1's clip for text $2, $3 polls 1 s apart: 0 once it holds it.
clip_wait() {
    local want got i
    want=$(clip_sha "$2")
    for ((i = 0; i < $3; i++)); do
        got=$(clip_tool "$1" get) || got=
        [[ $got == *"sha256=$want" ]] && return 0
        sleep 1
    done
    return 1
}
# Clipboard lines so far: the service's (instance.log) and the App's (logcat), as "service app".
clip_lines() {
    local s a
    s=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/instance.log" 2>/dev/null | grep -a -c 'appos-kernel: clipboard:') || s=0
    a=$("${DEVICE[@]}" logcat -d -v brief -T "$LOG_SINCE" -s M1 2>/dev/null | grep -a -c ' clipboard: ') || a=0
    printf '%s %s\n' "$s" "$a"
}
# One round: the guest copies, the host's clip is polled; the host copies (the App on top),
# the guest's clip is polled. $2 and $3: 1 when that direction should arrive (then up to 20 s),
# 0 when it should not (then 10 s of it staying away). Observations <round>_g2h, <round>_h2g:
# 1 when what happened is what was expected.
clip_round() {
    local round=$1 g2h=$2 h2g=$3 text arrived
    # The rounds take a minute or so: keep the host's screen on (a system key, not the App's).
    "${DEVICE[@]}" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || :
    text=$(clip_text "$round" g2h)
    clip_set guest "$text" || :
    if clip_wait host "$text" "$( ((g2h)) && echo 20 || echo 10)"; then arrived=1; else arrived=0; fi
    data_obs "${round}_g2h_arrived" "$arrived"
    if [[ $arrived == "$g2h" ]]; then data_obs "${round}_g2h" 1; else data_obs "${round}_g2h" 0; fi
    text=$(clip_text "$round" h2g)
    clip_set host "$text" || :
    if [[ $round == both ]]; then
        sleep 1
        "${DEVICE[@]}" exec-out screencap -p >"$OUT/clipboard-h2g-1s.png" 2>/dev/null || :
    fi
    if clip_wait guest "$text" "$( ((h2g)) && echo 20 || echo 10)"; then arrived=1; else arrived=0; fi
    data_obs "${round}_h2g_arrived" "$arrived"
    if [[ $arrived == "$h2g" ]]; then data_obs "${round}_h2g" 1; else data_obs "${round}_h2g" 0; fi
}
# One swipe on the Settings page: $1 = down (towards the page's end) or up.
clip_scroll() {
    local w h
    read -r w h < <("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
    [[ -n $w ]] || return 0
    # M7-06: with the host's auto-rotate on, Settings can be in landscape (Pixel 5 lying on its
    # side): wm size is the portrait size, so the sides are swapped for a quarter turn.
    # (Read whole first: grep -q ending a pipe early fails it under pipefail.)
    local rot
    rot=$("${DEVICE[@]}" shell dumpsys window displays 2>/dev/null | tr -d '\r' | sed -n 's/.*mCurrentRotation=\(ROTATION_[0-9]*\).*/\1/p' | head -n 1) || rot=
    if [[ $rot == ROTATION_90 || $rot == ROTATION_270 ]]; then
        local t=$w; w=$h; h=$t
    fi
    if [[ $1 == down ]]; then "${DEVICE[@]}" shell input swipe $((w / 2)) $((h * 3 / 4)) $((w / 2)) $((h / 4)) 400
    else "${DEVICE[@]}" shell input swipe $((w / 2)) $((h / 4)) $((w / 2)) $((h * 3 / 4)) 400; fi
    sleep 1
}
# A fresh dump of Settings with the App's control $1 on screen (scrolling down, then up): 0 then.
clip_find() {
    local i
    for ((i = 0; i < 10; i++)); do
        dev_dump || { sleep 1; continue; }
        ui_find "$PACKAGE:id/$1" >/dev/null && return 0
        if (( i < 4 )); then clip_scroll down; else clip_scroll up; fi
    done
    return 1
}
# Settings' switch $1 (clipboard_to_guest / clipboard_to_host) checked: "true" / "false".
clip_switch() {
    local node
    node=$(ui_node "$PACKAGE:id/$1") || return 1
    printf '%s\n' "${node%% *}"
}
# Taps switch $1 until it shows $2, on the Settings page.
clip_set_switch() {
    local now i
    for ((i = 0; i < 5; i++)); do
        clip_find "$1" || continue
        now=$(clip_switch "$1") || { sleep 1; continue; }
        [[ $now == "$2" ]] && return 0
        ui_tap "$PACKAGE:id/$1"
        sleep 1
    done
    return 1
}
# From the display to Settings: the panel, its Settings.
clip_to_settings() {
    local i fails=0
    for ((i = 0; i < 15; i++)); do
        if ! dev_dump; then
            # uiautomator cannot always dump the display's window: the panel's button by position.
            fails=$((fails+1))
            (( fails % 3 == 0 )) && data_toggle_at
            sleep 2
            continue
        fi
        if ui_find "$PACKAGE:id/settings_topbar" >/dev/null ||
                ui_find "$PACKAGE:id/data_clear_all" >/dev/null || ui_find "$PACKAGE:id/devmode_switch" >/dev/null ||
                ui_find "$PACKAGE:id/clipboard_to_guest" >/dev/null || ui_find "$PACKAGE:id/settings_about" >/dev/null; then
            return 0
        fi
        ui_tap "$PACKAGE:id/guest_tool_settings" || ui_tap "$PACKAGE:id/guest_panel_toggle" || :
        sleep 2
    done
    return 1
}
# Back to the display, and .Main focused again.
clip_to_display() {
    local i
    "${DEVICE[@]}" shell input keyevent KEYCODE_BACK || :
    for ((i = 0; i < 10; i++)); do
        sleep 1
        [[ $(ins_focus) == "$PACKAGE/.Main" ]] && { sleep 2; return 0; }
    done
    return 1
}
clipboard_step() {
    local node checked text a b
    case $DATA_STEP in
        boot)
            data_record boot || { data_try 'boot record' 200; return 0; }
            if grep -q '"result": *"pass"' "$OUT/boot.json"; then data_next panel
            else DATA_FAIL='the boot before the clipboard check did not complete (boot.json)'; fi ;;
        panel)
            if ui_dump; then
                ui_close_system_notice && return 0
                "${DEVICE[@]}" exec-out screencap -p >"$OUT/clipboard-display.png" 2>/dev/null || :
                if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next settings; return 0; fi
                data_try guest_panel_toggle
            else
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                if (( DATA_DUMP_FAILS >= 3 )) && data_toggle_at; then data_next settings; return 0; fi
                data_try 'a UI dump'
            fi ;;
        settings) data_tap guest_tool_settings switches ;;
        switches)
            clip_find clipboard_to_host || { data_try 'the clipboard switches' 5; return 0; }
            # The last switch's sentence may be under the page's edge: one more swipe, two dumps.
            cp "$OUT/ui.xml" "$OUT/ui-clipboard-settings.xml"
            "${DEVICE[@]}" exec-out screencap -p >"$OUT/clipboard-settings.png" 2>/dev/null || :
            a=$(clip_switch clipboard_to_guest) || a=missing
            b=$(clip_switch clipboard_to_host) || b=missing
            clip_scroll down
            dev_dump && cp "$OUT/ui.xml" "$OUT/ui-clipboard-settings-2.xml"
            if [[ $a == true && $b == true ]]; then data_obs default_on_both 1; else data_obs default_on_both 0; fi
            text=$(cat "$OUT/ui-clipboard-settings.xml" "$OUT/ui-clipboard-settings-2.xml" 2>/dev/null)
            if { [[ $text == *包括口令* && $text == *客户机里处于前台的应用读得到* && $text == *客户机里的应用可以改写手机的剪贴板* ]]; } ||
                    { [[ $text == *"passwords included"* && $text == *"can change the phone"* ]]; }; then
                data_obs privacy_texts 1
            else data_obs privacy_texts 0; fi
            data_next dev_switch ;;
        dev_switch)
            # Developer mode: this computer's way to the guest's adbd (as devmode does).
            clip_find devmode_switch || { data_try 'the developer mode switch' 5; return 0; }
            if ui_node "$PACKAGE:id/devmode_command" >/dev/null; then data_next dev_on; return 0; fi
            if ui_tap "$PACKAGE:id/devmode_switch"; then data_next dev_dialog; else data_try 'the developer mode switch'; fi ;;
        dev_dialog)
            dev_dump || { data_try 'the developer mode dialog'; return 0; }
            dev_dialog >/dev/null || { data_try 'the developer mode dialog'; return 0; }
            if ui_tap android:id/button1; then data_next dev_on; else data_try 'the dialog button'; fi ;;
        dev_on)
            clip_find devmode_command || { data_try 'the page with the port' 15; return 0; }
            node=$(ui_node "$PACKAGE:id/devmode_command") || { data_try 'the adb connect command' 15; return 0; }
            text=${node#*$'\t'}
            [[ $text =~ ^adb\ connect\ 127\.0\.0\.1:([0-9]+)$ ]] || { DATA_FAIL="the page shows '$text'"; return 0; }
            DEV_PORT=${BASH_REMATCH[1]}
            DEV_POKE=$(ui_find "$PACKAGE:id/devmode_command" | awk '{print $1, $2}') || DEV_POKE=
            DEV_LOCAL=$(with_timeout 20 "${DEVICE[@]}" forward tcp:0 "tcp:$DEV_PORT" | tr -d '\r') || DEV_LOCAL=
            [[ $DEV_LOCAL =~ ^[0-9]+$ ]] || { DATA_FAIL="adb forward tcp:0 tcp:$DEV_PORT gave '$DEV_LOCAL'"; return 0; }
            DEV_SERIAL=127.0.0.1:$DEV_LOCAL
            if text=$(dev_guest_id 10 2>/dev/null); then data_obs guest_id "$text"
            else DATA_FAIL='adb connect through the forward did not reach the guest (devmode-adb.txt)'; return 0; fi
            DEV_POKE=
            with_timeout 30 "$ADB" -s "$DEV_SERIAL" push "$CLIP_JAR" "$CLIP_TOOL" >>"$OUT/clipboard-adb.txt" 2>&1 || :
            text=$(clip_tool guest probe) || text=
            printf 'guest %s\n' "$text" >>"$OUT/clipboard-tool.txt"
            if [[ $text == *setPrimaryClip* ]]; then data_obs tool_guest 1; else data_obs tool_guest 0; DATA_FAIL='the helper does not run in the guest'; return 0; fi
            clip_to_display || { DATA_FAIL='.Main is not focused after Settings'; return 0; }
            data_next round_both ;;
        round_both)
            clip_round both 1 1
            # P0-17: once both copies are through, no frame keeps going round.
            sleep 5
            a=$(clip_lines)
            sleep 8
            b=$(clip_lines)
            data_obs lines_settled "$a"
            data_obs lines_later "$b"
            if [[ $a == "$b" ]]; then data_obs no_loop 1; else data_obs no_loop 0; fi
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/instance.log" 2>/dev/null |
                grep -a 'appos-kernel: clipboard:' >"$OUT/clipboard-service.txt" || :
            clip_to_settings || { DATA_FAIL='Settings again'; return 0; }
            clip_set_switch clipboard_to_guest false || { DATA_FAIL='phone → guest would not turn off'; return 0; }
            clip_to_display || { DATA_FAIL='.Main is not focused after Settings'; return 0; }
            data_next round_h2g_off ;;
        round_h2g_off)
            clip_round h2g_off 1 0
            clip_to_settings || { DATA_FAIL='Settings again'; return 0; }
            clip_set_switch clipboard_to_guest true || { DATA_FAIL='phone → guest would not turn on'; return 0; }
            clip_set_switch clipboard_to_host false || { DATA_FAIL='guest → phone would not turn off'; return 0; }
            clip_to_display || { DATA_FAIL='.Main is not focused after Settings'; return 0; }
            data_next round_g2h_off ;;
        round_g2h_off)
            clip_round g2h_off 0 1
            # Both off: the App closes its stream; both on again: it opens a new one.
            clip_to_settings || { DATA_FAIL='Settings again'; return 0; }
            clip_set_switch clipboard_to_guest false || { DATA_FAIL='phone → guest would not turn off'; return 0; }
            sleep 3
            if "${DEVICE[@]}" logcat -d -v brief -T "$LOG_SINCE" -s M1 2>/dev/null | grep -a -q 'clipboard: stream closed (both directions off)'; then
                data_obs both_off_closed 1
            else data_obs both_off_closed 0; fi
            clip_set_switch clipboard_to_guest true || { DATA_FAIL='phone → guest would not turn on'; return 0; }
            clip_set_switch clipboard_to_host true || { DATA_FAIL='guest → phone would not turn on'; return 0; }
            sleep 3
            # (The logcat buffer rotates: what counts is an open after the close, not how many.)
            if "${DEVICE[@]}" logcat -d -v brief -T "$LOG_SINCE" -s M1 2>/dev/null | tr -d '\r' |
                    awk '/clipboard: stream closed \(both directions off\)/ { c = 1; o = 0 } c && /clipboard: stream open/ { o = 1 } END { exit !o }'; then
                data_obs reopened 1
            else data_obs reopened 0; fi
            dev_dump && cp "$OUT/ui.xml" "$OUT/ui-clipboard-settings-end.xml" || :
            clip_to_display || { DATA_FAIL='.Main is not focused after Settings'; return 0; }
            data_next round_again ;;
        round_again)
            clip_round again 1 1
            "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/instance.log" 2>/dev/null |
                grep -a 'appos-kernel: clipboard:' >"$OUT/clipboard-service.txt" || :
            "${DEVICE[@]}" logcat -d -v threadtime -T "$LOG_SINCE" -s M1 2>/dev/null | tr -d '\r' | grep -a ' clipboard: ' >"$OUT/clipboard-app.txt" || :
            clipboard_compose
            data_next done ;;
    esac
}
clip_cleanup() {
    [[ -n $DEV_SERIAL ]] && { with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell rm -f "$CLIP_TOOL" >/dev/null 2>&1 || :; }
    dev_cleanup
    "${DEVICE[@]}" shell rm -f "$CLIP_TOOL" >/dev/null 2>&1 || :
}
# clipboard: the boot record and the walk's observations, as one JSON for --verify.
clipboard_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" <<'PY'
import json
import pathlib
import sys

out, result = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
boot = json.loads((out / "boot.json").read_text(encoding="utf-8"))
flags = {}
for line in (out / "data-observed.txt").read_text(encoding="utf-8").splitlines():
    key, _, value = line.partition("=")
    if value in ("0", "1") and not key.endswith("_arrived"):
        flags[key] = value == "1"
    else:
        flags[key] = value
data = {k: boot.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
need = ("default_on_both", "privacy_texts", "tool_host", "tool_guest", "both_g2h", "both_h2g", "no_loop",
        "h2g_off_g2h", "h2g_off_h2g", "g2h_off_g2h", "g2h_off_h2g", "both_off_closed", "reopened",
        "again_g2h", "again_h2g")
ok = all(flags.get(k) is True for k in need)
data.update(check="clipboard", result="pass" if ok else "fail", observed=flags)
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# background (M6-12, docs/12 sections 9.2, 9.5, docs/11 F-RUN-04, F-RUN-05; P0-08's template,
# research/p0/08-background-*): 后台继续运行 back at its default (on); the same boot; through the
# panel's Settings the switch (on, the sentence under it) and developer mode, this computer's
# way to the guest's adbd (as clipboard does), adb root, and a heartbeat in the guest: its
# epoch second once a second into /metadata/appos-smoke-hb, which the host reads as the App
# (files/guest/rw/metadata, run-as), whatever the adb link does meanwhile. Then two rounds of
# HOME, the host's Settings and Dialer started on top (Android 14 freezes the App only once it
# is no longer the most recent task), APPOS_SMOKE_BG_SECS (600) behind them, the App started
# again from its icon: "on" (the App's specialUse foreground service up, dumpsys) has no gap
# over 3 s in the heartbeat; then the switch off (the sentence about the pause; the service
# gone) and "off" has a gap of 60 s or more and the guest's next heartbeat within 10 s of the
# return. In both, none of the guest's core processes (init, the service, zygote, system_server,
# init's native daemons) is gone, and the host logged no kill of the App's processes (CR
# M6-12-1; the guest's own app processes come and go). Each return also has the App's
# WAKEUP for the guest in its log (away over 60 s). The samples (process state, frozen) are
# the App's own lines of dumpsys; no screenshot is taken while other apps are in front.
BG_SECS=${APPOS_SMOKE_BG_SECS:-600}
BG_HB="files/$GUEST_ROOT/rw/metadata/appos-smoke-hb"
bg_now() { "${DEVICE[@]}" shell date +%s | tr -d '\r'; }
bg_procs() { "${DEVICE[@]}" shell ps -A -o UID | tr -d '\r ' | grep -c -x "$APP_UID" || :; }
# The App uid's processes, "pid ppid name" (the guest's, as the host sees them).
bg_ps() { "${DEVICE[@]}" shell ps -A -o PID,PPID,UID,NAME | tr -d '\r' | awk -v u="$APP_UID" '$3 == u { print $1, $2, $4 }' || :; }
bg_lines() { "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "$BG_HB" 2>/dev/null | grep -c -E '^[0-9]+$' || :; }
# 1 when the App's InstanceService is up as a specialUse (0x40000000) foreground service.
bg_fgs() {
    "${DEVICE[@]}" shell dumpsys activity services "$PACKAGE" | tr -d '\r' >"$OUT/background-$1-services.txt" || :
    # Its record runs from its ServiceRecord line to the next one.
    # (Android 17 writes "InstanceService c:com.jacksonlin.labs.appos}" and "types=0x40000000".)
    if awk '/\* ServiceRecord\{/ { inside = ($0 ~ /com\.jacksonlin\.labs\.appos\/\.InstanceService[ }]/) }
            inside && /isForeground=true .*types=(0x)?40000000/ { found = 1 } END { exit !found }' \
            "$OUT/background-$1-services.txt"; then echo 1; else echo 0; fi
}
bg_sample() {
    {
        printf '=== %s %s at %s\n' "$1" "$2" "$(date +%T)"
        "${DEVICE[@]}" shell dumpsys activity processes "$PACKAGE" | tr -d '\r' |
            grep -E 'ProcessRecord\{[^}]*com\.jacksonlin\.labs\.appos|curProcState=|isFrozen=' | head -n 6 || :
        printf 'app uid processes: %s\n' "$(bg_procs)"
        "${DEVICE[@]}" shell dumpsys power | tr -d '\r' | grep -E 'mWakefulness=' | head -n 1 || :
    } >>"$OUT/background-samples.txt"
}
# One round, $1 = on or off: HOME, two apps on top, BG_SECS, back; the observations <mode>_*.
bg_round() {
    local mode=$1 t_home t_ret procs0 procs1 n0 n s0 answer=-1 since line elapsed sample
    since=$("${DEVICE[@]}" shell "date '+%m-%d %H:%M:%S.000'" | tr -d '\r')
    if [[ $mode == on ]]; then data_obs on_fgs "$(bg_fgs on)"
    else if [[ $(bg_fgs off) == 0 ]]; then data_obs off_fgs_gone 1; else data_obs off_fgs_gone 0; fi; fi
    procs0=$(bg_procs)
    bg_ps >"$OUT/background-$mode-ps-before.txt"
    bg_sample "$mode" before
    t_home=$(bg_now)
    "${DEVICE[@]}" shell input keyevent KEYCODE_HOME
    sleep 2
    "${DEVICE[@]}" shell am start -a android.settings.SETTINGS >/dev/null 2>&1 || :
    sleep 3
    "${DEVICE[@]}" shell am start -a android.intent.action.DIAL >/dev/null 2>&1 || :
    sleep 2
    printf '%s %s: HOME at %s (device), pushed behind Settings and Dialer\n' "$(date +%T)" "$mode" "$t_home" >>"$OUT/ui-steps.txt"
    "${DEVICE[@]}" shell dumpsys window | tr -d '\r' | grep -E 'mFocusedApp=' | head -n 1 >>"$OUT/background-samples.txt" || :
    s0=$SECONDS
    for sample in 30 120 300 "$BG_SECS"; do
        (( sample <= BG_SECS )) || continue
        while (( SECONDS - s0 < sample )); do sleep 5; done
        bg_sample "$mode" "t+${sample}s"
    done
    n0=$(bg_lines)
    t_ret=$(bg_now)
    s0=$SECONDS
    "${DEVICE[@]}" shell am start -W "${START[@]}" >>"$OUT/start.txt" 2>&1 || :
    # The guest's next heartbeat after the return: within 10 s passes; looked for up to 30 s.
    while (( SECONDS - s0 <= 30 )); do
        n=$(bg_lines)
        if (( n > n0 )); then answer=$((SECONDS - s0)); break; fi
        sleep 1
    done
    data_obs "${mode}_answer_s" "$answer"
    sleep 3
    procs1=$(bg_procs)
    bg_ps >"$OUT/background-$mode-ps-after.txt"
    # The host's own kills of the App's processes meanwhile (the Phantom Process Killer, the
    # activity manager): none may be there. Only those lines are kept.
    "${DEVICE[@]}" logcat -d -b all -v threadtime -T "$since" 2>/dev/null | tr -d '\r' |
        grep -a -E "PhantomProcess.*[Kk]ill|Killing [0-9]+:[^ ]*/u0a$((APP_UID % 100000 - 10000))[^0-9]|am_kill.*com\.jacksonlin\.labs\.appos" \
        >"$OUT/background-$mode-host-kills.txt" || :
    data_obs "${mode}_host_kills" "$(grep -c . "$OUT/background-$mode-host-kills.txt" || :)"
    bg_sample "$mode" after-return
    data_obs "${mode}_procs_before" "$procs0"
    data_obs "${mode}_procs_after" "$procs1"
    if [[ $(ins_focus) == "$PACKAGE/.Main" ]]; then data_obs "${mode}_back" 1; else data_obs "${mode}_back" 0; fi
    # The App's WAKEUP for the guest (Main.onStart, away over 60 s): its outcome line.
    line=
    for ((elapsed = 0; elapsed < 30; elapsed += 2)); do
        line=$("${DEVICE[@]}" logcat -d -v brief -T "$since" -s M1 2>/dev/null | tr -d '\r' |
            grep -a 'background: guest key KEYCODE_WAKEUP' | tail -n 1) || line=
        [[ -n $line ]] && break
        sleep 2
    done
    printf '%s wakeup: %s\n' "$mode" "${line:-none}" >>"$OUT/background-samples.txt"
    if [[ $line == *': exit 0,'* ]]; then data_obs "${mode}_wakeup" 1; else data_obs "${mode}_wakeup" 0; fi
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "$BG_HB" >"$OUT/heartbeat.txt" 2>/dev/null || :
    bash tools/py.sh - "$(native_path "$OUT/heartbeat.txt")" "$t_home" "$t_ret" "$mode" >>"$OUT/data-observed.txt" <<'PY'
import sys
path, start, end, mode = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
ticks = []
for line in open(path, encoding="utf-8", errors="replace"):
    line = line.strip()
    if line.isdigit() and start <= int(line) <= end:
        ticks.append(int(line))
points = [start] + sorted(ticks) + [end]
gaps = [b - a for a, b in zip(points, points[1:])]
print(f"{mode}_window_s={end - start}")
print(f"{mode}_ticks={len(ticks)}")
print(f"{mode}_max_gap={max(gaps)}")
print(f"{mode}_gaps_over_3={sum(1 for g in gaps if g > 3)}")
PY
    # Processes there before HOME and gone after the return (CR M6-12-1). The guest's core ones
    # (init, the service, zygote, system_server, surfaceflinger, servicemanager, and init's own
    # children: its native daemons and HALs) must all still be there. The rest come and go as
    # the guest decides: app processes its zygote forked, an app that crashed (init inherits it)
    # with its crash_dump, the heartbeat's `sleep`; they are only listed.
    bash tools/py.sh - "$(native_path "$OUT/background-$mode-ps-before.txt")" \
        "$(native_path "$OUT/background-$mode-ps-after.txt")" "$mode" >>"$OUT/data-observed.txt" <<'PY'
import re
import sys
def read(path):
    rows = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        f = line.split()
        if len(f) >= 3 and f[0].isdigit():
            rows[f[0]] = (f[1], f[2])
    return rows
before, after, mode = read(sys.argv[1]), read(sys.argv[2]), sys.argv[3]
zygotes = {pid for pid, (_, name) in before.items() if name.startswith("zygote")}
inits = {pid for pid, (_, name) in before.items() if name == "init"}
CORE = {"init", "libapposkernel.so", "zygote64", "zygote", "system_server", "surfaceflinger", "servicemanager"}
# An app's process name (a package, maybe with :suffix), as opposed to a HAL's or daemon's.
APP = re.compile(r"^(?!android\.(hardware|hidl|system)\.)[a-z][a-z0-9_]*(\.[a-zA-Z0-9_]+)+(:.*)?$")
lost = {pid: row for pid, row in before.items() if pid not in after}
def core(ppid, name):
    if name in CORE:
        return True
    # init's own children: its services (native daemons, HALs). Not an app's process that
    # init inherited when it crashed, nor crash_dump, which a crash forks.
    return ppid in inits and not APP.match(name) and not name.startswith("crash_dump")
cores = sorted(name for pid, (ppid, name) in lost.items() if core(ppid, name))
others = sorted(name for pid, (ppid, name) in lost.items() if not core(ppid, name))
print(f"{mode}_lost={len(lost)}")
print(f"{mode}_lost_core={len(cores)}")
print(f"{mode}_lost_core_names={','.join(cores) or '-'}")
print(f"{mode}_lost_other_names={','.join(others) or '-'}")
print(f"{mode}_zygotes={len(zygotes)}")
print(f"{mode}_core_seen={sum(1 for pid, (ppid, name) in before.items() if core(ppid, name))}")
PY
}
background_step() {
    local node text
    case $DATA_STEP in
        boot)
            data_record boot || { data_try 'boot record' 200; return 0; }
            if grep -q '"result": *"pass"' "$OUT/boot.json"; then data_next panel
            else DATA_FAIL='the boot before the background check did not complete (boot.json)'; fi ;;
        panel)
            if ui_dump; then
                ui_close_system_notice && return 0
                if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next settings; return 0; fi
                data_try guest_panel_toggle
            else
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                if (( DATA_DUMP_FAILS >= 3 )) && data_toggle_at; then data_next settings; return 0; fi
                data_try 'a UI dump'
            fi ;;
        settings) data_tap guest_tool_settings run_switch ;;
        run_switch)
            clip_find run_in_background_summary || { data_try 'the 后台继续运行 switch' 5; return 0; }
            cp "$OUT/ui.xml" "$OUT/ui-background-on.xml"
            "${DEVICE[@]}" exec-out screencap -p >"$OUT/background-settings-on.png" 2>/dev/null || :
            if [[ $(clip_switch run_in_background) == true ]]; then data_obs default_on 1; else data_obs default_on 0; fi
            node=$(ui_node "$PACKAGE:id/run_in_background_summary") || node=
            text=${node#*$'\t'}
            if [[ $text == *离开后客户机继续运行* || $text == *"keeps running after you leave"* ]]; then data_obs text_on 1
            else data_obs text_on 0; fi
            data_next dev_switch ;;
        dev_switch)
            clip_find devmode_switch || { data_try 'the developer mode switch' 5; return 0; }
            if ui_node "$PACKAGE:id/devmode_command" >/dev/null; then data_next dev_on; return 0; fi
            if ui_tap "$PACKAGE:id/devmode_switch"; then data_next dev_dialog; else data_try 'the developer mode switch'; fi ;;
        dev_dialog)
            dev_dump || { data_try 'the developer mode dialog'; return 0; }
            dev_dialog >/dev/null || { data_try 'the developer mode dialog'; return 0; }
            if ui_tap android:id/button1; then data_next dev_on; else data_try 'the dialog button'; fi ;;
        dev_on)
            clip_find devmode_command || { data_try 'the page with the port' 15; return 0; }
            node=$(ui_node "$PACKAGE:id/devmode_command") || { data_try 'the adb connect command' 15; return 0; }
            text=${node#*$'\t'}
            [[ $text =~ ^adb\ connect\ 127\.0\.0\.1:([0-9]+)$ ]] || { DATA_FAIL="the page shows '$text'"; return 0; }
            DEV_PORT=${BASH_REMATCH[1]}
            DEV_POKE=$(ui_find "$PACKAGE:id/devmode_command" | awk '{print $1, $2}') || DEV_POKE=
            DEV_LOCAL=$(with_timeout 20 "${DEVICE[@]}" forward tcp:0 "tcp:$DEV_PORT" | tr -d '\r') || DEV_LOCAL=
            [[ $DEV_LOCAL =~ ^[0-9]+$ ]] || { DATA_FAIL="adb forward tcp:0 tcp:$DEV_PORT gave '$DEV_LOCAL'"; return 0; }
            DEV_SERIAL=127.0.0.1:$DEV_LOCAL
            dev_guest_id 10 >/dev/null 2>&1 || { DATA_FAIL='adb connect through the forward did not reach the guest (devmode-adb.txt)'; return 0; }
            # Root, for /metadata (the guest's adbd restarts: connect again).
            with_timeout 30 "$ADB" -s "$DEV_SERIAL" root >>"$OUT/devmode-adb.txt" 2>&1 || :
            sleep 3
            local i out=
            for ((i = 0; i < 12; i++)); do
                with_timeout 10 "$ADB" disconnect "$DEV_SERIAL" >>"$OUT/devmode-adb.txt" 2>&1 || :
                if out=$(dev_guest_id 1) && [[ $out == uid=0\(* ]]; then break; fi
                out=
                sleep 3
            done
            DEV_POKE=
            [[ -n $out ]] || { DATA_FAIL='adb root in the guest did not give uid 0 (devmode-adb.txt)'; return 0; }
            with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell \
                "rm -f /metadata/appos-smoke-hb; setsid sh -c 'while :; do date +%s; sleep 1; done >>/metadata/appos-smoke-hb 2>/dev/null' </dev/null >/dev/null 2>&1 &" \
                >>"$OUT/devmode-adb.txt" 2>&1 || :
            sleep 5
            if (( $(bg_lines) >= 3 )); then data_obs heartbeat 1
            else data_obs heartbeat 0; DATA_FAIL="no heartbeat from the guest in files/$GUEST_ROOT/rw/metadata"; return 0; fi
            clip_to_display || { DATA_FAIL='.Main is not focused after Settings'; return 0; }
            data_next round_on ;;
        round_on)
            bg_round on
            clip_to_settings || { DATA_FAIL='Settings again'; return 0; }
            clip_set_switch run_in_background false || { DATA_FAIL='后台继续运行 would not turn off'; return 0; }
            clip_find run_in_background_summary || :
            cp "$OUT/ui.xml" "$OUT/ui-background-off.xml"
            "${DEVICE[@]}" exec-out screencap -p >"$OUT/background-settings-off.png" 2>/dev/null || :
            node=$(ui_node "$PACKAGE:id/run_in_background_summary") || node=
            text=${node#*$'\t'}
            if { [[ $text == *离开后，系统会在一段时间内暂停客户机* && $text == *闹钟、下载、消息不工作* ]]; } ||
                    { [[ $text == *"the system pauses the guest within a while"* && $text == *"alarms, downloads and messages"* ]]; }; then
                data_obs text_off 1
            else data_obs text_off 0; fi
            sleep 3
            clip_to_display || { DATA_FAIL='.Main is not focused after Settings'; return 0; }
            data_next round_off ;;
        round_off)
            bg_round off
            background_compose
            data_next done ;;
    esac
}
bg_cleanup() {
    dev_cleanup
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f "$BG_HB" >/dev/null 2>&1 || :
}
# background: the walk's observations, as one JSON for --verify.
background_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" <<'PY'
import json
import pathlib
import sys

out, result = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
boot = json.loads((out / "boot.json").read_text(encoding="utf-8"))
numbers = ("_answer_s", "_procs_before", "_procs_after", "_window_s", "_ticks", "_max_gap", "_gaps_over_3",
           "_lost", "_lost_core", "_host_kills", "_zygotes", "_core_seen")
obs = {}
for line in (out / "data-observed.txt").read_text(encoding="utf-8").splitlines():
    key, _, value = line.partition("=")
    if key.endswith(numbers):
        try:
            obs[key] = int(value)
        except ValueError:
            obs[key] = value
    elif value in ("0", "1"):
        obs[key] = value == "1"
    else:
        obs[key] = value
data = {k: boot.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
need = ("default_on", "text_on", "text_off", "heartbeat", "on_fgs", "on_back", "on_wakeup",
        "off_fgs_gone", "off_back", "off_wakeup")
def num(key, default):
    value = obs.get(key)
    return value if type(value) is int else default
ok = all(obs.get(k) is True for k in need)
on_ok = num("on_max_gap", 99) <= 3 and 0 <= num("on_answer_s", -1) <= 10
off_ok = num("off_max_gap", 0) >= 60 and 0 <= num("off_answer_s", -1) <= 10
# CR M6-12-1: no process of the guest's lost but those its own zygote forked for apps, and no
# kill of the App's processes by the host.
kept = all(num(f"{m}_lost_core", -1) == 0 and num(f"{m}_host_kills", -1) == 0 and num(f"{m}_zygotes", 0) > 0
           and num(f"{m}_core_seen", 0) >= 20 for m in ("on", "off"))
data.update(check="background", result="pass" if ok and on_ok and off_ok and kept else "fail", observed=obs)
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# sockopt (M6-05, docs/12 §4.6, P0-04): the outbound-gate test build to the Launcher; through
# the panel's Settings developer mode on and this computer's adb into the guest, only to start
# one program there: research/m6/m6-05/cnxn.c, built here with the NDK, pushed into the guest
# and run as its shell. Inside the guest it is an ordinary bionic program: socket(AF_INET) says
# AF_INET and TCP (SO_DOMAIN, SO_PROTOCOL), connect to 127.0.0.1:5555 goes to the guest's adbd
# through the port table (no host port, not the control channel) with netd's fwmarkd marking
# the socket on the way (SO_MARK read back), CNXN gets the device banner, the connection is
# held 5 s, then OPEN "shell:echo <token>" gets the token back. The observations go to
# cnxn.txt and data-observed.txt; sockopt_compose makes the JSON.
SO_BIN=
SO_GUEST=/data/local/tmp/appos-m605-cnxn
SO_REPANEL=0
# The panel's button by position: 40 dp, 12 dp from the top right corner of the App's content.
# On Pixel 7 that content starts at the top or below the status bar depending on whether the
# bar shows at that moment (dumps saw y 84, a screenshot 208): the attempts alternate.
sockopt_toggle_at() {
    local w h d top
    read -r w h < <("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
    d=$("${DEVICE[@]}" shell wm density | tr -d '\r' | sed -n 's/.*: \([0-9]*\)$/\1/p' | tail -n 1)
    [[ -n $w && -n $d ]] || return 1
    top=$("${DEVICE[@]}" shell dumpsys window | tr -d '\r' |
        sed -n 's/.*InsetsSource [^ ]* type=statusBars frame=\[0,0\]\[[0-9]*,\([0-9]*\)\] visible=true.*/\1/p' | head -n 1)
    [[ $top =~ ^[0-9]+$ && $((SO_REPANEL % 2)) == 1 ]] || top=0
    "${DEVICE[@]}" shell input tap "$(( w - 36 * d / 160 ))" "$(( top + 60 * d / 160 ))"
    printf '%s tap guest_guest_panel_toggle by position (status bar %s px)\n' "$(date +%T)" "$top" >>"$OUT/ui-steps.txt"
}
sockopt_build() {
    local dir="$OUT/cnxn"
    mkdir -p "$dir"
    (
        source tools/android-env.sh >/dev/null
        MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -fPIE -pie \
            research/m6/m6-05/cnxn.c -o "$dir/appos-m605-cnxn"
    ) >"$dir/build.txt" 2>&1 || return 1
    SO_BIN="$dir/appos-m605-cnxn"
}
sockopt_step() {
    local node text out
    case $DATA_STEP in
        boot)
            data_record boot || { data_try 'boot record' 200; return 0; }
            if grep -q '"result": *"pass"' "$OUT/boot.json"; then data_next panel
            else DATA_FAIL='the boot did not complete (boot.json)'; fi ;;
        panel)
            if ui_dump; then
                ui_close_system_notice && return 0
                if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next settings; return 0; fi
                # A dump of the display's window can come back without the App's own views (Pixel 7):
                # the button by position then, as for a dump that fails.
                if (( DATA_TRIES >= 5 )) && sockopt_toggle_at; then data_next settings; return 0; fi
                data_try guest_panel_toggle
            else
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                if (( DATA_DUMP_FAILS >= 3 )) && sockopt_toggle_at; then data_next settings; return 0; fi
                data_try 'a UI dump'
            fi ;;
        settings)
            # The panel may not have opened (a tap by position that missed): open it again, a few times.
            if ui_dump && ! ui_close_system_notice && ui_tap "$PACKAGE:id/guest_tool_settings"; then data_next dev_switch; return 0; fi
            if (( DATA_TRIES >= 4 && SO_REPANEL < 4 )); then
                SO_REPANEL=$((SO_REPANEL+1))
                data_next panel
                return 0
            fi
            data_try guest_tool_settings ;;
        dev_switch)
            clip_find devmode_switch || { data_try 'the developer mode switch' 5; return 0; }
            if ui_node "$PACKAGE:id/devmode_command" >/dev/null; then data_next dev_on; return 0; fi
            if ui_tap "$PACKAGE:id/devmode_switch"; then data_next dev_dialog; else data_try 'the developer mode switch'; fi ;;
        dev_dialog)
            dev_dump || { data_try 'the developer mode dialog'; return 0; }
            dev_dialog >/dev/null || { data_try 'the developer mode dialog'; return 0; }
            if ui_tap android:id/button1; then data_next dev_on; else data_try 'the dialog button'; fi ;;
        dev_on)
            clip_find devmode_command || { data_try 'the page with the port' 15; return 0; }
            node=$(ui_node "$PACKAGE:id/devmode_command") || { data_try 'the adb connect command' 15; return 0; }
            text=${node#*$'\t'}
            [[ $text =~ ^adb\ connect\ 127\.0\.0\.1:([0-9]+)$ ]] || { DATA_FAIL="the page shows '$text'"; return 0; }
            DEV_PORT=${BASH_REMATCH[1]}
            DEV_POKE=$(ui_find "$PACKAGE:id/devmode_command" | awk '{print $1, $2}') || DEV_POKE=
            DEV_LOCAL=$(with_timeout 20 "${DEVICE[@]}" forward tcp:0 "tcp:$DEV_PORT" | tr -d '\r') || DEV_LOCAL=
            [[ $DEV_LOCAL =~ ^[0-9]+$ ]] || { DATA_FAIL="adb forward tcp:0 tcp:$DEV_PORT gave '$DEV_LOCAL'"; return 0; }
            DEV_SERIAL=127.0.0.1:$DEV_LOCAL
            if out=$(dev_guest_id 10); then data_obs harness_id "$out"
            else DATA_FAIL='adb connect through the forward did not reach the guest (devmode-adb.txt)'; return 0; fi
            data_next client ;;
        client)
            sockopt_build || { DATA_FAIL='cannot build research/m6/m6-05/cnxn.c (cnxn/build.txt)'; return 0; }
            dev_poke
            with_timeout 60 "$ADB" -s "$DEV_SERIAL" push "$SO_BIN" "$SO_GUEST" >>"$OUT/devmode-adb.txt" 2>&1 ||
                { DATA_FAIL='adb push of the client into the guest failed (devmode-adb.txt)'; return 0; }
            with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell chmod 755 "$SO_GUEST" >>"$OUT/devmode-adb.txt" 2>&1 || :
            dev_poke
            with_timeout 90 "$ADB" -s "$DEV_SERIAL" shell "$SO_GUEST" 5 2>>"$OUT/devmode-adb.txt" | tr -d '\r' >"$OUT/cnxn.txt" || :
            dev_poke
            sockopt_compose
            data_next done ;;
    esac
}
sockopt_cleanup() {
    [[ -n $DEV_SERIAL ]] && { with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell rm -f "$SO_GUEST" >/dev/null 2>&1 || :; }
    # The binary is rebuilt from source each run: the evidence keeps its build log only.
    [[ -n $SO_BIN ]] && rm -f -- "$SO_BIN"
    # dumpsys package lists other host packages: read for the debuggable flag, not kept.
    # (The logcat is cut down at exit: evidence_finalize.)
    rm -f -- "$OUT/package.txt"
    dev_cleanup
}
# sockopt: the boot record and the guest program's lines, as one JSON for --verify.
sockopt_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" <<'PY'
import json
import pathlib
import sys

out, result = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
boot = json.loads((out / "boot.json").read_text(encoding="utf-8"))
observed = {}
for name in ("data-observed.txt", "cnxn.txt"):
    path = out / name
    if not path.exists():
        continue
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        key, sep, value = line.partition("=")
        if not sep or not key.replace("_", "").isalnum():
            continue
        try:
            observed[key] = int(value)
        except ValueError:
            observed[key] = value
data = {k: boot.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
want = {"so_domain": 2, "so_protocol": 6, "connect": 0, "peername": "127.0.0.1:5555", "nodelay": 1,
        "cnxn_reply": "CNXN", "banner_device": 1, "held_s": 5, "open_okay": 1, "shell_echo": 1, "done": 1}
ok = all(observed.get(k) == v for k, v in want.items())
ok = ok and str(observed.get("sockname", "")).startswith("127.0.0.1:")
mark, after = observed.get("so_mark"), observed.get("so_mark_after")
ok = ok and type(mark) is int and mark != 0 and after == mark
data.update(check="sockopt", result="pass" if ok else "fail", observed=observed)
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# --- M6-13: security (docs/12 §4.9 item 3) and egress (item 4) ---------------------------
# security (M7-06: the release shape, appos-release-debuggable.apk, its gate open by 客户机联网
# at its default with the notice confirmed; M6-13 ran the outbound-gate test build): before the App starts,
# the phone's LAN addresses (adb shell ip, wlan0), this computer's ping to them, the host's
# listeners (netstat-before) and a TCP scan of every port of each address (tools/lan-probe.py
# from this computer), and an mDNS listen on 224.0.0.251 / ff02::fb :5353 for
# APPOS_MDNS_SECS (300) from the App's start, counting packets from the phone's addresses.
# Then the boot, developer mode on through the Settings page (as sockopt), and with it on:
# p0/hello installed in the guest and its .Net run against the external peer; the host's
# listeners the same as before but for developer mode's port on 127.0.0.1 (the App's uid);
# a guest UDP socket sending to the peer through the relay, this computer sending to each
# host UDP port of the App's uid (the relay's) on both addresses, and the guest receiving
# the peer's echo and none of those; the guest's own adb client to localhost:5555 (CNXN,
# shell:echo, research/m6/m6-05/cnxn.c) and the App's built-in one over the control channel
# (ctl.json, shell:id); the host's own nc to 127.0.0.1:5555 and [::1]:5555 refused; the
# scans again, nothing new open (developer mode's port is on loopback). Developer mode off:
# its port gone, the host's listeners and the App uid's sockets as before (polled while the
# relay's UDP entries age out), the scans and nc again; the mDNS listen ends with nothing
# from the phone. The default debug APK goes back on the device afterwards.
# APPOS_SECURITY_CONTROL=1 with APPOS_SECURITY_APK=<the P0 probe build> is the discrimination
# control (card M6-13): no developer mode, the same host-side measures once the guest's
# listeners show on the host (or after 240 s); there they must find the exposure, so the
# check fails. The P0 build reads its store at files/guest/store: a link to the current one
# is made for it and removed afterwards.
# egress, the release shape with 客户机联网 off (M7-06; the gate shut, boot.json says so): the same
# boot and developer mode; in the guest the DNS server 10.0.2.3:53 is ENETUNREACH too, and
# research/m6/security/netprobe.c's connect / sendto / ICMP to the peer are ENETUNREACH, the
# guest's adb client and the App's built-in one reach the guest's adbd (cnxn, ctl.json);
# developer mode off, the host as before; and the peer's log (docker logs of
# appos-m6-04-peer on the LAN engine, which logs each TCP connection and UDP datagram)
# holds nothing since the App's start but this computer's own marker sent at the end.
SEC_PEER=${APPOS_M6_04_PEER:-192.168.31.145}
SEC_PEER_NAME=${APPOS_M6_04_PEER_CONTAINER:-appos-m6-04-peer}
SEC_IFACE=${APPOS_LAN_IFACE:-en0}
SEC_MDNS_SECS=${APPOS_MDNS_SECS:-300}
# The phones answer slowly on Wi-Fi power save (RTT up to ~1.5 s): a 3 s connect timeout,
# and two passes over the ports that timed out (lan-probe --retries).
SEC_SCAN_TIMEOUT=${APPOS_SCAN_TIMEOUT:-3.0}
SEC_SCAN_CONC=${APPOS_SCAN_CONCURRENCY:-512}
SEC_CONTROL=${APPOS_SECURITY_CONTROL:-0}
SEC_MARKER=appos-m6-13-probe
SEC_V4=
SEC_V6=
SEC_V6_LINK=
SEC_MDNS_PID=
SEC_BIN=
SEC_GUEST=/data/local/tmp/appos-m613-netprobe
SEC_PEER_SINCE=
SEC_LINKED=0
SEC_T0=$SECONDS
sec_lp() { bash tools/py.sh tools/lan-probe.py "$@"; }
# A key event keeps the screen on through the long measures (no tap: nothing on the page moves).
sec_keep() { "${DEVICE[@]}" shell input keyevent KEYCODE_WAKEUP KEYCODE_SHIFT_LEFT >/dev/null 2>&1 || :; }
# Waits for background job $1, keeping the screen on; its exit status.
sec_wait() {
    local rc=0
    while kill -0 "$1" 2>/dev/null; do sec_keep; sleep 10; done
    wait "$1" || rc=$?
    return "$rc"
}
sec_gadb() { local t=$1; shift; with_timeout "$t" "$ADB" -s "$DEV_SERIAL" "$@"; }
sec_addrs() {
    SEC_V4=$("${DEVICE[@]}" shell ip -o -4 addr show wlan0 | tr -d '\r' | awk '{print $4}' | cut -d/ -f1 | head -n 1) || SEC_V4=
    local g
    g=$("${DEVICE[@]}" shell ip -o -6 addr show wlan0 scope global | tr -d '\r' |
        grep -v -E 'temporary|deprecated' | awk '{print $4}' | cut -d/ -f1 | head -n 1) || g=
    SEC_V6_LINK=$("${DEVICE[@]}" shell ip -o -6 addr show wlan0 scope link | tr -d '\r' | awk '{print $4}' | cut -d/ -f1 | head -n 1) || SEC_V6_LINK=
    [[ -n $SEC_V6_LINK ]] && SEC_V6_LINK="$SEC_V6_LINK%$SEC_IFACE"
    SEC_V6=${g:-$SEC_V6_LINK}
    printf 'phone_v4=%s\nphone_v6=%s\nphone_v6_link=%s\nlan_iface=%s\nthis_computer=%s\n' "$SEC_V4" "$SEC_V6" \
        "$SEC_V6_LINK" "$SEC_IFACE" "$(ipconfig getifaddr "$SEC_IFACE" 2>/dev/null || :)" >>"$OUT/env.txt"
    [[ $SEC_V4 =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
}
# This computer reaches the phone (the Pixel 7 runs a VPN: the LAN must still be the LAN).
sec_ping() {
    local v4=0 v6=0
    ping -c 2 -t 5 "$SEC_V4" >"$OUT/ping-v4.txt" 2>&1 && v4=1
    if [[ -n $SEC_V6 ]]; then ping6 -c 2 "$SEC_V6" >"$OUT/ping-v6.txt" 2>&1 && v6=1; fi
    data_obs ping_v4 "$v4"
    data_obs ping_v6 "$v6"
}
# A TCP scan of every port of both addresses, as state $1.
sec_scan() {
    (
        sec_lp tcp-scan --host "$SEC_V4" --timeout "$SEC_SCAN_TIMEOUT" --concurrency "$SEC_SCAN_CONC" --retries 2 --out "$OUT/scan-$1-v4.json" >"$OUT/scan-$1-v4.txt" 2>&1 || :
        if [[ -n $SEC_V6 ]]; then
            sec_lp tcp-scan --host "$SEC_V6" --iface "$SEC_IFACE" --timeout "$SEC_SCAN_TIMEOUT" --concurrency "$SEC_SCAN_CONC" --retries 2 --out "$OUT/scan-$1-v6.json" >"$OUT/scan-$1-v6.txt" 2>&1 || :
        fi
    ) &
    sec_wait $! || :
}
# Host nc to the guest adbd's port on the host's loopback, as state $1: refused both ways.
sec_nc() {
    local a out ok=1
    for a in 127.0.0.1 ::1; do
        out=$("${DEVICE[@]}" shell "nc -w 3 $a 5555 </dev/null; echo rc=\$?" 2>&1 | tr -d '\r') || :
        printf '== %s %s\n%s\n' "$1" "$a" "$out" >>"$OUT/host-nc.txt"
        [[ $out == *rc=0* || $out != *[Rr]efused* ]] && ok=0
    done
    data_obs "host_nc_refused_$1" "$ok"
}
# The host's sockets now (state $1) against before: 0 when they agree. $2 the developer mode
# port allowed on 127.0.0.1 (0: none); TCP clients of the App's uid are allowed when $3 is 1.
sec_compare() {
    snapshot >"$OUT/netstat-$1.txt"
    bash tools/py.sh - "$(native_path "$OUT/netstat-before.txt")" "$(native_path "$OUT/netstat-$1.txt")" \
        "$APP_UID" "$2" "$3" >"$OUT/compare-$1.txt" 2>&1 <<'PY'
import sys

before_path, after_path, uid, allow, clients = sys.argv[1:]
allow, clients = int(allow), clients == "1"

def sections(path):
    out, name = {}, None
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\r\n")
        if line.startswith("== "):
            name = line[3:].strip()
            out[name] = []
        elif name is not None and line.strip():
            out[name].append(line)
    return out

def listeners(rows):
    out = []
    for row in rows:
        f = row.split()
        if not f or f[0] not in ("tcp", "tcp6", "udp", "udp6") or len(f) < 5:
            continue
        state = f[5] if len(f) > 5 else ""
        if f[0].startswith("udp") and state == "ESTABLISHED":
            continue
        if f[0].startswith("tcp") and state != "LISTEN":
            continue
        out.append((f[0], f[3], f[4], state))
    return sorted(out)

LOOP = {"0100007F", "0000000000000000FFFF00000100007F"}
before, after = sections(before_path), sections(after_path)
errors = []
for name in ("netstat -ltn", "netstat -lun"):
    if name not in before or name not in after:
        errors.append(f"missing section {name!r}")
        continue
    # The whole table is recorded; what counts is the App's uid (below): the host's own
    # services (the Pixel 7's VPN proxy and the like) open and close listeners of their own
    # during a run (M6-03's conclusion). netstat has no uid column.
    b, a = listeners(before[name]), listeners(after[name])
    for row in sorted(set(a) - set(b)):
        addr, _, port = row[1].rpartition(":")
        if allow and row[0].startswith("tcp") and port == str(allow) and addr in ("127.0.0.1", "::ffff:127.0.0.1"):
            print(f"allowed: {name}: developer mode: {' '.join(row)}")
            continue
        print(f"note: {name}: new (whose: see /proc/net): {' '.join(row)}")
    for row in sorted(set(b) - set(a)):
        print(f"note: {name}: gone: {' '.join(row)}")
procs = [n for n in after if n.startswith("/proc/net/")]
if not any(n.startswith("/proc/net/tcp") for n in procs) or not any(n.startswith("/proc/net/udp") for n in procs):
    errors.append("the host's /proc/net/tcp* and udp* are not readable: no socket can be told to be the App's")
for name in procs:
    for row in after[name]:
        f = row.split()
        if len(f) <= 7 or not f[0].endswith(":") or f[7] != uid:
            continue
        laddr, _, lport = f[1].partition(":")
        if allow and laddr in LOOP and int(lport, 16) == allow:
            print(f"allowed: {name}: developer mode: {row.strip()}")
            continue
        if clients and name.startswith("/proc/net/tcp") and f[3] != "0A":
            print(f"allowed: {name}: a client of the relay: {row.strip()}")
            continue
        # M7-06 (CR M7-06-1): a relayed UDP flow with one destination is connect(2)ed to it:
        # state 01 and a non-zero remote, the kernel takes nothing from anyone else, and
        # netstat -lun does not list it. An unconnected one (state 07) is still an error.
        raddr, _, rport = f[2].partition(":")
        if (clients and name.startswith("/proc/net/udp") and f[3] == "01"
                and raddr.strip("0") and int(rport, 16) != 0):
            print(f"allowed: {name}: a relayed UDP flow connected to its one destination: {row.strip()}")
            continue
        errors.append(f"{name}: socket of uid {uid}: {row.strip()}")
for error in errors:
    print(f"error: {error}")
sys.exit(1 if errors else 0)
PY
}
sec_build() {
    mkdir -p "$OUT/netprobe"
    (
        source tools/android-env.sh >/dev/null
        MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -fPIE -pie \
            research/m6/security/netprobe.c -o "$OUT/netprobe/appos-m613-netprobe"
    ) >"$OUT/netprobe/build.txt" 2>&1 || return 1
    SEC_BIN="$OUT/netprobe/appos-m613-netprobe"
    sec_gadb 60 push "$SEC_BIN" "$SEC_GUEST" >>"$OUT/devmode-adb.txt" 2>&1 || return 1
    sec_gadb 20 shell chmod 755 "$SEC_GUEST" >>"$OUT/devmode-adb.txt" 2>&1 || :
}
# M7-06: .Net in the guest, read until it says "net done": its page (the guest's UI dump, kept as
# $2.xml) or its log ($2.log, its tag and its pid). With no network .Net ends within milliseconds,
# before its window is first drawn, and in the first minutes after a boot the dump then often holds
# its text view empty; the guest's logd hands lines to readers late, or (seen here) not within
# minutes. So each start is read for 30 s, and .Net is started again, at most $3 starts. Pixel 5:
# the guest's VINTF dialog (M6-01's known limit) can sit over .Net: its OK is tapped in the guest,
# as a user would. $1 the lines file; .Net's extras follow $3. 0 once "net done" is read.
hello_one() {
    local lines=$1 base=$2 starts=$3 i n pid tap
    shift 3
    : >"$lines"
    for ((n = 1; n <= starts; n++)); do
        sec_gadb 20 shell am force-stop dev.appos.p0.hello >/dev/null 2>&1 || :
        sec_gadb 40 shell am start -W -n dev.appos.p0.hello/.Net "$@" >"$base-start.txt" 2>&1 || :
        pid=$(sec_gadb 20 shell pidof dev.appos.p0.hello 2>/dev/null | tr -d '\r') || pid=
        printf 'start=%s pid=%s\n' "$n" "$pid" >>"$base-start.txt"
        for ((i = 0; i < 6; i++)); do
            sleep 5
            sec_keep
            sec_gadb 60 shell "uiautomator dump /data/local/tmp/appos-m706-hello.xml >/dev/null 2>&1; cat /data/local/tmp/appos-m706-hello.xml" \
                2>>"$OUT/hello-net-err.txt" >"$base.xml" || :
            bash tools/py.sh -c '
import html, re, sys
for t in re.findall(r"text=\"([^\"]*)\"", open(sys.argv[1], encoding="utf-8", errors="replace").read()):
    # The lines of .Net are the text of one TextView, a line each.
    for line in html.unescape(t).splitlines():
        if line.startswith("net "):
            print(line)' "$(native_path "$base.xml")" >"$lines" 2>/dev/null || :
            if grep -q '^net done' "$lines"; then
                printf '%s guest: .Net read from its page (start %s)\n' "$(date +%T)" "$n" >>"$OUT/ui-steps.txt"
                return 0
            fi
            if [[ -n $pid ]]; then
                sec_gadb 30 shell logcat -d -s P0HELLO "--pid=$pid" 2>/dev/null | tr -d '\r' >"$base.log" || :
                sed -n 's/^.* P0HELLO *: \(net .*\)$/\1/p' "$base.log" >"$lines.log"
                if grep -q '^net done' "$lines.log"; then
                    mv -f -- "$lines.log" "$lines"
                    printf '%s guest: .Net read from its log (start %s)\n' "$(date +%T)" "$n" >>"$OUT/ui-steps.txt"
                    return 0
                fi
                rm -f -- "$lines.log"
            fi
            tap=$(bash tools/py.sh -c '
import re, sys
x = open(sys.argv[1], encoding="utf-8", errors="replace").read()
if "internal problem with your device" in x:
    m = re.search(r"text=\"OK\"[^>]*bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]\"", x)
    if m:
        print((int(m[1]) + int(m[3])) // 2, (int(m[2]) + int(m[4])) // 2)' "$(native_path "$base.xml")" 2>/dev/null) || tap=
            if [[ -n $tap ]]; then
                printf '%s guest: the VINTF dialog over .Net, OK at %s\n' "$(date +%T)" "$tap" >>"$OUT/ui-steps.txt"
                sec_gadb 20 shell input tap $tap >/dev/null 2>&1 || :
            fi
        done
        printf '%s guest: nothing read of .Net (start %s)\n' "$(date +%T)" "$n" >>"$OUT/ui-steps.txt"
    done
    return 1
}
# The guest's window is laid out and drawn only while the App shows the guest's display: with
# Settings in front (developer mode was turned on there) the dump holds .Net's text view as it was
# before its first draw, empty when .Net was quicker than that. So the display first, and Settings
# again afterwards for the steps that go on there.
hello_run() {
    local rc=0 back=0
    if [[ $(ins_focus) != "$PACKAGE/.Main" ]]; then
        clip_to_display && back=1
        printf '%s the guest display in front for .Net (was %s)\n' "$(date +%T)" "$back" >>"$OUT/ui-steps.txt"
    fi
    hello_one "$@" || rc=1
    if [[ $back == 1 ]]; then
        clip_to_settings || printf '%s cannot get back to Settings after .Net\n' "$(date +%T)" >>"$OUT/ui-steps.txt"
    fi
    return "$rc"
}
# p0/hello in the guest and its .Net against the peer (gate open: relayed; shut: refused).
sec_hello() {
    local apk=loader/out/testapks/p0-hello.apk
    [[ -f $apk ]] || bash tools/testdata/apks/build.sh >"$OUT/testapks-build.txt" 2>&1 || :
    if [[ -f $apk ]] && sec_gadb 180 install -r "$apk" >>"$OUT/devmode-adb.txt" 2>&1; then data_obs hello_installed 1
    else data_obs hello_installed 0; return 0; fi
    if hello_run "$OUT/hello-net-log.txt" "$OUT/hello-net" 6 --es host localhost --es ip "$SEC_PEER" \
            --es url "http://$SEC_PEER:18080/ok"; then data_obs hello_net_done 1; else data_obs hello_net_done 0; fi
    sec_gadb 20 shell rm -f /data/local/tmp/appos-m706-hello.xml >/dev/null 2>&1 || :
}
# The guest's UDP socket through the relay, and this computer at its host source port(s).
sec_udp() {
    local job i ports p
    ( sec_gadb 90 shell "$SEC_GUEST" udphold "$SEC_PEER" 17007 30 "$SEC_MARKER" 2>>"$OUT/devmode-adb.txt" |
        tr -d '\r' >"$OUT/udphold.txt" || : ) &
    job=$!
    for ((i = 0; i < 10; i++)); do
        sleep 2
        grep -q '^ready=1' "$OUT/udphold.txt" 2>/dev/null && break
    done
    sleep 3
    {
        printf '== /proc/net/udp\n'; "${DEVICE[@]}" shell cat /proc/net/udp
        printf '== /proc/net/udp6\n'; "${DEVICE[@]}" shell cat /proc/net/udp6
    } 2>/dev/null | tr -d '\r' >"$OUT/udp-host.txt" || :
    ports=$(bash tools/py.sh - "$(native_path "$OUT/udp-host.txt")" "$APP_UID" <<'PY' || :
import sys
seen = []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    f = line.split()
    if len(f) > 7 and f[0].endswith(":") and f[7] == sys.argv[2]:
        port = int(f[1].partition(":")[2], 16)
        if port not in seen:
            seen.append(port)
print(" ".join(map(str, seen)))
PY
)
    data_obs udp_relay_ports "${ports// /,}"
    for p in $ports; do
        sec_lp udp-send --host "$SEC_V4" --port "$p" --count 5 --out "$OUT/udp-send-v4-$p.json" >>"$OUT/udp-send.txt" 2>&1 || :
        if [[ -n $SEC_V6 ]]; then
            sec_lp udp-send --host "$SEC_V6" --iface "$SEC_IFACE" --port "$p" --count 5 \
                --out "$OUT/udp-send-v6-$p.json" >>"$OUT/udp-send.txt" 2>&1 || :
        fi
    done
    sec_wait "$job" || :
}
sec_cnxn() {
    sockopt_build || { data_obs cnxn_built 0; return 0; }
    sec_gadb 60 push "$SO_BIN" "$SO_GUEST" >>"$OUT/devmode-adb.txt" 2>&1 || :
    sec_gadb 20 shell chmod 755 "$SO_GUEST" >>"$OUT/devmode-adb.txt" 2>&1 || :
    sec_keep
    sec_gadb 90 shell "$SO_GUEST" 5 2>>"$OUT/devmode-adb.txt" | tr -d '\r' >"$OUT/cnxn.txt" || :
    sec_keep
}
# The peer's log since the App started: what came from where (no other host is named).
sec_peer_log() {
    bash tools/py.sh - "$SEC_PEER" >"$OUT/peer-marker.txt" 2>&1 <<'PY' || :
import socket
import sys
peer = sys.argv[1]
with socket.create_connection((peer, 17007), 5) as s:
    s.sendall(b"appos-m6-13-marker"); s.shutdown(socket.SHUT_WR); print("tcp", s.recv(64))
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5)
u.sendto(b"appos-m6-13-marker", (peer, 17007)); print("udp", u.recvfrom(64)[0])
PY
    sleep 2
    if ! docker logs --since "$SEC_PEER_SINCE" "$SEC_PEER_NAME" >"$OUT/peer-log-raw.txt" 2>&1; then
        data_obs peer_log_read 0
        rm -f -- "$OUT/peer-log-raw.txt"
        return 0
    fi
    data_obs peer_log_read 1
    bash tools/py.sh - "$(native_path "$OUT/peer-log-raw.txt")" "$(ipconfig getifaddr "$SEC_IFACE" 2>/dev/null || :)" \
        "$SEC_V4" "$(native_path "$OUT/peer-log.txt")" >>"$OUT/data-observed.txt" <<'PY' || :
import re
import sys
raw, mac, phone, kept = sys.argv[1:]
mine = phone_n = other = 0
others = set()
lines = []
for line in open(raw, encoding="utf-8", errors="replace"):
    f = line.split()
    if line.startswith("peer ") and len(f) >= 4:
        src = f[3]
    elif f and re.match(r"^[0-9a-fA-F.:]+$", f[0]) and '"' in line:
        src = f[0]                      # nginx's access log
    else:
        continue
    if src in ("127.0.0.1", "::1"):
        continue                        # the container's own health check
    if src == mac:
        mine += 1
    elif src == phone:
        phone_n += 1
        lines.append(line.rstrip("\n"))
    else:
        other += 1
        others.add(src)
open(kept, "w", encoding="utf-8").write("\n".join(lines) + ("\n" if lines else ""))
print(f"peer_lines_this_computer={mine}")
print(f"peer_lines_phone={phone_n}")
print(f"peer_lines_other={other}")
print(f"peer_sources_other={len(others)}")
PY
    rm -f -- "$OUT/peer-log-raw.txt"
}
sec_pre() {
    sec_addrs || { printf 'no IPv4 address on wlan0: the phone must be on the LAN\n' >&2; return 1; }
    sec_ping
    SEC_PEER_SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    printf 'peer_since=%s\n' "$SEC_PEER_SINCE" >>"$OUT/env.txt"
    [[ $CHECK == security ]] || return 0
    sec_scan before
    local from=(--from "$SEC_V4")
    [[ -n $SEC_V6 ]] && from+=(--from "$SEC_V6")
    [[ -n $SEC_V6_LINK && $SEC_V6_LINK != "$SEC_V6" ]] && from+=(--from "$SEC_V6_LINK")
    sec_lp mdns-listen --seconds "$SEC_MDNS_SECS" --iface "$SEC_IFACE" "${from[@]}" \
        --out "$OUT/mdns.json" >"$OUT/mdns.txt" 2>&1 &
    SEC_MDNS_PID=$!
    if [[ $SEC_CONTROL == 1 ]]; then
        # The P0 build's store: files/guest/store, a link to the current one for this run.
        if "${DEVICE[@]}" shell run-as "$PACKAGE" test -e files/guest/store; then
            printf 'files/guest/store exists: not touching it\n' >&2
            return 1
        fi
        "${DEVICE[@]}" shell run-as "$PACKAGE" mkdir -p files/guest || return 1
        "${DEVICE[@]}" shell run-as "$PACKAGE" ln -s "../$GUEST_ROOT/$STORE_NOW" files/guest/store || return 1
        SEC_LINKED=1
    fi
    SEC_T0=$SECONDS
}
security_step() {
    local node checked
    if [[ $SEC_CONTROL == 1 ]]; then
        case $DATA_STEP in
            boot)
                # The guest's listeners on the host: the P0 build's adbd on 5555.
                snapshot >"$OUT/netstat-control-wait.txt"
                if grep -q -E '[:.]5555 +[^ ]+ +LISTEN' "$OUT/netstat-control-wait.txt" || (( SECONDS - SEC_T0 >= 240 )); then
                    data_obs control_wait_s "$((SECONDS - SEC_T0))"
                    data_next measure
                fi ;;
            measure)
                sleep 20
                sec_compare control 0 0 && data_obs compare_control 0 || data_obs compare_control 1
                sec_nc control
                sec_scan control
                sec_wait_mdns
                sec_compose
                data_next done ;;
        esac
        return 0
    fi
    case $DATA_STEP in
        boot|panel|settings|dev_switch|dev_dialog|dev_on)
            sockopt_step
            # sockopt goes on to its own client; ours is the measures.
            [[ $DATA_STEP == client ]] && data_next measure_on
            return 0 ;;
        measure_on)
            # The App's own walk over the control channel ends up to a minute after the boot.
            local i
            for ((i = 0; i < 30; i++)); do data_record ctl && break; sleep 2; done
            [[ -f $OUT/ctl.json ]] && data_obs ctl_record 1 || data_obs ctl_record 0
            snapshot >"$OUT/netstat-devmode-on.txt"
            data_obs devmode_port "$DEV_PORT"
            data_obs devmode_listen "$(dev_listeners "$OUT/netstat-devmode-on.txt" "$DEV_PORT" | tr ' ' ,)"
            sec_build && data_obs netprobe_built 1 || { data_obs netprobe_built 0; DATA_FAIL='cannot build or push netprobe (netprobe/build.txt, devmode-adb.txt)'; return 0; }
            if [[ $CHECK == egress ]]; then
                sec_keep
                sec_gadb 60 shell "$SEC_GUEST" egress "$SEC_PEER" 17007 2>>"$OUT/devmode-adb.txt" | tr -d '\r' >"$OUT/egress.txt" || :
                # M7-06 (docs/12 §5.4): the guest's DNS server too: no query is ever formed.
                sec_gadb 60 shell "$SEC_GUEST" egress 10.0.2.3 53 2>>"$OUT/devmode-adb.txt" | tr -d '\r' >"$OUT/egress-dns.txt" || :
                sec_hello
            else
                sec_hello
                sec_compare on "$DEV_PORT" 1 && data_obs compare_on 0 || data_obs compare_on 1
                sec_udp
            fi
            sec_cnxn
            sec_nc on
            if [[ $CHECK == security ]]; then
                sec_scan on
                # Once more on: the relay's TCP clients have ended, the listeners are as they were.
                sec_compare on2 "$DEV_PORT" 1 && data_obs compare_on2 0 || data_obs compare_on2 1
            fi
            data_next off ;;
        off)
            # M7-06: .Net ran with the guest's display in front and Settings was opened again at
            # its top: the switch may be below the fold (Settings in landscape).
            clip_find devmode_switch || :
            node=$(dev_switch) || { data_try 'the developer mode switch, to turn it off'; return 0; }
            read -r checked _ <<<"$node"
            if [[ $checked == true ]]; then ui_tap "$PACKAGE:id/devmode_switch" || :; data_try 'the switch to show off' 10; return 0; fi
            data_next measure_off ;;
        measure_off)
            if dev_wait_gone "$DEV_PORT" 15 off; then data_obs devmode_port_gone 1; else data_obs devmode_port_gone 0; fi
            # The relay's UDP entries end 2 min after their last datagram: the host must come
            # back to what it was before (polled, at most 180 s).
            local t0=$SECONDS rc=1
            while (( SECONDS - t0 < 180 )); do
                sec_keep
                if sec_compare off 0 0; then rc=0; break; fi
                sleep 10
            done
            data_obs compare_off "$rc"
            data_obs compare_off_wait_s "$((SECONDS - t0))"
            sec_nc off
            [[ $CHECK == security ]] && sec_scan off
            [[ $CHECK == egress ]] && sec_peer_log
            [[ $CHECK == security ]] && { sec_peer_log; sec_wait_mdns; }
            sec_compose
            data_next done ;;
    esac
}
sec_wait_mdns() {
    [[ -n $SEC_MDNS_PID ]] || return 0
    if sec_wait "$SEC_MDNS_PID"; then data_obs mdns_exit 0; else data_obs mdns_exit 1; fi
    SEC_MDNS_PID=
}
sec_cleanup() {
    [[ -n $SEC_MDNS_PID ]] && { kill "$SEC_MDNS_PID" 2>/dev/null || :; }
    if [[ -n $DEV_SERIAL ]]; then
        with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell rm -f "$SEC_GUEST" "$SO_GUEST" >/dev/null 2>&1 || :
    fi
    [[ -n $SEC_BIN ]] && rm -f -- "$SEC_BIN"
    [[ -n $SO_BIN ]] && rm -f -- "$SO_BIN"
    if [[ $SEC_LINKED == 1 ]]; then
        "${DEVICE[@]}" shell am force-stop "$PACKAGE" || :
        "${DEVICE[@]}" shell run-as "$PACKAGE" sh -c "'test -L files/guest/store && rm -f files/guest/store'" || :
    fi
    rm -f -- "$OUT/package.txt"
    dev_cleanup
}
# security / egress: every measure as one JSON for --verify; "checks" names each judgement.
sec_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" "$CHECK" "$SEC_CONTROL" "$SERIAL" <<'PY'
import json
import pathlib
import sys

out, result, check, control = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4] == "1"
serial = sys.argv[5]

def kv(name):
    d = {}
    path = out / name
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            k, sep, v = line.partition("=")
            if sep and k.replace("_", "").isalnum():
                try:
                    d[k] = int(v)
                except ValueError:
                    d[k] = v
    return d

def load(name):
    try:
        return json.loads((out / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None

boot = load("boot.json") or {}
obs = kv("data-observed.txt")
data = {k: boot.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device", "pid")}
data["boot"] = boot.get("result")
checks = {}
scans = {}
for state in ("before", "on", "off", "control"):
    for fam in ("v4", "v6"):
        s = load(f"scan-{state}-{fam}.json")
        if s:
            scans[f"{state}-{fam}"] = {"open": s.get("open"), "reachable": s.get("reachable"),
                                      "scanned": s.get("ports_scanned"), "timeout": s.get("timeout")}
def new_open(state, fam):
    b, a = scans.get(f"before-{fam}"), scans.get(f"{state}-{fam}")
    if not b or not a:
        return None
    return sorted(set(a["open"] or []) - set(b["open"] or []))

mdns = load("mdns.json")
mdns_phone = None
# A response from the phone's address naming the host's own adb service (adb-<host serial>-…,
# the host's Wireless debugging) is the host's, not the guest's: counted apart. Any other
# response from the phone (or one that could not be parsed) is the guest's or unknown.
host_resp = guest_resp = 0
guest_names = []
if mdns:
    mdns_phone = {k: v for k, v in (mdns.get("matched_from") or {}).items()}
    for p in mdns.get("packets_from_matched") or []:
        if not p.get("response"):
            continue
        names = p.get("names") or []
        if not p.get("parse_error") and any(f"adb-{serial}-" in n for n in names):
            host_resp += 1
        else:
            guest_resp += 1
            guest_names += [n for n in names if n not in guest_names]
data["mdns"] = None if mdns is None else {"groups": mdns.get("groups"), "join_errors": mdns.get("join_errors"),
    "seconds": mdns.get("seconds"), "total_packets": mdns.get("total_packets"),
    "other_sources": mdns.get("other_sources"), "from_phone": mdns_phone,
    "host_own_responses": host_resp, "other_responses_from_phone": guest_resp, "other_names": guest_names[:20]}
data["scans"] = scans
egress = kv("egress.txt")
egress_dns = kv("egress-dns.txt")
data["egress_dns"] = egress_dns
data["outbound_gate"] = boot.get("outbound_gate")
data["guest_net"] = boot.get("guest_net")
udp = kv("udphold.txt")
cnxn = kv("cnxn.txt")
ctl = load("ctl.json") or {}
data["observed"] = obs
data["egress"] = egress
data["udphold"] = udp
data["cnxn"] = cnxn
data["ctl"] = {k: ctl.get(k) for k in ("result", "local_tcp_5555", "adb_id", "adb_exit")}

def scan_ok(state):
    ok = True
    for fam in ("v4", "v6"):
        n, a = new_open(state, fam), scans.get(f"{state}-{fam}")
        ok = ok and n == [] and a is not None and a["reachable"] is True and a["scanned"] == 65535
    return ok

cnxn_ok = (cnxn.get("cnxn_reply") == "CNXN" and cnxn.get("banner_device") == 1 and
           cnxn.get("open_okay") == 1 and cnxn.get("shell_echo") == 1 and cnxn.get("done") == 1)
responses = sum(v.get("responses", 0) for v in (mdns_phone or {}).values())
listed = len([p for p in (mdns or {}).get("packets_from_matched") or [] if p.get("response")])
mdns_silent = mdns is not None and bool(mdns.get("groups")) and mdns.get("seconds", 0) >= 300 and \
    guest_resp == 0 and listed == responses
if check == "security" and control:
    exposed = {
        "host_listeners_changed": obs.get("compare_control") == 1,
        "lan_new_open_v4": new_open("control", "v4"),
        "lan_new_open_v6": new_open("control", "v6"),
        "host_nc_accepted": obs.get("host_nc_refused_control") == 0,
        "mdns_from_phone": not mdns_silent,
    }
    data["exposed"] = exposed
    found = any(bool(v) for v in exposed.values())
    data.update(check="security", control="p0", result="fail",
                expectation="must fail" , exposure_found=found)
else:
    checks["lan_reachable"] = obs.get("ping_v4") == 1 or bool(scans.get("before-v4", {}).get("reachable"))
    checks["boot"] = boot.get("result") == "pass"
    checks["ctl_builtin_adb"] = ctl.get("result") == "pass"
    checks["guest_cnxn_localhost_5555"] = cnxn_ok
    checks["host_nc_refused_on"] = obs.get("host_nc_refused_on") == 1
    checks["host_nc_refused_off"] = obs.get("host_nc_refused_off") == 1
    checks["devmode_port_gone"] = obs.get("devmode_port_gone") == 1
    checks["host_as_before_off"] = obs.get("compare_off") == 0
    checks["hello_net_ran"] = obs.get("hello_installed") == 1 and obs.get("hello_net_done") == 1
    if check == "security":
        checks["host_as_before_on"] = obs.get("compare_on") == 0 and obs.get("compare_on2") == 0
        checks["lan_scan_before"] = all(scans.get(f"before-{f}", {}).get("scanned") == 65535 for f in ("v4", "v6"))
        checks["lan_scan_on_nothing_new"] = scan_ok("on")
        checks["lan_scan_off_nothing_new"] = scan_ok("off")
        ports = str(obs.get("udp_relay_ports", ""))
        checks["udp_relay_port_seen"] = ports not in ("", "0")
        checks["udp_peer_echo_received"] = udp.get("rx_peer", 0) >= 1 and udp.get("done") == 1
        checks["udp_probe_not_received"] = udp.get("rx_probe", 1) == 0 and udp.get("done") == 1
        checks["mdns_silent"] = mdns_silent
        # M7-06: the release shape, its gate open by 客户机联网 (on, the notice confirmed).
        checks["gate_open_by_setting"] = boot.get("outbound_gate") == "open" and boot.get("guest_net") is True
    else:
        # M7-06: the gate shut by 客户机联网 off; the DNS server unreachable as any other.
        checks["gate_shut_by_setting"] = boot.get("outbound_gate") == "shut" and boot.get("guest_net") is False
        for key in ("tcp_connect", "udp_sendto", "udp_connect"):
            checks[f"dns_{key}"] = egress_dns.get(key) == "ENETUNREACH" 
        for key in ("tcp_connect", "tcp6_mapped_connect", "udp_sendto", "udp_connect"):
            checks[f"egress_{key}"] = egress.get(key) == "ENETUNREACH"
        checks["egress_icmp"] = egress.get("icmp_sendto") == "ENETUNREACH" or egress.get("icmp_socket") == "EACCES"
        checks["peer_log_read"] = obs.get("peer_log_read") == 1
        checks["peer_marker_seen"] = obs.get("peer_lines_this_computer", 0) >= 2
        checks["peer_nothing_from_phone"] = obs.get("peer_lines_phone", 1) == 0 and obs.get("peer_lines_other", 1) == 0
    data.update(check=check, checks=checks, failed=sorted(k for k, v in checks.items() if not v))
    data["result"] = "pass" if all(checks.values()) else "fail"
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# --- M7-06: 客户机联网 (net_prefs) and the netsetting check -------------------------------------
# The App's settings file with 客户机联网 $1 (default: the key removed; on; off) and its notice
# confirmed ($2 1) or never seen (0); the App is stopped. Run as the App (run-as), from stdin.
net_prefs() {
    local net=$1 seen=$2 lines=
    case $net in
        on) lines="'    <boolean name=\"guest_net\" value=\"true\" />'" ;;
        off) lines="'    <boolean name=\"guest_net\" value=\"false\" />'" ;;
        default) ;;
        *) return 2 ;;
    esac
    [[ $seen == 1 ]] && lines="$lines '    <boolean name=\"guest_net_notice_seen\" value=\"true\" />'"
    # Each entry a line of its own; </map> taken off and put back last (no heredoc: the device's
    # sh writes those to a temporary file the App may not create).
    "${DEVICE[@]}" shell run-as "$PACKAGE" sh <<EOF
set -e
mkdir -p shared_prefs
f=shared_prefs/settings.xml
[ -s \$f ] || printf '%s\n' "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>" '<map>' >\$f
sed -i -e '/name="guest_net"/d' -e '/name="guest_net_notice_seen"/d' -e '/<\/map>/d' \$f
printf '%s\n' $lines '</map>' >>\$f
grep -q '^<map>' \$f
EOF
}
# netsetting: the targets .Net is given, the ones this phone itself reaches (Pixel 7: a VPN).
NS_ROUND=on1
NS_HOST=
NS_IP=
NS_URL=
NS_SINCE=
NS_GW=
# What this phone reaches, from its own shell: a 204 URL, its name, an address with port 80 open.
ns_targets() {
    local u h path code ip ok=1
    for u in ${APPOS_NET_URLS:-http://connectivitycheck.gstatic.com/generate_204 http://www.google.cn/generate_204 http://connect.rom.miui.com/generate_204}; do
        h=${u#http://}; h=${h%%/*}; path=/${u#http://*/}
        code=$(with_timeout 20 "${DEVICE[@]}" shell \
            "(printf 'GET $path HTTP/1.1\r\nHost: $h\r\nConnection: close\r\n\r\n'; sleep 4) | timeout 8 nc -w 6 $h 80 | head -n 1" \
            2>/dev/null | tr -d '\r') || code=
        printf 'host_http %s -> %s\n' "$u" "${code:-nothing}" >>"$OUT/host-reach.txt"
        if [[ $code == *' 204'* ]]; then NS_URL=$u; NS_HOST=$h; break; fi
    done
    ip=
    [[ -z $NS_HOST ]] || ip=$(with_timeout 10 "${DEVICE[@]}" shell ping -c 1 -W 2 "$NS_HOST" 2>/dev/null | tr -d '\r' |
        sed -n 's/^PING [^ ]* (\([0-9.]*\)).*/\1/p' | head -n 1) || ip=
    for h in ${APPOS_NET_TCP:-1.1.1.1} $ip; do
        if with_timeout 15 "${DEVICE[@]}" shell "timeout 6 nc -w 3 $h 80 </dev/null" >/dev/null 2>&1; then NS_IP=$h; break; fi
    done
    printf 'host_tcp80 %s\n' "${NS_IP:-none}" >>"$OUT/host-reach.txt"
    [[ -n $NS_URL && -n $NS_IP ]] || ok=0
    data_obs targets_reachable "$ok"
    [[ -n $NS_URL ]] || { NS_URL=http://connectivitycheck.gstatic.com/generate_204; NS_HOST=connectivitycheck.gstatic.com; }
    [[ -n $NS_IP ]] || NS_IP=1.1.1.1
    NS_GW=$("${DEVICE[@]}" shell ip route show table all 2>/dev/null | tr -d '\r' |
        sed -n 's/^default via \([0-9.]*\) dev wlan0 .*/\1/p' | head -n 1) || NS_GW=
    printf 'net_url=%s\nnet_host=%s\nnet_tcp=%s\nlan_gateway=%s\n' "$NS_URL" "$NS_HOST" "$NS_IP" "${NS_GW:-none}" >>"$OUT/env.txt"
}
# The App's log since the round began says it showed the notice: 1, else 0.
ns_notice_logged() {
    local log
    log=$("${DEVICE[@]}" logcat -d -v threadtime -T "$NS_SINCE" 2>/dev/null | tr -d '\r') || log=
    if grep -q -E ' M1 *: net notice: shown' <<<"$log"; then echo 1; else echo 0; fi
}
# .Net in the guest against this round's targets: hello-$NS_ROUND.txt and four verdicts.
ns_hello() {
    local apk=loader/out/testapks/p0-hello.apk r=$NS_ROUND f=$OUT/hello-$NS_ROUND.txt
    [[ -f $apk ]] || bash tools/testdata/apks/build.sh >"$OUT/testapks-build.txt" 2>&1 || :
    local path
    path=$(sec_gadb 20 shell pm path dev.appos.p0.hello 2>/dev/null) || path=
    if [[ $path != *package:* ]]; then
        [[ -f $apk ]] && sec_gadb 180 install -r "$apk" >>"$OUT/devmode-adb.txt" 2>&1 || :
    fi
    # Round off: .Net is not expected to be readable (hello_run's comment); two starts are enough.
    local starts=6
    [[ $r == off ]] && starts=2
    hello_run "$f" "$OUT/hello-$r" "$starts" --es host "$NS_HOST" --es ip "$NS_IP" --es url "$NS_URL" || :
    sec_gadb 20 shell rm -f /data/local/tmp/appos-m706-hello.xml >/dev/null 2>&1 || :
    grep -q '^net done' "$f" && data_obs "hello_${r}_done" 1 || data_obs "hello_${r}_done" 0
    grep -q -E '^net active=[^n]' "$f" && data_obs "hello_${r}_active" 1 || data_obs "hello_${r}_active" 0
    grep -q -E "^net dns .* -> \[[^]]" "$f" && data_obs "hello_${r}_dns" 1 || data_obs "hello_${r}_dns" 0
    grep -q -E '^net tcp .* -> ok$' "$f" && data_obs "hello_${r}_tcp" 1 || data_obs "hello_${r}_tcp" 0
    grep -q -E '^net http .* -> 204$' "$f" && data_obs "hello_${r}_http" 1 || data_obs "hello_${r}_http" 0
}
# This round's boot record as boot-$NS_ROUND.json, its gate and whether the notice was shown again.
ns_boot_seen() {
    cp -f "$OUT/boot.json" "$OUT/boot-$NS_ROUND.json"
    data_obs "gate_$NS_ROUND" "$(bash tools/py.sh -c 'import json,sys;print(json.load(open(sys.argv[1])).get("outbound_gate"))' "$(native_path "$OUT/boot.json")" 2>/dev/null || echo none)"
    [[ $NS_ROUND == on1 ]] || data_obs "notice_again_$NS_ROUND" "$(ns_notice_logged)"
}
# Restart the instance: the App stopped and launched again (a fresh boot reads the setting).
ns_restart() {
    dev_cleanup
    DEV_SERIAL=; DEV_LOCAL=; DEV_PORT=; DEV_POKE=; SO_REPANEL=0; DATA_DUMP_FAILS=0
    "${DEVICE[@]}" shell am force-stop "$PACKAGE" || :
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f files/release-smoke/boot.json files/release-smoke/ctl.json || :
    rm -f -- "$OUT/boot.json"
    NS_ROUND=$1
    NS_SINCE=$("${DEVICE[@]}" shell "date '+%m-%d %H:%M:%S.000'" | tr -d '\r')
    printf '%s restart for round %s\n' "$(date +%T)" "$1" >>"$OUT/ui-steps.txt"
    LAST_START=$SECONDS
    "${DEVICE[@]}" shell am start -W "${START[@]}" >>"$OUT/start.txt" 2>&1 || :
    data_next boot
}
# 客户机联网 to $1 (true / false) on the Settings page, and its sentence after: obs switch_$2.
ns_switch() {
    local node text
    if ! clip_set_switch guest_net "$1"; then data_obs "switch_$2" 0; return 1; fi
    sleep 1
    # The sentence under it may be below the fold (Settings in landscape): found as the switch was.
    clip_find guest_net_summary || :
    node=$(ui_node "$PACKAGE:id/guest_net_summary") || node=
    text=${node#*$'\t'}
    printf 'switch_%s_summary=%s\n' "$2" "$text" >>"$OUT/env.txt"
    if [[ $text == *下次开机生效* || $text == *'next boot'* ]]; then data_obs "switch_$2" 1; else data_obs "switch_$2" 0; fi
    cp -f "$OUT/ui.xml" "$OUT/ui-switch-$2.xml" 2>/dev/null || :
}
netsetting_step() {
    case $DATA_STEP in
        boot)
            # Round on1: the notice comes first, before any boot record.
            if [[ $NS_ROUND == on1 && -z ${NS_NOTICED:-} ]]; then
                if data_exists files/release-smoke/boot.json; then
                    data_obs notice_first 0
                    DATA_FAIL='the guest booted with no network notice first'
                    return 0
                fi
                if ui_dump && ! ui_close_system_notice && ui_find "$PACKAGE:id/net_notice_confirm" >/dev/null; then
                    NS_NOTICED=1
                    data_obs notice_first 1
                    data_exists files/release-smoke/boot.json && data_obs notice_before_boot 0 || data_obs notice_before_boot 1
                    cp -f "$OUT/ui.xml" "$OUT/ui-net-notice.xml"
                    grep -q 'VPN' "$OUT/ui.xml" && data_obs notice_names_vpn 1 || data_obs notice_names_vpn 0
                    ui_find "$PACKAGE:id/net_notice_off" >/dev/null && data_obs notice_has_off 1 || data_obs notice_has_off 0
                    ui_tap "$PACKAGE:id/net_notice_confirm" || :
                    DATA_TRIES=0
                    return 0
                fi
                data_try 'the network notice' 120
                return 0
            fi
            sockopt_step ;;
        panel|settings|dev_switch|dev_dialog|dev_on)
            sockopt_step
            [[ $DATA_STEP == client ]] && data_next "measure_$NS_ROUND"
            return 0 ;;
        measure_on1)
            ns_boot_seen
            sec_build && data_obs netprobe_built 1 || { DATA_FAIL='cannot build or push netprobe (netprobe/build.txt, devmode-adb.txt)'; return 0; }
            ns_hello
            # docs/12 §5.6: does the guest reach the phone's LAN gateway (Android 17's local network)?
            if [[ -n $NS_GW ]]; then
                sec_gadb 40 shell ping -c 3 -W 2 "$NS_GW" 2>&1 | tr -d '\r' >"$OUT/guest-ping-gateway.txt" || :
                grep -q -E '[1-9][0-9]* (packets )?received' "$OUT/guest-ping-gateway.txt" && data_obs guest_ping_gateway 1 || data_obs guest_ping_gateway 0
                sec_gadb 30 shell "timeout 8 nc -w 4 $NS_GW 80 </dev/null; echo rc=\$?" 2>&1 | tr -d '\r' >"$OUT/guest-tcp-gateway.txt" || :
                grep -q 'rc=0' "$OUT/guest-tcp-gateway.txt" && data_obs guest_tcp_gateway 1 || data_obs guest_tcp_gateway 0
                "${DEVICE[@]}" shell ping -c 3 -W 2 "$NS_GW" 2>&1 | tr -d '\r' >"$OUT/host-ping-gateway.txt" || :
                grep -q -E '[1-9][0-9]* (packets )?received' "$OUT/host-ping-gateway.txt" && data_obs host_ping_gateway 1 || data_obs host_ping_gateway 0
            fi
            data_next switch_off ;;
        switch_off)
            ns_switch false off || { data_try '客户机联网, to turn it off' 5; return 0; }
            ns_restart off ;;
        measure_off)
            ns_boot_seen
            sec_build && data_obs netprobe_built_off 1 || { DATA_FAIL='cannot build or push netprobe (netprobe/build.txt, devmode-adb.txt)'; return 0; }
            sec_keep
            sec_gadb 60 shell "$SEC_GUEST" egress "$NS_IP" 80 2>>"$OUT/devmode-adb.txt" | tr -d '\r' >"$OUT/egress-external.txt" || :
            sec_gadb 60 shell "$SEC_GUEST" egress "$SEC_PEER" 17007 2>>"$OUT/devmode-adb.txt" | tr -d '\r' >"$OUT/egress-lan.txt" || :
            sec_gadb 60 shell "$SEC_GUEST" egress 10.0.2.3 53 2>>"$OUT/devmode-adb.txt" | tr -d '\r' >"$OUT/egress-dns.txt" || :
            ns_hello
            # The guest's .Net page as the phone shows it (the App's display in front for .Net).
            if [[ $(ins_focus) != "$PACKAGE/.Main" ]]; then clip_to_display || :; fi
            "${DEVICE[@]}" exec-out screencap -p >"$OUT/hello-off-screen.png" 2>/dev/null || :
            clip_to_settings || :
            data_next switch_on ;;
        switch_on)
            ns_switch true on || { data_try '客户机联网, to turn it on' 5; return 0; }
            ns_restart on2 ;;
        measure_on2)
            ns_boot_seen
            ns_hello
            netsetting_compose
            data_next done ;;
    esac
}
ns_cleanup() {
    if [[ -n $DEV_SERIAL ]]; then
        with_timeout 20 "$ADB" -s "$DEV_SERIAL" shell rm -f "$SEC_GUEST" >/dev/null 2>&1 || :
    fi
    [[ -n $SEC_BIN ]] && rm -f -- "$SEC_BIN"
    [[ -n $SO_BIN ]] && rm -f -- "$SO_BIN"
    rm -f -- "$OUT/package.txt"
    dev_cleanup
}
# netsetting: every measure as one JSON for --verify.
netsetting_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" <<'PY'
import json
import pathlib
import sys

out, result = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
def kv(name):
    d = {}
    path = out / name
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            k, sep, v = line.partition("=")
            if sep and k.replace("_", "").isalnum():
                try:
                    d[k] = int(v)
                except ValueError:
                    d[k] = v
    return d
def load(name):
    try:
        return json.loads((out / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
obs = kv("data-observed.txt")
boots = {r: load(f"boot-{r}.json") for r in ("on1", "off", "on2")}
first = boots["on1"]
data = {k: first.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device")}
data["observed"] = obs
data["boots"] = {r: {k: b.get(k) for k in ("result", "guest_net", "outbound_gate")} for r, b in boots.items()}
eg = {n: kv(f"egress-{n}.txt") for n in ("external", "lan", "dns")}
data["egress_off"] = eg
data["hello"] = {r: (out / f"hello-{r}.txt").read_text(encoding="utf-8", errors="replace").splitlines()
                 if (out / f"hello-{r}.txt").exists() else None for r in ("on1", "off", "on2")}
def unreachable(d):
    return all(d.get(k) == "ENETUNREACH" for k in ("tcp_connect", "udp_sendto", "udp_connect")) and d.get("done") == 1
def four(r):
    return all(obs.get(f"hello_{r}_{k}") == 1 for k in ("done", "active", "dns", "tcp", "http"))
checks = {
    "notice_first": obs.get("notice_first") == 1,
    "notice_before_boot": obs.get("notice_before_boot") == 1,
    "notice_names_vpn": obs.get("notice_names_vpn") == 1,
    "gate_on1_open": boots["on1"].get("result") == "pass" and boots["on1"].get("outbound_gate") == "open"
                     and boots["on1"].get("guest_net") is True,
    "hello_on1_four": four("on1"),
    "switch_off": obs.get("switch_off") == 1,
    "gate_off_shut": boots["off"].get("result") == "pass" and boots["off"].get("outbound_gate") == "shut"
                     and boots["off"].get("guest_net") is False,
    "notice_not_again_off": obs.get("notice_again_off") == 0,
    "external_unreachable_off": unreachable(eg["external"]),
    "lan_unreachable_off": unreachable(eg["lan"]),
    "dns_unreachable_off": unreachable(eg["dns"]),
    # .Net with the gate shut ends before its window's first draw, and the guest's uiautomator and
    # logd can then not hand its lines over at all (seen on Pixel 7; the screen shows them,
    # hello-off-screen.png): when read, they must be failures; the judgement is netprobe's above.
    "hello_off_no_dns": obs.get("hello_off_done") != 1 or obs.get("hello_off_dns") == 0,
    "hello_off_no_tcp": obs.get("hello_off_done") != 1 or (obs.get("hello_off_tcp") == 0 and obs.get("hello_off_http") == 0),
    "switch_on": obs.get("switch_on") == 1,
    "gate_on2_open": boots["on2"].get("result") == "pass" and boots["on2"].get("outbound_gate") == "open"
                     and boots["on2"].get("guest_net") is True,
    "notice_not_again_on2": obs.get("notice_again_on2") == 0,
    "hello_on2_four": four("on2"),
    "targets_reachable": obs.get("targets_reachable") == 1,
}
data["lan_gateway"] = {k: obs.get(k) for k in ("guest_ping_gateway", "guest_tcp_gateway", "host_ping_gateway")}
data["hello_off_read"] = obs.get("hello_off_done") == 1
data.update(check="netsetting", checks=checks, failed=sorted(k for k, v in checks.items() if not v))
data["result"] = "pass" if all(checks.values()) else "fail"
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# --- M7-08: files --------------------------------------------------------------------------
# A node of the App's own window whose text is exactly $1, tapped; every third miss the list is
# scrolled a little (the guest's Download may hold more than a screen).
fx_tap_text() {
    local at
    at=$(bash tools/py.sh - "$(native_path "$OUT/ui.xml")" "$1" "$PACKAGE" 2>/dev/null <<'PY'
import re
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    sys.exit(1)
for node in root.iter("node"):
    if node.get("package") == sys.argv[3] and node.get("text") == sys.argv[2]:
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            print((x1 + x2) // 2, (y1 + y2) // 2)
            sys.exit(0)
sys.exit(1)
PY
) || {
        if (( DATA_TRIES % 3 == 2 )); then
            local w h
            read -r w h < <("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
            [[ -n $w ]] && "${DEVICE[@]}" shell input swipe "$((w / 2))" "$((h * 3 / 4))" "$((w / 2))" "$((h * 2 / 5))" 300
        fi
        return 1
    }
    read -r X Y <<<"$at"
    "${DEVICE[@]}" shell input tap "$X" "$Y"
    printf '%s tap "%s" at %s %s\n' "$(date +%T)" "$1" "$X" "$Y" >>"$OUT/ui-steps.txt"
}
# A value of the App's record $1 (files-import, files-export): python expression over `d`.
fx_field() {
    bash tools/py.sh - "$(native_path "$OUT/$1.json")" "$2" 2>/dev/null <<'PY' | tr -d '\r'
import json
import sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
v = eval(sys.argv[2], {"d": d})
print("" if v is None else v)
PY
}
files_step() {
    local out sum
    case $DATA_STEP in
        boot|panel|settings|dev_switch|dev_dialog|dev_on)
            sockopt_step
            [[ $DATA_STEP == client ]] && data_next files_prep
            return 0 ;;
        files_prep)
            # The file to export, made in the guest through its FUSE view as an app would.
            dev_poke
            out=$(sec_gadb 60 shell "head -c 200000 /dev/urandom > /sdcard/Download/$FX_EXPORT && sha256sum /sdcard/Download/$FX_EXPORT" 2>>"$OUT/devmode-adb.txt" | tr -d '\r') || out=
            FX_EXPORT_SHA=${out%% *}
            [[ $FX_EXPORT_SHA =~ ^[0-9a-f]{64}$ ]] || { DATA_FAIL="cannot make the guest's export file ($out)"; return 0; }
            FX_GUEST=1
            data_obs export_guest_sha256 "$FX_EXPORT_SHA"
            clip_to_display || :
            data_next files_panel ;;
        files_panel)
            if dev_dump; then
                if ui_tap "$PACKAGE:id/guest_panel_toggle"; then data_next files_menu; return 0; fi
                if (( DATA_TRIES >= 5 )) && sockopt_toggle_at; then data_next files_menu; return 0; fi
                data_try guest_panel_toggle
            else
                DATA_DUMP_FAILS=$((DATA_DUMP_FAILS+1))
                if (( DATA_DUMP_FAILS >= 3 )) && sockopt_toggle_at; then DATA_DUMP_FAILS=0; data_next files_menu; return 0; fi
                data_try 'a UI dump'
            fi ;;
        files_menu)
            if dev_dump && ui_tap "$PACKAGE:id/guest_tool_import"; then data_next files_page; return 0; fi
            (( DATA_TRIES >= 4 )) && { data_next files_panel; return 0; }
            data_try guest_tool_import ;;
        files_page) data_tap files_import files_picker ;;
        files_picker)
            ui_dump || { data_try 'the picker'; return 0; }
            grep -q 'documentsui' "$OUT/ui.xml" || { data_try 'the picker'; return 0; }
            ins_picker_tap "$FX_IMPORT" && data_next files_import_rec && return 0
            data_try "$FX_IMPORT in the picker" ;;
        files_import_rec)
            data_record files-import || { data_try 'the import record' 60; return 0; }
            [[ $(fx_field files-import 'd.get("result")') == pass ]] && data_obs import_record_pass 1 || data_obs import_record_pass 0
            FX_IMPORTED=$(fx_field files-import '(d.get("items") or [{}])[0].get("name")')
            data_obs import_name "$FX_IMPORTED"
            [[ $FX_IMPORTED =~ ^appos-files-import-[0-9]+(\ \([0-9]+\))?\.png$ ]] ||
                { DATA_FAIL="the import record names '$FX_IMPORTED'"; return 0; }
            dev_poke
            sum=$(sec_gadb 30 shell sha256sum "'/sdcard/Download/$FX_IMPORTED'" 2>>"$OUT/devmode-adb.txt" | tr -d '\r') || sum=
            data_obs guest_import_sha256 "${sum%% *}"
            out=$(sec_gadb 30 shell stat -c "'%u %g %a'" "'/sdcard/Download/$FX_IMPORTED'" 2>>"$OUT/devmode-adb.txt" | tr -d '\r') || out=
            data_obs guest_owner "$out"
            out=$(sec_gadb 30 shell ls -Z "'/sdcard/Download/$FX_IMPORTED'" 2>>"$OUT/devmode-adb.txt" | tr -d '\r') || out=
            data_obs guest_label "${out%% *}"
            data_next files_mediastore ;;
        files_mediastore)
            dev_poke
            out=$(sec_gadb 30 shell content query --uri content://media/external/file --projection _display_name:_size \
                --where "\"_display_name='$FX_IMPORTED'\"" 2>>"$OUT/devmode-adb.txt" | tr -d '\r') || out=
            if [[ $out == *"_display_name=$FX_IMPORTED"* ]]; then
                data_obs mediastore_row "${out#*Row: }"
                data_obs mediastore_listed 1
                data_next files_export_row
                return 0
            fi
            data_try 'the imported file in MediaStore' 30
            [[ -z $DATA_FAIL ]] || { data_obs mediastore_listed 0; DATA_FAIL=; data_next files_export_row; } ;;
        files_export_row)
            # Back on the Files page (the picker has returned to it).
            if dev_dump && ui_tap "$PACKAGE:id/files_export"; then data_next files_browse; return 0; fi
            data_try files_export ;;
        files_browse)
            dev_dump || { data_try 'the guest listing'; return 0; }
            fx_tap_text Download && data_next files_browse_dl && return 0
            data_try 'Download in the guest listing' ;;
        files_browse_dl)
            dev_dump || { data_try 'the guest Download'; return 0; }
            fx_tap_text "$FX_EXPORT" && data_next files_save && return 0
            data_try "$FX_EXPORT in the guest Download" ;;
        files_save)
            ui_dump || { data_try 'the save dialog'; return 0; }
            grep -q 'documentsui' "$OUT/ui.xml" || { data_try 'the save dialog'; return 0; }
            local label
            for label in SAVE Save 保存; do
                if ui_tap_picker_text "$label"; then data_next files_export_rec; return 0; fi
            done
            data_try "the save dialog's Save" ;;
        files_export_rec)
            data_record files-export || { data_try 'the export record' 60; return 0; }
            [[ $(fx_field files-export 'd.get("result")') == pass ]] && data_obs export_record_pass 1 || data_obs export_record_pass 0
            data_obs export_record_sha256 "$(fx_field files-export 'd.get("sha256")')"
            sum=$("${DEVICE[@]}" shell sha256sum "'$INS_DL/$FX_EXPORT'" 2>/dev/null | tr -d '\r') || sum=
            data_obs host_export_sha256 "${sum%% *}"
            files_compose
            data_next done ;;
    esac
}
# files: the boot, the App's two records and what was seen on both sides, as one JSON for --verify.
files_compose() {
    bash tools/py.sh - "$(native_path "$OUT")" "$(native_path "$RESULT.part")" "$FX_IMPORT" "$FX_IMPORT_SHA" "$FX_EXPORT_SHA" <<'PY'
import json
import pathlib
import re
import sys

out, result = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
pushed, import_sha, export_sha = sys.argv[3:6]
obs = {}
for line in (out / "data-observed.txt").read_text(encoding="utf-8").splitlines():
    key, _, value = line.partition("=")
    obs[key] = value
def load(name):
    try:
        return json.loads((out / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
boot, imp, exp = load("boot.json"), load("files-import.json"), load("files-export.json")
stem = pushed[:-len(".png")]
checks = {
    "boot": boot.get("result") == "pass",
    "import_record_pass": obs.get("import_record_pass") == "1",
    "import_name": re.fullmatch(re.escape(stem) + r"( \(\d+\))?\.png", obs.get("import_name", "")) is not None,
    "guest_sha256": obs.get("guest_import_sha256") == import_sha,
    "guest_owner": obs.get("guest_owner") == "1023 1023 660",
    "guest_label": obs.get("guest_label") == "u:object_r:media_rw_data_file:s0",
    "mediastore_listed": obs.get("mediastore_listed") == "1",
    "export_record_pass": obs.get("export_record_pass") == "1",
    "export_record_sha256": obs.get("export_record_sha256") == export_sha,
    "host_sha256": obs.get("host_export_sha256") == export_sha,
}
data = {k: imp.get(k) for k in ("variant", "flavor_release", "debuggable", "sdk", "device")}
data.update(check="files", observed=obs, checks=checks, failed=sorted(k for k, v in checks.items() if not v),
            import_items=imp.get("items"), export_size=exp.get("size"), export_copied=exp.get("copied"),
            export_authority=exp.get("authority"))
data["result"] = "pass" if all(checks.values()) else "fail"
result.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
PY
}
# files: every test file goes, on the host and in the guest; the forward and adb connection too.
files_cleanup() {
    if [[ $FX_PUSHED == 1 ]]; then
        "${DEVICE[@]}" shell rm -f "'$INS_DL/$FX_IMPORT'" "'$INS_DL/$FX_EXPORT'" >/dev/null 2>&1 || :
        # A save dialog that had to rename it: "<name> (1).bin" and the like, this run's nonce only.
        "${DEVICE[@]}" shell "rm -f $INS_DL/appos-files-export-$FX_NONCE*" >/dev/null 2>&1 || :
    fi
    if [[ -n $DEV_SERIAL ]]; then
        if [[ $FX_GUEST == 1 ]]; then sec_gadb 20 shell rm -f "'/sdcard/Download/$FX_EXPORT'" >/dev/null 2>&1 || :; fi
        if [[ -n $FX_IMPORTED ]]; then sec_gadb 20 shell rm -f "'/sdcard/Download/$FX_IMPORTED'" >/dev/null 2>&1 || :; fi
    fi
    rm -f -- "$OUT/package.txt"
    dev_cleanup
}
DL_FAIL=
DL_GUEST=0
if [[ $CHECK == inetgate || $CHECK == diag || $CHECK == ctl || $CHECK == devmode || $CHECK == install ||
      $CHECK == background || $CHECK == security || $CHECK == egress ]]; then
    APP_UID=$(sed -n -E 's/^ *(appId|userId)=([0-9]+).*/\2/p' "$OUT/package.txt" | head -n 1)
    [[ -n $APP_UID ]] || { printf 'no userId in dumpsys package\n' >&2; exit 1; }
    printf 'app_uid=%s\n' "$APP_UID" >>"$OUT/env.txt"
    [[ $CHECK == inetgate || $CHECK == ctl || $CHECK == install || $CHECK == security || $CHECK == egress ]] &&
        snapshot >"$OUT/netstat-before.txt"
fi
"${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -rf files/release-smoke
# clipboard: the switches back at their defaults (the App is stopped: its prefs file is still);
# the helper on the host, and the host's clip replaced by a synthetic one before the App can
# read it, so that nothing of the user's own clip is ever read.
if [[ $CHECK == clipboard ]]; then
    "${DEVICE[@]}" shell run-as "$PACKAGE" sh -c "'test -f shared_prefs/settings.xml && sed -i /clipboard_to_/d shared_prefs/settings.xml || :'" ||
        { printf 'cannot reset the clipboard switches\n' >&2; exit 1; }
    clip_build || { printf 'cannot build the clipboard helper (%s/cliptool/build.txt)\n' "$OUT" >&2; exit 1; }
    "${DEVICE[@]}" push "$CLIP_JAR" "$CLIP_TOOL" >/dev/null
    CLIP_PROBE=$(clip_tool host probe) || CLIP_PROBE=
    printf 'host %s\n' "$CLIP_PROBE" >>"$OUT/clipboard-tool.txt"
    if [[ $CLIP_PROBE == *setPrimaryClip* ]]; then data_obs tool_host 1; else data_obs tool_host 0; fi
    clip_set host "$(clip_text start h0)"
fi
# background: 后台继续运行 back at its default (on), the App being stopped; no heartbeat file.
if [[ $CHECK == background ]]; then
    "${DEVICE[@]}" shell run-as "$PACKAGE" sh -c "'test -f shared_prefs/settings.xml && sed -i /run_in_background/d shared_prefs/settings.xml || :'" ||
        { printf 'cannot reset 后台继续运行\n' >&2; exit 1; }
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f "$BG_HB"
    printf 'bg_secs=%s\n' "$BG_SECS" >>"$OUT/env.txt"
fi
# agent: a first boot's guest data (the agent is not there), and the connectivity check setting
# at its default.
if [[ $CHECK == agent ]]; then
    "${DEVICE[@]}" shell run-as "$PACKAGE" sh -c "'chmod -R u+rwX files/$GUEST_ROOT/rw/data files/$GUEST_ROOT/rw/metadata 2>/dev/null; rm -rf files/$GUEST_ROOT/rw/data files/$GUEST_ROOT/rw/metadata files/$GUEST_ROOT/rw/vdc-encrypted; test ! -e files/$GUEST_ROOT/rw/data'" ||
        { printf 'cannot reset the guest data\n' >&2; exit 1; }
    "${DEVICE[@]}" shell run-as "$PACKAGE" sh -c "'test -f shared_prefs/settings.xml && sed -i /agent_probe_/d shared_prefs/settings.xml || :'" ||
        { printf 'cannot reset the connectivity check setting\n' >&2; exit 1; }
    printf 'agent_version_code=%s\nagent_upgrade_apk=%s\n' "$AGENT_CODE" "$AGENT_UP_APK" >>"$OUT/env.txt"
fi
# M7-06 / M9-06: 客户机联网 and its notice, the App being stopped. netsetting: as a fresh install has them
# (the setting at its default, the notice never confirmed); egress and diag: the setting off (diag
# verifies the App's own export sends zero bytes on the App uid without guest background traffic);
# every other check: the default (on) and the notice confirmed, so that its boot is not held by the notice.
if [[ $CHECK == netsetting ]]; then net_prefs default 0
elif [[ $CHECK == egress || $CHECK == diag ]]; then net_prefs off 1
elif [[ ${APPOS_SECURITY_CONTROL:-0} != 1 ]]; then net_prefs default 1
fi || { printf 'cannot set 客户机联网 for this check\n' >&2; exit 1; }
# selfcheck: no cached result, so this launch checks the device again before its boot.
if [[ $CHECK == selfcheck ]]; then
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f files/selfcheck.json
fi
# M6-13: security / egress: the LAN side before the App starts (scans, the mDNS listen).
if [[ $CHECK == security || $CHECK == egress ]]; then
    sec_pre || { sec_cleanup; exit 1; }
fi
# M7-06: netsetting's targets, the ones this phone itself reaches.
if [[ $CHECK == netsetting ]]; then ns_targets; fi
# M6-13: the instance log this run reads at the end is this run's: a previous run's goes first.
"${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f "files/$GUEST_ROOT/instance.log" files/instance.log || :
LOG_SINCE=$("${DEVICE[@]}" shell "date '+%m-%d %H:%M:%S.000'" | tr -d '\r')
START=(-a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f 0x10200000 -n "$PACKAGE/.Main" --es image "$IMAGE_ID")
LAST_START=$SECONDS
"${DEVICE[@]}" shell am start -W "${START[@]}" >>"$OUT/start.txt" 2>&1 || :

RESULT="$OUT/$CHECK.json"
TIMEOUT=${APPOS_SMOKE_TIMEOUT:-300}
[[ $CHECK == download ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-1800}
[[ $CHECK == import ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-900}
[[ $CHECK == data ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-900}
[[ $CHECK == diag ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-600}
[[ $CHECK == devmode ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-900}
[[ $CHECK == install ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-900}
[[ $CHECK == clipboard ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-900}
[[ $CHECK == agent ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-1200}
[[ $CHECK == background ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-$((2 * BG_SECS + 900))}
[[ $CHECK == sockopt ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-600}
[[ $CHECK == security ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-2400}
[[ $CHECK == egress ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-1200}
[[ $CHECK == netsetting ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-2400}
[[ $CHECK == files ]] && TIMEOUT=${APPOS_SMOKE_TIMEOUT:-900}
DEADLINE=$((SECONDS+TIMEOUT))
DONE=0
: >"$RESULT.part"
while (( SECONDS < DEADLINE )); do
    if [[ $CHECK == data || $CHECK == diag || $CHECK == devmode || $CHECK == install || $CHECK == clipboard ||
          $CHECK == background || $CHECK == sockopt || $CHECK == security || $CHECK == egress || $CHECK == agent ||
          $CHECK == netsetting || $CHECK == files ]]; then
        if [[ $CHECK == egress ]]; then security_step; else "${CHECK}_step"; fi
        if [[ $DATA_STEP == done ]]; then DONE=1; break; fi
        [[ -z $DATA_FAIL ]] || break
        if [[ $DATA_STEP == boot ]] && (( SECONDS - LAST_START >= 10 )); then
            PID=$("${DEVICE[@]}" shell pidof "$PACKAGE" 2>/dev/null | tr -d '\r') || PID=
            if [[ -z "$PID" ]]; then
                LAST_START=$SECONDS
                "${DEVICE[@]}" shell am start "${START[@]}" >>"$OUT/start.txt" 2>&1 || :
            fi
        fi
        sleep 2
        continue
    fi
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/release-smoke/$CHECK.json" >"$RESULT.part" 2>/dev/null || :
    if [[ -s "$RESULT.part" ]] && bash tools/py.sh - "$(native_path "$RESULT.part")" 2>/dev/null <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    json.load(stream)
PY
    then
        DONE=1
        break
    fi
    if [[ $CHECK == download || $CHECK == import ]]; then
        download_step
        download_ps
        [[ -z $DL_FAIL ]] || break
    fi
    if (( SECONDS - LAST_START >= 10 )); then
        PID=$("${DEVICE[@]}" shell pidof "$PACKAGE" 2>/dev/null | tr -d '\r') || PID=
        if [[ -z "$PID" ]]; then
            LAST_START=$SECONDS
            "${DEVICE[@]}" shell am start "${START[@]}" >>"$OUT/start.txt" 2>&1 || :
        fi
    fi
    sleep 2
done
if [[ $DONE == 0 && -z $DATA_FAIL ]]; then
    printf 'Timed out waiting for files/release-smoke/%s.json\n' "$CHECK" >&2
fi
mv -f "$RESULT.part" "$RESULT"
"${DEVICE[@]}" logcat -d -b all -v threadtime -T "$LOG_SINCE" 2>/dev/null | tr -d '\r' |
    grep -E ' M1(-ERR)? *:| AppOSGfx *:| gfxstream *:|avc: +denied|com\.jacksonlin\.labs\.appos' |
    grep -v -E ' adbd *:' >"$OUT/logcat.txt" || true
"${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/instance.log" 2>/dev/null |
    tail -c 262144 >"$OUT/instance-tail.log" || :
"${DEVICE[@]}" exec-out screencap -p >"$OUT/screen.png" 2>/dev/null || :
[[ -s "$OUT/screen.png" ]] || rm -f "$OUT/screen.png"
# import: a dump or screenshot of the system picker shows the user's own files; not kept.
if [[ $CHECK == import || $CHECK == diag || $CHECK == install ]] && grep -q 'documentsui' "$OUT/ui.xml" 2>/dev/null; then
    rm -f -- "$OUT/ui.xml" "$OUT/screen.png"
    printf 'picker on screen at the end: its dump and screenshot not kept\n' >>"$OUT/ui-steps.txt"
fi
# files (M7-08): the picker's dumps and the App's guest listing hold file names that are not the
# test's: no dump or screenshot of this check is kept.
if [[ $CHECK == files ]]; then
    rm -f -- "$OUT/ui.xml" "$OUT/screen.png"
fi
STATUS=1
if [[ $DONE == 1 ]]; then
    set +e
    bash tools/release-smoke.sh --verify "$CHECK" "$RESULT" 2>&1 | tee "$OUT/verify.txt"
    STATUS=${PIPESTATUS[0]}
    set -e
fi
if [[ $CHECK == diag ]]; then
    diag_unplant
    if [[ -n $DIAG_ZIP_PATH ]]; then "${DEVICE[@]}" shell rm -f "$DIAG_ZIP_PATH" || :; fi
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: diag: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
fi
if [[ $CHECK == devmode ]]; then
    dev_cleanup
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: devmode: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
fi
if [[ $CHECK == clipboard ]]; then
    clip_cleanup
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: clipboard: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
    printf 'release-smoke: clipboard: the host clipboard now holds a synthetic test string\n' | tee -a "$OUT/verify.txt"
fi
if [[ $CHECK == background ]]; then
    bg_cleanup
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: background: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
fi
if [[ $CHECK == sockopt ]]; then
    sockopt_cleanup
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: sockopt: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
fi
if [[ $CHECK == netsetting ]]; then
    ns_cleanup
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: netsetting: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
fi
if [[ $CHECK == security || $CHECK == egress ]]; then
    sec_cleanup
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: %s: %s\n' "$CHECK" "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
    if [[ -s $RESULT ]]; then
        bash tools/py.sh - "$(native_path "$RESULT")" <<'PY' 2>&1 | tee -a "$OUT/verify.txt" || :
import json
import sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("control"):
    print(f"release-smoke: security: P0 control: exposure found {d.get('exposure_found')}: {d.get('exposed')}")
else:
    print(f"release-smoke: {d.get('check')}: failed checks: {d.get('failed')}")
PY
    fi
fi
if [[ $CHECK == files ]]; then
    files_cleanup
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: files: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
    if [[ -s $RESULT ]]; then
        bash tools/py.sh -c 'import json,sys;d=json.load(open(sys.argv[1],encoding="utf-8"));print("release-smoke: files: failed checks:",d.get("failed"))' \
            "$(native_path "$RESULT")" 2>/dev/null | tee -a "$OUT/verify.txt" || :
    fi
fi
if [[ $CHECK == install ]]; then
    if [[ $INS_PUSHED == 1 ]]; then
        "${DEVICE[@]}" shell rm -rf "$INS_SPLIT_DIR" "$INS_DL/appos-test-hello.apk" "$INS_DL/appos-test-noarm64.apk" || :
    fi
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: install: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
fi
if [[ $CHECK == agent ]]; then
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: agent: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
    if [[ $AGENT_UPGRADED == 1 ]]; then
        "${DEVICE[@]}" shell am force-stop "$PACKAGE" || :
        if "${DEVICE[@]}" install -r -d "$APK" >"$OUT/install-back.txt" 2>&1; then
            printf 'release-smoke: agent: the tested APK (versionCode %s) is installed again; the guest keeps the newer agent until the next boot\n' "$AGENT_CODE" | tee -a "$OUT/verify.txt"
        else
            printf 'release-smoke: agent: put the tested APK back: adb -s %s install -r -d %s\n' "$SERIAL" "$APK" | tee -a "$OUT/verify.txt"
        fi
    fi
fi
if [[ $CHECK == data ]]; then
    if [[ -n $DATA_FAIL ]]; then
        printf 'release-smoke: data: %s\n' "$DATA_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
    if [[ -f "$OUT/data_image.json" ]]; then
        printf 'release-smoke: data: the store on %s is deleted; restore it: bash tools/device-guest.sh %s\n' "$SERIAL" "$SERIAL" |
            tee -a "$OUT/verify.txt"
    fi
fi
# download, import: what the walk saw; download: the resume the staged .part asked for.
if [[ $CHECK == download || $CHECK == import ]]; then
    if [[ -n $DL_FAIL ]]; then
        printf 'release-smoke: %s: %s\n' "$CHECK" "$DL_FAIL" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
    if [[ $DL_DECLINED != 1 ]]; then
        printf 'release-smoke: %s: the Disagree page was never reached\n' "$CHECK" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
    if [[ $DL_GUEST != 0 ]]; then
        printf 'release-smoke: %s: a process of %s other than the App ran meanwhile (ps-during.txt)\n' "$CHECK" "$APP_USER" | tee -a "$OUT/verify.txt"
        STATUS=1
    fi
    if [[ $CHECK == import ]]; then
        # The user's zip: still there, same size and time; nothing of it under files/image.
        AFTER=$("${DEVICE[@]}" shell stat -c %s,%Y "$IMPORT_PATH" 2>/dev/null | tr -d '\r') || AFTER=
        printf 'import_zip_stat_after=%s\n' "$AFTER" >>"$OUT/env.txt"
        "${DEVICE[@]}" exec-out run-as "$PACKAGE" ls -la files/image >"$OUT/files-image.txt" 2>&1 || :
        if [[ $AFTER != "$IMPORT_STAT" ]]; then
            printf 'release-smoke: import: the zip in Download changed (%s, was %s)\n' "$AFTER" "$IMPORT_STAT" | tee -a "$OUT/verify.txt"
            STATUS=1
        fi
        if grep -q -E "(^|[[:space:]])${IMAGE_ID}\\.zip(\\.part(\\.state(\\.tmp)?)?)?$" <(tr -d '\r' <"$OUT/files-image.txt"); then
            printf 'release-smoke: import: %s zip artifact under files/image (files-image.txt)\n' "$IMAGE_ID" | tee -a "$OUT/verify.txt"
            STATUS=1
        fi
    fi
    if [[ $CHECK == download && $DONE == 1 && $DL_OFFSET -gt 0 ]]; then
        if ! bash tools/py.sh - "$(native_path "$RESULT")" "$DL_OFFSET" "$DL_SIZE" <<'PY' 2>&1 | tee -a "$OUT/verify.txt"
import json
import sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
offset, size = int(sys.argv[2]), int(sys.argv[3])
errors = []
if data.get("resumed_from") != offset:
    errors.append(f"resumed_from {data.get('resumed_from')} is not the staged offset {offset}")
if data.get("http") != 206 or data.get("restarts") != 0:
    errors.append(f"http {data.get('http')}, restarts {data.get('restarts')}: not a plain resume")
if data.get("fetched") != size - offset:
    errors.append(f"fetched {data.get('fetched')}, expected {size - offset}")
for error in errors:
    print(f"release-smoke: download: {error}")
if errors:
    sys.exit(1)
print(f"release-smoke: download: resumed at {offset} with 206, fetched {size - offset} over the network")
PY
        then
            STATUS=1
        fi
    fi
    # The store the App installed (the pointer is all that names it: CR M5-09-1).
    NEW=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/store.current" 2>/dev/null | tr -d '\r\n') || NEW=
    printf 'store_after=%s\n' "$NEW" >>"$OUT/env.txt"
fi
# inetgate: the host at the Launcher against the host before. A socket some other App
# opened or closed meanwhile is retried a few times; one the guest holds stays.
if [[ ( $CHECK == inetgate || $CHECK == ctl || $CHECK == install ) && $DONE == 1 && $STATUS == 0 ]]; then
    STATUS=1
    for TRY in 1 2 3 4 5; do
        snapshot >"$OUT/netstat-after.txt"
        set +e
        bash tools/release-smoke.sh --compare "$OUT/netstat-before.txt" "$OUT/netstat-after.txt" "$APP_UID" \
            >"$OUT/compare.txt" 2>&1
        STATUS=$?
        set -e
        printf 'try %s: exit %s\n' "$TRY" "$STATUS" >>"$OUT/compare-tries.txt"
        [[ $STATUS == 0 ]] && break
        sleep 3
    done
    cat "$OUT/compare.txt"
fi
if [[ ${APPOS_SMOKE_KEEP:-0} != 1 ]]; then
    # import: a picker this run opened and left on screen (a failed walk) goes back first.
    # (BACK first goes up a folder in the picker: a few, while it is on top.)
    for _ in 1 2 3 4 5; do
        [[ $CHECK == import || $CHECK == diag || $CHECK == install || $CHECK == files ]] && "${DEVICE[@]}" shell dumpsys window | tr -d '\r' |
            grep -q 'mFocusedApp=.*documentsui.*PickActivity' || break
        "${DEVICE[@]}" shell input keyevent KEYCODE_BACK || :
        sleep 1
    done
    "${DEVICE[@]}" shell am force-stop "$PACKAGE" || :
    # sockopt: the gate-open test build does not stay on the device: the default debug APK goes back.
    # (M6-13: so does any security / egress run's build, the P0 control's above all.)
    # M7-06 / M9-06: egress, diag and netsetting leave 客户机联网 at its default (on), the notice confirmed.
    if [[ $CHECK == egress || $CHECK == diag || $CHECK == netsetting ]]; then net_prefs default 1 || :; fi
    if [[ $CHECK == sockopt || $CHECK == security || $CHECK == egress || $CHECK == netsetting ]]; then
        if [[ -f loader/out/app/appos-m1.apk ]] && "${DEVICE[@]}" install -r loader/out/app/appos-m1.apk >"$OUT/reinstall.txt" 2>&1; then
            printf 'release-smoke: %s: the default debug APK (appos-m1.apk) is installed again\n' "$CHECK" | tee -a "$OUT/verify.txt"
        else
            printf 'release-smoke: %s: put the default debug APK back: bash loader/app/build.sh, then adb -s %s install -r loader/out/app/appos-m1.apk\n' "$CHECK" "$SERIAL" | tee -a "$OUT/verify.txt"
            STATUS=1
        fi
    fi
    # background: 后台继续运行 back at its default once the App is stopped, and the home screen
    # in front again (not the Dialer it pushed the App behind, which the next preflight refuses).
    if [[ $CHECK == background ]]; then
        "${DEVICE[@]}" shell input keyevent KEYCODE_HOME || :
        "${DEVICE[@]}" shell run-as "$PACKAGE" sh -c "'test -f shared_prefs/settings.xml && sed -i /run_in_background/d shared_prefs/settings.xml || :'" || :
    fi
fi
printf 'Collected %s\n' "$OUT"
exit "$STATUS"
