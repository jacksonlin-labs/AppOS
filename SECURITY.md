# Security policy

## Scope

AppOS is **not a security sandbox**: guest apps run under the same Linux uid as the AppOS app,
and nothing here should be read as isolation between them. What AppOS does promise, and what we
treat as a security bug when it breaks:

- With default settings the guest exposes **no listening port** to other host apps or the LAN, and
  guest processes never hold a host internet socket; outbound traffic only leaves through the relay
  when *Guest networking* is on (developer mode deliberately lifts the port promise).
- Release builds contain no debug or test switches.
- AppOS downloads images only from `dl.google.com` and verifies them against the catalog; imports
  only accept unmodified official ZIPs that match it.
- Diagnostics are never uploaded automatically; GitHub reports carry only the five fields shown
  for confirmation.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/jacksonlin-labs/AppOS/security/advisories/new).
Include the AppOS version, phone model and Android version, and steps to reproduce. We aim to
acknowledge reports within a week. This is a volunteer, non-commercial project; there is no bug
bounty.

## Verifying releases

Release APKs are signed with the AppOS release key. Its certificate SHA-256 digest is in
[`tools/release-cert.sha256`](tools/release-cert.sha256); check an APK with
`apksigner verify --print-certs appos-<version>-release.apk` or
`bash tools/release-check.sh appos-<version>-release.apk`.
