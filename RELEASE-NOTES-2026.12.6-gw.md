# cleanfeed-ng 2026.12.6-gw release notes

`2026.12.6-gw` is a release of the go-while/cleanfeed-ng fork:
`2026.12.5-gw` plus the fixes below, from a review of the whole code
(Astra 6.3), on the fork's branch `integration/2026-12`. The `-gw` suffix
marks the fork. Read `UPGRADING.md` before upgrading: it lists the
behaviour changes of every 2026.12.x-gw release.

## Fixes

- Image placement: a group matching both `bin_allowed` and
  `image_allowed` (such as `alt.binaries.pictures.misc`) counted twice, so
  an image crossposted from it to a text group was accepted. Each
  destination now counts once, and a `bad_bin` destination allows no
  images.
- A feed whose articles were all rejected by the lightweight guards or the
  policy engine skipped history trimming and status-file writes; with
  `block_late_cancels` on, rejected Message-IDs were kept past their
  lifetime.
- With `policy_enabled => 0`, the byte-profile check in `policy` scope
  still applied peer and hierarchy policies.
- The configuration fingerprint hashed file contents without names or
  lengths (moving a rule from `bad_subject` to `bad_body` kept the same
  fingerprint) and read files from disk instead of the inputs actually
  loaded.
- `badurls_tool/badurl.py` restored expired counts when it rescanned an
  unchanged log; it now keeps the last scanned line per log.
- `tools/cleanfeed-audit-analyzer.py` skipped events without a reason
  (accepts), cut reasons at an escaped quote, and did not start on
  Python 3.6.

## Behaviour changes to check before upgrading

See `UPGRADING.md`, section 2026.12.6-gw: image crossposts and `.d`
groups, the byte-profile check with `policy_enabled => 0`, the new
fingerprint format, the `badurl.py` database table and the analyzer's
changed totals.

## Not in this release

- `%Hierarchy_Policies` with crossposts to several hierarchies (a later
  permissive hierarchy can override a stricter one) still needs a
  redesign.
- A reason cut to 240 characters right after a backslash can confuse the
  audit analyzer.

## Tests

- Unit tests for every fix; each changed test file fails on
  `2026.12.5-gw` and passes at this release. The analyzer's Python 3.6
  fix is covered by `tests/offline_tools.t` on the openSUSE Leap 15.6
  host, where it failed before the fix.
- Full suite on Perl 5.26.1 (openSUSE Leap 15.6, Python 3.6), 5.40.1
  (Debian 13) and 5.44.0 (Arch).
- Go end-to-end tests (`tests/e2e`) inside a real innd 2.7.3 (Debian 13,
  Perl 5.40.1).

## Upgrading

Replace `cleanfeed` (and the tools you use) and reload the Perl filter
(`ctlinnd reload filter.perl 'cleanfeed-ng 2026.12.6-gw'`), or restart
INN when changing the embedded Perl. On the first article processed after
the reload, confirm the runtime banner shows `version=2026.12.6-gw`, and
run `cleanfeed-admin.pl --check-config`.
