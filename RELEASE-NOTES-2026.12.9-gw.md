# cleanfeed-ng 2026.12.9-gw release notes

`2026.12.9-gw` is a release of the go-while/cleanfeed-ng fork:
`2026.12.8-gw` plus the fixes below, on the fork's branch
`integration/2026-12`. The `-gw` suffix marks the fork. Read
`UPGRADING.md` before upgrading: it lists the behaviour changes of every
2026.12.x-gw release.

## Binary scan speed

- A 1 MB yEnc post cost the filter about 50 to 140 ms on our test VMs,
  mostly regexes Perl tried at every byte of the body. The yEnc marker
  lines are now found with `index()`, the line length and newline run
  checks run in linear time, and the phone, URL, `<img` and bare LF
  checks run only after a cheap test: a few ms per post.
- A yEnc block placed behind enough text to leave the head and tail scan
  window was not detected as a binary. The marker search now covers the
  whole body.

## Upstream review 4

- Fixes for the 21 findings of upstream review 4: NNTP dot stuffing and
  the terminator are removed before the checks, MIME part boundaries and
  extended `filename*` parameters are respected, posting identities are
  kept apart and EMP counters age before the next hit, group flags, hook
  decisions and list appends stay independent, and `badurl.py`
  de-duplicates manual hosts by their normalized name.

## Third Astra 6.3 review of 2026.12.8-gw

- A rejection suppressed by `local_filter_reject` or bypassed by a
  trusted list ended filtering at about thirty checks; filtering now goes
  on to the next check.
- A crosspost merged the hierarchy policies of all its groups; each
  group now keeps its own policy and the strictest outcome wins.
- A `cleanfeed.local` that failed validation stayed partly in effect;
  any failure now leaves the previous settings in effect.
- With a `bad_url` list loaded, a long body line without spaces took
  quadratic time (more than 20 s for 64 kB); the lists now match in
  linear time.
- Further fixes to MIME, HTML, URL scoring, control message, EMP, metrics
  and list reload handling: see `CHANGELOG.md`.

## Behaviour changes to check before upgrading

See `UPGRADING.md`, section 2026.12.9-gw: yEnc markers are searched in
the whole body, a body ending in a lone `.` line is taken as innd's wire
format, the filter sees the body without dot stuffing, and a suppressed
or bypassed rejection no longer accepts the article outright.

## Not in this release

- The uuencode and raw Base64 binary checks still read only the first
  `binary_scan_bytes` and the last `binary_scan_tail_bytes` of the body;
  only the yEnc marker search covers the whole body.

## Tests

- `tests/scan_speed.t` (default line limit on a body over 1 MiB, 3000
  random bodies against the old line-by-line check, yEnc marker cache
  size), new padding cases in `tests/binary_detection.t` and
  `tests/review4_findings.t` fail on the code before these fixes
  (`integration/2026-12` at `ed3e5d8`) and pass at this release.
- The end-to-end suite in `tests/e2e` is now Perl with core modules only
  (run it with `tests/e2e/run-e2e.sh`).
- Full unit suite on Perl 5.26.1 (openSUSE Leap 15.6) and 5.38.2
  (Ubuntu 24.04).
- Perl end-to-end tests inside a real innd: INN 2.6.5 (Leap 15.6) and
  INN 2.7.3 (Debian 13).

## Upgrading

Replace `cleanfeed` and reload the Perl filter
(`ctlinnd reload filter.perl 'cleanfeed-ng 2026.12.9-gw'`), or restart
INN when changing the embedded Perl. On the first article processed after
the reload, confirm the runtime banner shows `version=2026.12.9-gw`, and
run `cleanfeed-admin.pl --check-config`.
