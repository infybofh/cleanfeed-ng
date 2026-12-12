# cleanfeed-ng 2026.12.7-gw release notes

`2026.12.7-gw` is a release of the go-while/cleanfeed-ng fork:
`2026.12.6-gw` plus the fixes below, from a second review of the whole
code (Astra 6.3) and a second opinion on those fixes, on the fork's
branch `integration/2026-12`. The `-gw` suffix marks the fork. Read
`UPGRADING.md` before upgrading: it lists the behaviour changes of every
2026.12.x-gw release.

## Fixes

Configuration and reload:

- A reload kept `%Peer_Policies`, `%Hierarchy_Policies` entries and
  `local_*` hooks that the new `cleanfeed.local` no longer defines.
- A regex list whose first line starts, or whose last line ends, with an
  unescaped `|` matched every article; a rule ending in a literal `\|`
  lost its separator.
- With `bad_reload_mode` `mtime` (the default) or `both`, a list that
  could not be read stayed empty until a forced reload.

MIME and binaries:

- In `image_allowed` groups a photo hid a zip or a nameless attachment
  when the photo came first, also when the attachment had no
  `Content-Type`.
- A plain text post quoting a header such as `Content-Type:
  application/json` (a pasted HTTP response) was rejected as a binary.
- A folded part `Content-Type` reversed the multipart HTML decision.
- `index.html.patch` was rejected as an HTML attachment.

EMP and history:

- With `phr_aggressive`, articles without a posting host whose Path ends
  in a bare `.POSTED` shared one PHR counter across unrelated injectors.
- A cancel for a rejected Message-ID past `MIDmaxlife` was refused until
  the next history trim.
- A restored EMP dump kept its counts without the decay due since it was
  saved; the dump is now written atomically.
- An EMP rate cutoff equal to its ceiling never fired; it is now a
  configuration error. A `supersedes_max_*` limit at or above
  `supersedes_ceiling` is logged as a warning.

Metrics and policy:

- A policy resolving to mode `off` still applied the byte-profile
  check; the byte share was truncated; yEnc `part=0` without `total=` was
  missed.
- Audit, quarantine and trusted-bypass events counted twice in the peer
  and hierarchy counters, and filled the tables with
  `metrics_enabled => 0`.
- The metrics CSV followed `stats_interval` instead of
  `metrics_csv_interval`, and status snapshots ran one article ahead.

Tools:

- `cleanfeed-admin.pl --check-config` passed a list it could not open,
  and did not warn about a list cleanfeed ignores for having more than
  5000 alternatives (the default `external_regex_max_count`).
- The example `local_filter_reject` never saved EMP rejects; debug batch
  files had no blank line between headers and body.
- `badurls_tool/badurl.py`: multibyte logs, blank list rows, full URLs
  and `www.` hosts in `include_list`, regex characters in those URLs,
  and https:// URLs.

## Behaviour changes to check before upgrading

See `UPGRADING.md`, section 2026.12.7-gw. The ones most likely to matter
on a running server: the peer and hierarchy counters change meaning, the
metrics CSV gets about twelve times as many rows with the defaults, an
EMP rate cutoff equal to its ceiling is now a configuration error, and
the EMP dump needs a writable directory.

## Not in this release

- A pasted header line inside the text part of a real multipart article
  is still read as a MIME part header.
- When `cleanfeed.local` loads but fails validation, its new values stay
  in effect while the log says the previous settings are in use.

## Tests

- Unit tests for every fix; each changed Perl test file fails on
  `2026.12.6-gw` and passes at this release, except
  `tests/code_quality.t`, whose own check was repaired, and the version
  test.
- Full suite on Perl 5.26.1 (openSUSE Leap 15.6, Python 3.6), 5.40.1
  (Debian 13) and 5.44.0 (Arch).
- Go end-to-end tests (`tests/e2e`) inside a real innd 2.7.3 (Debian 13,
  Perl 5.40.1), now run without the Go test cache.

## Upgrading

Replace `cleanfeed` (and the tools you use) and reload the Perl filter
(`ctlinnd reload filter.perl 'cleanfeed-ng 2026.12.7-gw'`), or restart
INN when changing the embedded Perl. On the first article processed after
the reload, confirm the runtime banner shows `version=2026.12.7-gw`, and
run `cleanfeed-admin.pl --check-config`.
