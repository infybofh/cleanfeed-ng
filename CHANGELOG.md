# Changelog

All notable changes to cleanfeed-ng are documented here.

## Unreleased

### Changed

- The "ctlinnd mode" stats line labels the EMP numbers as table sizes:
  "EMP keys MD5: n  PHL: n  PHN: n  PHR: n  FSL: n" (before: "MD5: n ..."),
  which read like rejects.  Scripts that match "MD5:" right after "Reject:"
  or "Refuse:" need the new prefix.
- Any line starting with `=ybegin` (only blank text before it) makes the
  article a yEnc binary; before, it also needed `size=` and `name=` and a
  line length, `=ypart` or `=yend`, or `detect_malformed_yenc` and a
  `=ypart` or `=yend` line.  `detect_malformed_yenc` has no effect now.
- A second `=ybegin` line drops the file name, so the article is no image:
  a decoy image name before the real file no longer passes an image group.
- The scoring rules MalfLines (+2 for a body line ending in a bare LF)
  and 2CR (+3 for CR CR in the body) are gone: they mark broken client or
  gateway software, not spam (0.4% of the accepted articles of a live
  server have a bare LF).
- An attachment part without `Content-Type` whose delimiter lies between
  the head and the tail of the scan window of a large article is no longer
  searched for in the tail alone.

### Fixed

- A `local_flag_*` or `local_filter_*` hook in `cleanfeed.local` that dies
  no longer ends `filter_art()` (innd turned Perl filtering off after it):
  the article is checked without that hook, the error is logged at most once
  a minute, and a dying `local_filter_reject` keeps the rejection.
- A list file replaced by a dangling symlink or a directory keeps its live
  rules and is read again at the next check, like an unreadable file.
- The EMP history is also saved when innd shuts down (`ctlinnd shutdown` or a
  signal); a shutdown while throttled keeps the dump made at the throttle.
- The stats, trim, list-reload and metrics timers restart after the system
  clock steps back, instead of waiting until the clock catches up.
- Quoted `Injection-Info` and `Content-Type` parameters are matched in runs
  of ordinary characters: a 900 kB quoted value took about 0.5 to 2 s per
  `Injection-Info` call and 0.3 s in `Content-Type`, now about 1 to 2 ms.
  A value made of `\"` escapes is still read one escape at a time (linear,
  about 0.3 to 0.5 s at 900 kB).
- The uuencode and Base64 line checks find line starts with `^` and `/m`
  (a 282 kB text body: 17 ms and 10 ms before, under 1 ms now).
- A single-part yEnc file whose name contains `part=` is labelled
  "yEnc encoded", not "yEnc multipart" (#5).
- SECURITY.md sends private reports to infybofh/cleanfeed-ng.
- An ASCII-armored PGP signature inside a forwarded or nested signed mail,
  and an armored PGP key attachment, made a text article a binary ("MIME
  binary part (application/pgp-signature)"); since 2026.12.2-gw only the
  top-level signature of a signed post was exempt.  Such parts are text at
  any depth now; a part only labelled so (Base64, no armor) still counts.
- A multipart article whose quoted boundary starts with a space
  (`boundary=" part"`) had its part headers taken for pasted text, so
  its binary and HTML parts were not checked (since 2026.12.9-gw).
- A body of nothing but yEnc marker lines (`=ybegin` repeated to 1 MB)
  stored every line and cost the filter about 0.3 s per article (since
  2026.12.9-gw); the scan now ends at the second `=ybegin` line.
- A Control field folded before its verb or before the group name of a
  newgroup passed the control rules: the filter now unfolds it, as
  controlchan does before it acts.
- White space inside the Path field kept a padded or folded entry out of
  the bad path lists; the filter drops it, as innd does.
- The "www example com" score test (`$spacecom`) took seconds on a body
  with `www` and a few thousand digits: the separator and name classes
  shared digits and `-`.  They share nothing now; separators of digits or
  hyphens alone no longer count.
- The OnlyURL score test took about 4.5 s on a one-line body of a 16 kB
  URL followed by a word: the host and the text after it were tried in
  every split.  They are matched once now; the verdicts do not change.
- A reject reason that quotes a folded header (`Forged approval:` with a
  folded Approved field, or a list rule matching across a fold) carried
  the line end into innd's NNTP reply and logs.  Control characters in
  reasons become a space now.
- `Content-Type: text/plain` with `Content-Transfer-Encoding: base64` let
  a yEnc or uuencoded body pass as text: is_binary() returned before
  those checks.  The exemption now only keeps the lines of a Base64 text
  body from counting as raw Base64.
- `Newsgroups:` or `Followup-To:` with whitespace before the first group
  (a folded field) gave an empty first group: group counts were one too
  high, allexclude and the `*_exclude` checks failed, and single-group
  posts to binary, image, HTML and restricted hierarchies were rejected.
- `cleanfeed-admin.pl --check-config` said nothing about an external
  regex list that cleanfeed ignores: nested quantifiers are an error now,
  a list longer than the default `external_regex_max_length` a warning.
- `badurl.py --insert` kept `http://`, `https://` and `www.`, so the
  written rule never matched cleanfeed's URL scan; `--insert`, `--delete`
  and the rules written from older database rows strip them now.
- A reload that cannot open an existing external regex or hash file
  dropped its rules until the next good reload; the loaded rules stay now.
- In a multipart article larger than `binary_scan_bytes` plus
  `binary_scan_tail_bytes`, a pasted HTTP response with a non-text
  `Content-Type` made the article a binary.  The scan window is now cut
  at whole lines, and such text is read as text in any size of article.
- With `anomaly_mode` `reject`, only the first article over
  `anomaly_peer_articles` or `anomaly_host_articles` was rejected; every
  one over the limit is now.

## 2026.12.9-gw - go-while/cleanfeed-ng fork release

2026.12.8-gw plus the fixes from the third Astra 6.3 review of
2026.12.8-gw, the fixes for upstream review 4 and the binary scan speed
work. See `RELEASE-NOTES-2026.12.9-gw.md` and `UPGRADING.md`.

### Fixed

- Fixes for the 21 findings of upstream review 4: the filter works on
  the article without NNTP dot stuffing and terminator, MIME part
  boundaries and extended `filename*` parameters are respected, posting
  identities are kept apart and EMP counters age before the next hit,
  group flags, hook decisions and list appends stay independent, and
  `badurl.py` de-duplicates manual hosts by their normalized name.

- Binary checks scanned a 1 MB yEnc post with regexes Perl tried at every
  byte: about 50 to 140 ms per post in the filter.  The yEnc marker lines
  are now found with `index()`, the line length, newline run, phone, URL,
  `<img` and bare LF checks run in linear time or after a cheap test, and
  the wire format is recognised without counting lines: a few ms per post.
- A yEnc block placed behind enough text to leave the head and tail scan
  window was not detected as a binary; the marker search covers the whole
  body.
- A rejection suppressed by `local_filter_reject` or bypassed by a trusted
  list ended filtering at about thirty rule sites and left the article
  uncounted; filtering now goes on, and accepted plus rejected equals the
  articles counted.
- `WebSocket`, `UserNotFound` and other words starting with a web-host
  prefix scored as a body that is only a URL.
- An image name in a part header field before `Content-Type` was lost,
  turning a permitted photo into a misplaced binary.
- A nested multipart part was searched as one text, so a disposition and
  an encoding from two different inner parts made a binary attachment.
- The MIME HTML checks missed `Content-Type:text/html` and
  `Content-Type:text/plain` without a space, and took `text/htmlx` for
  `text/html`.
- `newgroup <name> moderated` was checked against `poison_groups` with
  its argument.
- `score_exclude` was missing from the `%config_append` keys; an addition
  to a list set to `'0'` kept the `0`.
- `flood_groups` turned PHN off even with PHR off; `phr_exempt` did not
  cover the PHR host taken from Path.
- Audit events were logged with `policy_log_matches = 0`.
- `MIDmaxlife = 0` kept rejected Message-IDs for one hour.
- The article-count list reload counted only accepted articles.
- A list replaced while the others loaded kept its new mtime with the old
  rules, so it was not read again.
- A filter reload wrote a snapshot with reset totals and old per-peer
  tables, kept the top tables across reloads, and divided new totals by
  the time since the first load.
- The EMP histories decayed by at most one step per trim, so a burst seen
  before a long quiet spell could reject the next post.
- `logart` with the internals bit wrote the cached body.
- `bad_hosts` and `bad_hosts_central` entries with capitals never matched
  the lowercased posting host.
- The shipped `html_allowed` had `\.` in double quotes, so
  `^microsoft.` matched `microsoft365.*`.
- `cleanfeed-admin.pl --check-config` passed numbered back-references,
  which mean another group once cleanfeed joins the rules.
- The `bad_url*` samples and `badurl.py` rules matched as the start of
  other domains, and the sample paths not before a CR; the
  `bad_body` sample sentence matched only a body of exactly that line.
- The header look-back added for image names is bounded to 30 lines and
  4 kB and runs only for binary media types (review round 1).
- With a `bad_url` or `bad_url_central` list loaded, a long body line
  without spaces (such as `www.` repeated) took quadratic time: more than
  20 seconds for 64 kB inside innd. The lists are now matched in linear
  time with the same decisions.
- A structured reason cut at 240 characters could end inside an escape,
  so the closing quote was escaped and the audit analyzer lost the
  reason.
- A `Content-Type` line quoted inside the text part of a real multipart
  article (a pasted HTTP response) was read as a part header, so the
  article counted as a binary. A header block that follows a line of
  ordinary text no longer counts as a part header.
- A crosspost merged the hierarchy policies of all its groups into one,
  so the last sorted group decided: a general policy applied for
  `example.zulu` could lift the size or binary limit set for
  `example.alpha`. Each destination group now keeps its own policy and
  mode, and the strictest outcome wins.
- A `cleanfeed.local` that failed validation stayed in effect, values it
  set before failing to load were applied, and a `local_config()` that
  died reached the load guard, while the log said that built-in or
  previous settings were in use. Now any failure leaves the previous
  settings, restricted groups, policy tables and hooks in effect (the
  built-in ones at the first load).

### Documentation

- `trusted_bypass_content` does not cover the `bad_url*` lists: they only
  add scoring points (`trusted_bypass_scoring`).
- `binary_scan_bytes` and `binary_scan_tail_bytes` set to 0 mean the
  defaults.
- `bad_body` is not applied to followups or to articles posted only to
  report groups; `CF-BAD-HOST` concerns the posting host only.

### Tests

- The end-to-end suite in `tests/e2e` is Perl with core modules only
  instead of Go; run it with `tests/e2e/run-e2e.sh`.

## 2026.12.8-gw - go-while/cleanfeed-ng fork release

2026.12.7-gw plus the fixes from a review of 2026.12.7-gw by Muse Ember
1.1, sent in by an anonymous submitter. See
`RELEASE-NOTES-2026.12.8-gw.md` and `UPGRADING.md`.

### Fixed

- The EMP dump was created with the process umask (usually 0644) and
  followed a symlink left at its temporary name; it is now created
  owner-only (0600) and never through a symlink.
- A folded `Content-Disposition` or `Content-Base` header hid an `.html`
  file name from the HTML attachment check.

## 2026.12.7-gw - go-while/cleanfeed-ng fork release

2026.12.6-gw plus the fixes from the second Astra 6.3 review below. See
`RELEASE-NOTES-2026.12.7-gw.md` and `UPGRADING.md`.

### Fixed

- A filter reload drops `%Peer_Policies`, `%Hierarchy_Policies` entries and
  `local_*` hooks that the new `cleanfeed.local` no longer defines. A
  `cleanfeed.local` that fails to load keeps the previous ones.
- A regex list rule ending in a literal `\|` keeps the separator to the
  next rule, and an unescaped `|` at the start or end of a line no longer
  leaves an empty alternative that matched every article.
- A list that could not be read is read again at the next `mtime` poll, so
  repairing its permissions is enough to load it.

- With `phr_aggressive`, articles without a posting host whose Path ends
  in a bare `.POSTED` marker no longer share one PHR counter across
  unrelated injectors.
- With `block_late_cancels`, a cancel offered for a rejected Message-ID
  past `MIDmaxlife` is no longer refused while the next history trim is
  still pending.
- Configuration validation now rejects an EMP rate cutoff equal to its
  ceiling, and warns about a `supersedes_max_*` limit at or above
  `supersedes_ceiling`; counts stop at the ceiling, so such a limit never
  fires.
- A restored EMP dump (`emp_dump_file`) now applies the decay due for the
  time since it was saved, so old counts no longer cause rejects on the
  next matching article.
- The EMP dump is written to a temporary file and renamed into place only
  after a complete write; a failed write keeps the previous dump and is
  logged as an error, and a dump that cannot be parsed is reported
  instead of being restored silently. When the save at an INN throttle
  fails, the resume keeps the live history instead of restoring the older
  dump.
- Skip the policy-scoped byte profile for articles whose peer or hierarchy
  policy, or the global `policy_mode`, resolves to mode `off`.
- Compare the byte-profile share exactly: 10.5% control bytes is now above
  a 10% threshold instead of being truncated to 10%.
- Report yEnc `part=0` as an invalid part number also when `total=` is
  absent.
- Count an audited, quarantined or trusted-bypassed article once in the
  peer and hierarchy counters; those events count only by rule.
- Leave all counter tables empty with `metrics_enabled => 0`, also for
  audit events.
- Write the metrics CSV row every `metrics_csv_interval` during traffic,
  not only when the statistics interval is due.
- Write the status snapshots before the current article is counted, so
  `articles` no longer runs one ahead of `accepted` plus `rejected`.
- `cleanfeed-admin.pl --check-config` reported a list it could not open
  as 0 rules and passed; it is now an error. It also warns about a regex
  list of more than 5000 alternatives, which cleanfeed ignores at the
  default `external_regex_max_count`.
- The example `local_filter_reject` in
  `examples/cleanfeed-local-hooks/cleanfeed.local.example` never saved
  EMP rejects to their `reject.emp-*` files: it looked for the short EMP
  label in the verbose reason.
- Articles saved to the debug batch directory had no blank line between
  headers and body, so `badurl.py` read the first body paragraph as
  headers and missed its URLs.
- `badurl.py` took a short log with multibyte text for a rotated one
  when it grew and counted its URLs again; the log fingerprint now
  covers bytes, as the size check does.
- A list row of only blanks in a `badurl.py` list matched every host, so
  in `exclude_list` it suppressed every automatic rule.
- A full URL (`https://host/path`) or a `www.` host in `badurl.py`'s
  `include_list` never matched in cleanfeed; the scheme and `www.` are now
  left out of the written rule.
- The default `badurl.py` expression did not count https:// URLs.
- `badurl.py` escaped only `.` and `-` in `include_list` entries; a full
  URL with `?`, `+`, `(` or `[` did not match, or made cleanfeed drop the
  whole `bad_url_central` list as an invalid regex.
- Treat MIME part headers in the body only as parts of a multipart or
  message article: a plain text post quoting `Content-Type:
  application/json` (a pasted HTTP response) is no longer a binary.
- Allow images in image groups only when every binary part is an image:
  a photo followed by a zip or by a nameless attachment, with or without
  its own `Content-Type`, is now rejected like the same parts in the other
  order.
- Read a folded part `Content-Type` in the multipart HTML checks, so
  folding no longer reverses the HTML decision.
- Reject an HTML attachment only when the file name ends in `.htm` or
  `.html`: `index.html.patch` is accepted.

### Tests

- Let tests fail where they could not: the `study()` check in
  `tests/code_quality.t` matched nothing, the e2e runs could report a
  cached pass after the filter changed (now `go test -count=1`), and an
  empty or wrong `INN_E2E_SYSLOG` file skipped the syslog checks.

## 2026.12.6-gw - go-while/cleanfeed-ng fork release

2026.12.5-gw plus the fixes from the Astra 6.3 review below. See
`RELEASE-NOTES-2026.12.6-gw.md` and `UPGRADING.md`.

### Fixed

- Check image permission once per destination and honor `bad_bin` for
  images: an image crossposted to a group matching `bad_bin` (by default
  `.d` discussion groups such as `alt.binaries.pictures.d`) is now
  rejected as `CF-BINARY-IMAGE`.
- Keep history cleanup and status updates running during continuous guard
  or policy rejections.
- Disable policy-scoped byte profiling when `policy_enabled` is off.
- Fingerprint loaded inputs by name and content. The new format changes
  existing fingerprints even with unchanged configuration.
- Keep expired URL hits out of rescans while counting new log entries.
- Count events without reasons in the audit analyzer and decode escaped
  quotes and backslashes in reasons.
- The audit analyzer failed to start on Python 3.6 (openSUSE Leap 15)
  because of a `from __future__ import annotations` it did not need.

## 2026.12.5-gw - go-while/cleanfeed-ng fork release

2026.12.4-gw plus the fixes below. See `RELEASE-NOTES-2026.12.5-gw.md` and
`UPGRADING.md`, which lists the behaviour changes to check before
upgrading (reason codes, control verbs, `image_extensions`, `badurl.py`
lists, the local hook example).

### Fixed
- A `multipart/signed` article could still hide a binary attachment
  behind a decoy boundary when a later `boundary=` followed a comment
  (`(c) boundary=`, `(c)boundary=`), had a comment before its `=`
  (`boundary(c)=`) or followed a stray quote: every `name=` in a
  parameter that does not parse, and in any unread rest of the header,
  is no longer trusted, and the article is scanned as a whole.
- The malformed-encoding check now reads the multipart boundary like the
  binary checks do: an `x-boundary=` parameter no longer counts as a
  boundary, a quoted boundary is unquoted before it is searched for, and
  a boundary given twice reports no `boundary_not_found`. A Content-Type
  with more than one space after the colon is checked too.
- `image_extensions` must now match the whole file extension: a binary
  named `x.jpgexe` or `archive.pngzip` no longer counts as an image and
  is rejected as a misplaced binary in an `image_allowed` group.
  Uppercase entries in `image_extensions` match too, as documented.
- A regex list set to `''` now means "no entries" everywhere:
  `test_groups`, `adult_groups`, `not_adult_groups`, `faq_groups`,
  `ratio_exclude`, `local_approved_groups`, `phl_exempt`, `phr_exempt`,
  `bad_nph_hosts`, `supersedes_exempt` and `poison_groups` (newgroup
  control check) no longer match every group or host, or reuse an
  unrelated earlier pattern, when left empty.
- `badurls_tool/badurl.py` wrote each generated rule with a trailing
  `# count` or `# Manually included` note on the same line. Since
  2026.12.3-gw regex list files keep the whole line as the expression,
  so these rules matched nothing. Notes now go on their own comment
  line above the rule. Regenerate every `bad_url_central` (or other
  list) written by an older badurl.py that you still use.
- The local hook example `examples/cleanfeed-local-hooks` called
  `reject()` itself when its audit switch was off; Cleanfeed then
  rejected the returned text again, so each match was counted and
  logged twice and the reason carried two reject codes. The hooks now
  return the plain reason.
- Control messages are recognised whatever the case of their verb, as
  innd does: `Control: Cancel <id>` or `Control: Newgroup comp.foo`
  skipped every cancel, newgroup/rmgroup, obsolete and ihave/sendme
  check, and innd still acted on them.
- The HTML, test-group crosspost and newgroup/rmgroup/obsolete control
  rejections now carry the reason codes `docs/REASON-CODES.md` lists for
  them (`CF-HTML-ATTACHMENT`, `CF-HTML-MULTIPART-NO-PLAIN`,
  `CF-HTML-MULTIPART`, `CF-HTML-IMAGE`, `CF-CROSSPOST-TEST`,
  `CF-CONTROL-BIG8-SOURCE`, `CF-CONTROL-UNAPPROVED`,
  `CF-CONTROL-POISON-GROUP`, `CF-CONTROL-OBSOLETE`) instead of the
  generic `CF-HTML-ARTICLE`, `CF-CROSSPOST` and `CF-CONTROL-INVALID`.
  Log matches, metrics and `rule=` names keyed on the generic codes
  must be updated.  `trusted_bypass_crosspost` still covers the
  test-group checks.  A Supersedes header on another control message is
  reported as `CF-SUPERSEDES` whatever the control verb (a verb such as
  `html` or `md5` used to pick an unrelated code).

## 2026.12.4-gw - go-while/cleanfeed-ng fork release

2026.12.3-gw plus the fixes below. See `RELEASE-NOTES-2026.12.4-gw.md`.

### Fixed
- A `multipart/signed` article could still hide a binary attachment
  behind a decoy boundary: a `boundary=` or `protocol=` parameter given
  twice, in RFC 2231 form (`boundary*=`, `boundary*0=`) or in a segment
  that does not parse is no longer trusted, and the article is scanned
  as a whole.

### Documentation
- `bad_cancel_paths` also applies to articles with a Supersedes header;
  `bot.signature` is no longer emitted by the stock filter.

## 2026.12.3-gw - go-while/cleanfeed-ng fork release

2026.12.2-gw plus the removals and fixes below. See
`RELEASE-NOTES-2026.12.3-gw.md`, which lists the behaviour changes to check
before upgrading (regex list lines, two-letter injector hosts).

### Removed
- Signature checks for bots and spam tools of the late 1990s and early
  2000s that no longer match current traffic: NewsAgent Message-ID and
  Path forms, the resurrector REPOST check, MID-Bot, Message-ID/X-Mailer
  bot, Smart Post Pro, PN bot, PFM bot, the X-Bot software list,
  Email Platinum, the newsgroup autoposter and Angle-bracket bot body
  patterns, the fake multipart bot, Netscape Collabra newgroups and
  newgroups forged as tale. `block_extra_reposts` is still accepted in
  `cleanfeed.local` but has no effect. The `bot.signature` rule and
  `local_filter_bot` hook stay for local hooks.

### Fixed
- The HTML report (`html_statfile`) and the statfile listed raw poster
  IP addresses as Supersedes counter keys; both now give only the number
  of entries.
- The MIME HTML attachment check (`block_mime_html`) could take time
  quadratic in the length of one crafted body line.
- A decoy `x-boundary=` or a `boundary=` inside another quoted parameter
  of a `multipart/signed` article could hide a binary attachment.
- A single-part attachment declared only by its top-level
  `Content-Disposition: attachment` and a Base64 or binary encoding was
  not detected when it was small.
- Regex list files (`bad_from`, `bad_subject`, `bad_body`, `bad_url*`,
  `trusted_*`) were cut at the first `#` and split on whitespace, so a
  multi-word rule became several broad alternatives.
- `anomaly_window => 0` passed validation and made `filter_art` die.
- The injecting host was not read from `Injection-Info` or `X-Trace` for
  hosts with a two-letter label (`.de`, `.fr`, `.uk`, ...); the first
  Path host was used instead.
- The Base64 body preview decoded the whole body, and missed headers
  with whitespace around `base64`.
- Short valid Base64 bodies were logged as `mime.base64.payload_missing`.
- `cleanfeed-admin.pl --test-article` printed reason codes cleanfeed
  does not use; `--check-config` compiled the exact-token lists as regexes.
- Docs: `bad_paths`, `bad_cancel_paths`, `bad_adult_paths`, `bad_hosts`
  and `bad_hosts_central` hold exact tokens, not regexes (the code has
  always matched them exactly); `%config_append` belongs inside
  `local_config`; the local hook example uses `$state{localfeed}`.

### Upgrading
- In regex list files, a line is now one whole expression. A line that
  held several space-separated expressions, or a pattern followed by
  `# comment`, must be split into one expression per line with comments
  on lines of their own.
- Peers whose injecting host has a two-letter label are now attributed
  to that host instead of the first Path host; check `%Peer_Policies`
  and `trusted_hosts` entries for such peers.

## 2026.12.2-gw - go-while/cleanfeed-ng fork release

Replaces 2026.12.1-gw, which was tagged on 2026-12-12 and withdrawn.
Upstream 2026.10.1 plus the fixes below. Most fixes are also separate
branches on github.com/go-while/cleanfeed-ng (`fix/pgp-smime-signature-not-binary`,
and `fix/cf-*` based on it; `fix/cf-perl-526` on 2026.10.1). See
`RELEASE-NOTES-2026.12.2-gw.md`, which lists the behaviour changes to check
before upgrading (CRLF checks, trusted lists, reason codes).

### Changed
- Minimum Perl lowered from 5.38 to 5.26 (the version guard was the only
  reason; nothing in the code needs newer than 5.10), also in
  `tools/cleanfeed-benchmark.pl`.

### Added
- `SECURITY.md` for the fork: private reports through GitHub Security
  Advisories of go-while/cleanfeed-ng, and what counts as a vulnerability.
- Go end-to-end tests in `tests/e2e` that run cleanfeed inside a real INN
  `innd`.

### Fixed
- The angle-bracket bot regex is linear; a crafted article with a long run
  of CRs could stall `innd` for seconds.
- MIME attachments without a Content-Type are checked one part at a time.
- CRLF line ends are handled in the raw Base64, uuencode, OnlyURL and REPOST
  checks. These checks now fire inside innd; see the release notes.
- A trusted-list match no longer skips the remaining checks.
- Supersedes rate limiting keeps IP-literal posting-host keys intact.
- Peer and hierarchy counters keep counting existing keys at the key cap.
- A From or Subject of "0" is no longer rejected as malformed.
- Missing `|` separators in the scoring wordlists are added.
- `bad_url` checks use the `external_regex_body()` window like the other
  body regexes.
- Bad_Hosts and detected-binary rejects pass explicit rule names
  (`site.host`, `binary.*`).
- The text-only byte profile classifies the article's current groups.
- `header_line_exceeds_limit()` skips innd's `__*__` pseudo-headers.
- A trusted bypass is counted and logged once per rule and article (the
  short uuencode check and `is_binary()` both bypassed `binary.uuencode`).
- PGP/MIME (RFC 3156) and S/MIME (RFC 8551) signed text articles are no
  longer rejected as `binary.mime` / `CF-BINARY-MIME` "misplaced binary".
  In a `multipart/signed` article whose `protocol` is
  `application/pgp-signature` or `application/(x-)pkcs7-signature`, the
  second body part is the detached signature (RFC 1847); it is now excluded
  from MIME attachment detection when its Content-Type equals the protocol.
  Other parts, other protocols and signature-labelled parts outside
  `multipart/signed` are still inspected, and the yEnc/uuencode/base64-line
  detectors still scan the unmodified body.

## 2026.10.1 - CalVer stable release

### Fixed
- Corrected inherited Followup-To crosspost arithmetic: `fupcnt` remains the
  historical effective-followup count, while meow/topic exclusions subtracted
  from it are now counted from the same effective followup set instead of the
  Newsgroups+Followup-To union. This prevents false values and negative
  off-topic counts when an explicit `Followup-To` differs from `Newsgroups`.
- Corrected supplemental Path sanity parsing so RFC 5536/5537 `!!`
  `diag-match` syntax is accepted and does not inflate the supplemental Path
  hop count. Leading/trailing separators and malformed runs such as `!!!`
  remain reportable.
- Updated `cleanfeed-admin.pl --test-article` to use the same Path semantics.

### Changed
- Adopted explicit Calendar Versioning documentation: `YYYY.MM.N`, with optional
  alpha/beta/release-candidate suffixes before a stable release.
- Runtime HTML, legacy text, key/value status and CSV reports are force-published
  on the first successful article after load/reload, so they immediately show
  the running version and configuration rather than waiting for `stats_interval`.
- Centralized active runtime warnings. `cleanfeed.local` load failures,
  `dontrejectfiltered`, and `phn_aggressive` now use one warning source for
  syslog and generated reports. Key/value status adds `runtime_warning_count`
  and `runtime_warning_<key>=1`.
- Expanded operator/developer documentation with source-navigation guidance for
  stable rule names and `CF-*` codes, Followup-To count semantics, CalVer,
  runtime reports, and external-regex troubleshooting.

### Retained from 2026.07.3-rc3
- PHN per-poster identity selection, safe weak shared-injector fallback, exact
  copyable Message-ID logging, PHN correlation fields, bounded group cache, and
  the RC2/RC3 operational hardening remain unchanged except where noted above.

## 2026.07.3-rc3 - PHN identity safety and operational logging

### Fixed
- Reworked PHN identity selection so unrelated users of a shared public injector
  no longer share a reject-capable counter when per-poster metadata is absent.
- PHN now prefers `Injection-Info` `posting-account`, `Injection-Info`
  `posting-host`, `NNTP-Posting-Host`, and Path `.POSTED.<source>` identities,
  each namespaced by injector and source type.
- Changed the shipped `phn_aggressive` value from `1` to `0`. The option name
  remains unchanged for compatibility; enabling it restores the legacy shared-
  injector reject and emits a startup warning.
- Added `phn_weak_identity_mode => 1`: the shared injector/Newsgroups fallback
  is retained as an audit signal by default and can be disabled with value `0`.
- Preserved complete, copyable Message-IDs and complete Newsgroups values in
  structured `cleanfeed_event` logs instead of lowercasing, replacing punctuation
  and silently truncating them through the generic metrics-key sanitizer.

### Added
- PHN event metadata: `identity_source`, `identity_strength`, a raw-value-free
  correlation hash, current `count`, and configured `cutoff`.
- Narrow `phn_exclude` append examples for real group names, explicitly marked
  as syntax examples rather than shipped policy.
- Regression coverage for account separation, posting-host and `.POSTED` source
  selection, weak audit mode, legacy aggressive rejection, exact Message-ID
  logging, and untruncated Newsgroups logging.

## 2026.07.3-rc2 - Development/testing tree

- Added explicit detection of INN's effective `dontrejectfiltered` setting at
  filter initialization.  The one-time runtime banner and key=value metrics now
  expose the value, and a warning is emitted when INN is configured to accept
  and possibly store articles that cleanfeed-ng returns as rejected.
- Clarified in the operator documentation that the `rejected` counters represent
  cleanfeed-ng verdicts; with `dontrejectfiltered: true`, they are not guaranteed
  to be effective local discards.
- Fixed historical `allexclude` bypasses not incrementing the accepted and timer
  counters.  Fully excluded `linux.*`, `mailing.*`, and locally configured
  hierarchies are still left uninspected, but are now accounted for as accepted.
- Added the stable `binary.image` rule and `CF-BINARY-IMAGE` rejection code for
  misplaced JPEG/GIF/PNG/ICO payloads instead of classifying them as
  `rule=other` / `CF-OTHER`.
- Added regression tests for effective-INN-setting reporting, the
  `dontrejectfiltered` warning, excluded-article accounting, and binary-image
  reason-code classification.

- Fixed statistics generation during filter reload before the next article.
  Report functions now use a local report timestamp instead of the article-path
  global `$now`, preventing empty `generated_epoch` values and negative uptime.
- Enabled periodic `filter: status:` reporting through INN syslog by default
  (`inn_syslog_status => 1`).
- Added practical default paths for the legacy text/HTML reports, key=value and
  CSV metrics, and rotated debug batches.
- Added one-time output-path preparation at the first article after load/reload.
  Missing directories/files are created when permissions permit; otherwise a
  clear news-log diagnostic tells the newsmaster to fix permissions or disable
  that output.
- Added a safe non-atomic fallback for pre-created writable files under a
  root-owned `/var/www`, avoiding any recommendation to make the whole web root
  writable by the INN user.
- Expanded built-in comments and operator documentation for status, metrics,
  debug outputs, default paths, permissions, and the disclosure risk of serving
  the legacy text statistics file publicly.
- Fixed first-use debug rotation checking an absent batch file and added error
  reporting when a batch rotation rename fails.

- Added an early Perl-version bootstrap guard. If the interpreter embedded in
  `innd` is older than Perl 5.38, cleanfeed-ng now emits an explicit fatal
  diagnostic (using INN syslog when available, with a direct `news.err`
  fallback) and refuses to initialize instead of leaving stale filter code with
  undefined runtime state.
- Added an initialization-complete guard for reload safety. A previously loaded
  `filter_art()` surviving a failed reload now fails open, logs the bootstrap
  error once, and does not touch configuration, counters or history objects.
- Added the effective embedded Perl version and `initialization=ok` to the
  one-time runtime banner, making accidental `update-alternatives` or libperl
  changes visible directly in `news.notice`.

- Fixed a fatal reload/runtime failure where an undefined Message-ID history
  queue could make `filter_art()` die and cause INN to disable Perl filtering.
  Queue initialization is now centralized, missing state is re-created
  defensively, and trim/statistics paths tolerate an unavailable queue.
- Added a one-time runtime banner after each load or reload, emitted on the
  first article when the INN syslog callback is available. It reports the
  effective version, configuration directory, local-config state and principal
  policy/binary settings.
- Deferred the `study_max_lines` deprecation notice to the same first-article
  runtime point so it is not lost during initial embedded-Perl startup.
- Restored the historical `allexclude` ordering before the new lightweight
  guards and policy engine. Articles whose complete Newsgroups/Followup-To
  distribution matches `allexclude` (including the default `linux.*` and
  `mailing.*` hierarchies) bypass filtering, while crossposts to any
  non-excluded group remain fully checked.
- Fixed policy-mode rejects being logged twice (`rule=policy.binary` followed
  by `rule=other`). Reject mode now emits and counts one definitive event with
  the explicit stable rule and corresponding `CF-POLICY-*` code.
- Added regression coverage for MID-history recovery, runtime-banner behaviour,
  historical `allexclude` semantics, crosspost handling, and single-event
  policy rejection logging.
- Documented the complete `CLEANFEED_CONFIG_DIR` setup, including its
  set/unset/empty semantics, a Debian/Ubuntu systemd override, runtime
  verification, and the requirement for one full INN restart after changing
  the service environment.
- Removed the obsolete Perl `study()` call from the synchronous article path.
- Kept `study_max_lines` temporarily accepted and ignored, with one runtime
  deprecation notice when explicitly configured and a checker warning from
  `cleanfeed-admin.pl`.
- Added a lightweight bounded cache for deterministic per-newsgroup regex
  classification, using one integer bitmask per cached group and a simple full
  clear at the configured limit; group names over 255 bytes are never retained.
- Kept moderation state, `Restricted_Groups`, article decisions, reason codes,
  audit events and body/header findings outside the group cache.
- Added cache configuration validation and regression coverage for hits,
  disabling, bounds and full-clear behaviour.
- Expanded historical attribution to include original author Jeremy Nixon,
  subsequent maintainer Marco d'Itri and later maintainer Steve Crook.
- Adopted the `YYYY.MM.VV` version format with optional `-alN`, `-beN` and
  `-rcN` suffixes. The earlier `2026-07-03 RC1` package is now referred to as
  `2026.07.3-rc1` without changing the already-published archive.
- Clarified that `2026.07.3-rc1` remains the stable packaged release, while RC2
  is available only from Git for testing at the administrator's own risk.

Versions use `YYYY.MM.VV`, where `VV` is the sequential project version within
that month. Optional suffixes identify alpha (`-alN`), beta (`-beN`) and release
candidate (`-rcN`) builds.

## 2026.07.3-rc1 - Performance, modern Perl baseline and operational tooling

Published originally as `2026-07-03 RC1`.

- Set the supported runtime baseline to Perl 5.38 or newer, matching Ubuntu
  24.04 LTS, and removed ancient Perl compatibility branches.
- Connected `external_regex_body_bytes` to `bad_body`, `bad_url` and
  `bad_url_central`, bounding administrator regex scans on large articles.
- Reworked long-line detection to use constant-memory `index()` scanning and
  immediate short-circuiting instead of splitting complete article bodies.
- Cached the bounded binary head/tail scan once per article.
- Added an explicit empty-body guard to the byte-profile detector.
- Hardened atomic status/HTML writes with exclusive temporary-file creation.
- Removed Prometheus output; CSV, key/value status and the expanded HTML report
  remain the supported low-overhead statistics interfaces.
- Expanded the HTML status report with audit/reject counters, rule totals, peer
  and hierarchy tables, history sizes and the configuration fingerprint.
- Added optional standalone audit-log analysis and benchmarking tools.
- Added IPv6-literal URL recognition and converted SQLite operations in the
  offline bad-URL helper to parameterized queries.
- Removed unused compatibility wrappers and strengthened tests for hot-path
  behaviour, documented parameters and trusted bypass rules.


## 2026.07.2-al2 - Safe policy scope and full rejection taxonomy

Published originally as `2026-07-02` (Alpha 2).

### Fixed
- Prevented `binary.byte_profile` from auditing or rejecting legitimate binary
  traffic when the effective policy permits binary payloads.
- Added `binary_byte_profile_scope` with `policy`, `text-only`, `all`, and `off`
  values; the safe shipped default is `policy`.
- Corrected the historical EMP MD5/PHL/PHN/PHR/FSL paths so they emit exact
  stable rules instead of `rule=other`.
- Reordered reason classification so precise MIME/yEnc structural failures are
  evaluated before broad binary/MIME categories.
- Removed duplicate/ambiguous maintenance code found during the full audit and
  added a regression test against duplicate named subroutines per package.

### Changed
- Expanded stable rule families for bot signatures, HTML, cancel policy,
  control messages, distribution policy, reposts, forged approvals, bad
  hosts/Paths, topic filters, test crossposts and Terms-of-Service rules.
- Reworked and expanded comments in the runtime filter and canonical example.
- Greatly expanded every external-list sample with disabled copyable regexes,
  warnings, boundaries and beginner-oriented explanations.

### Added
- `docs/REGEX-COOKBOOK.md`.
- Byte-profile policy-scope regression tests based on production transit logs.
- Code-quality tests for duplicate subroutines, ambiguous EMP rejects and
  required stable rule mappings.

## 2026.07.1-al1 - Initial cleanfeed-ng release

Published originally as `2026-07-01` (Alpha 1).

### Changed
- Renamed the maintained project to **cleanfeed-ng**.
- Introduced the first date-oriented release numbering, later refined to `YYYY.MM.VV`.
- Split combined audit checks into stable, granular rules and `CF-*` codes.
- Corrected yEnc multipart validation: total file size is no longer compared with the size of a single posted part.
- Added valid comparisons between `=ypart begin/end` and multipart `=yend size`.
- Kept single-part `=ybegin size` / `=yend size` validation with configurable tolerance.

### Added
- GitHub-ready repository metadata, contribution guidance, issue templates, pull-request template and CI workflow.
- Central-list directory layout with documented maintenance criteria.
- Regression tests based on multipart yEnc patterns observed on real transit feeds.

### 2026-07-03 build correction

- Restored the historical normalization used by external `bad_body`, `bad_url`
  and `bad_url_central` rules after introducing bounded body scans.
- `text/*` bodies using top-level Base64 transfer encoding are again decoded
  before administrator regexes are evaluated.
- External body matching remains lowercase/case-insensitive, so existing
  lowercase rule files continue matching uppercase and mixed-case variants.
- Added regression tests for mixed-case body text and Base64-encoded text URLs.
