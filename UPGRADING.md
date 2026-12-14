# Upgrading cleanfeed-ng (go-while fork, 2026.12.x-gw)

Behaviour changes operators should check before upgrading, newest release
first. Each section lists what changed against the release before it; when
upgrading from upstream `2026.10.1`, read every section. Fixes that only
remove wrong behaviour are in `CHANGELOG.md` and the `RELEASE-NOTES-*.md`
files.

After any upgrade: replace `cleanfeed`, reload the Perl filter
(`ctlinnd reload filter.perl 'cleanfeed-ng <version>'`) or restart INN when
changing the embedded Perl, confirm the runtime banner shows the new
version, and run `cleanfeed-admin.pl --check-config`.

## Unreleased

- Any line that starts with `=ybegin` (blank text before it at most)
  makes the article a yEnc binary, also without `size=`, `name=` or a
  `=yend` line. A text post that starts a line with `=ybegin` is now
  rejected outside binary groups; a quoted line (`> =ybegin`) is text.
  `detect_malformed_yenc` has no effect any more.
- An article with two `=ybegin` lines counts as a binary of unknown
  type, so it is rejected in image-only groups.

## 2026.12.9-gw

### Binary scan speed

- yEnc marker lines (`=ybegin`, `=ypart`, `=yend`) are searched in the
  whole body, not only in the first `binary_scan_bytes` and the last
  `binary_scan_tail_bytes`. A yEnc block hidden behind enough text is now
  detected as a binary; check text groups that carry long posts quoting
  yEnc lines.
- A body that ends in a lone `.` line is always taken as innd's wire
  format: the dot line and the dot stuffing are removed, as innd passes
  every body. Local tools that call `filter_art()` with an already
  decoded body ending in a `.` line lose that line in the checks.
- A 1 MB yEnc post costs the filter a few milliseconds instead of 50 to
  140 ms (measured on test VMs). A fully excluded article still costs
  far less (0.1 to 0.3 ms for 1 MB in our tests: innd's wire format is
  still undone first) and skips all checks; that needs
  every Newsgroups and Followup-To group to match `allexclude`. Before
  removing an exclusion kept for speed, measure CPU use and throughput
  on your own traffic; removing it also enables checks that were skipped
  before.

### Upstream review 4

- The filter and local hooks see the article body with NNTP dot stuffing
  and the final terminator removed. Body size limits still include line
  endings. Line length limits exclude CRLF and LF and count the header
  name plus colon and space on the first line. Check tight header limits.
- Fuzzy MD5 retains non-ASCII bytes. Existing history files remain readable,
  though some articles will get new fingerprints. EMP counters now age
  before the next hit as well as during periodic trimming.
- A private reply to `poster` adds no followup group. Flag hooks see the
  current group lists. Suppressing one placement or size rejection leaves
  independent binary and size limits in force.
- A single UTF-8 or US-ASCII `filename*` can supply an image extension.
  Conflicting or duplicate filename parameters do not grant an exception.

### Fixes from the third Astra review of 2026.12.8-gw

- A rejection that `local_filter_reject` suppresses, or that a trusted
  list bypasses, no longer ends filtering at about thirty checks (site
  and Path lists, distribution, crosspost, topic, poison, HTML, Supersedes
  and the control and cancel rules): the article goes on to the next
  check, as it already did at the others, and an article that passes
  every check is counted as accepted. A hook that returned false to
  accept an article outright now only skips that one rejection.
- A body that is only a word starting with web, www, user(s), members or
  home (`WebSocket`, `UserNotFound`) no longer scores as a bare URL;
  such a prefix counts only with a dot and a host label after it.
- With `block_html_multipart = 0`, `Content-Type:text/plain` written
  without a space now counts as the plain alternative, and
  `Content-Type:text/html` without a space is now found; `text/htmlx`
  is no longer taken for `text/html`.
- A nested multipart part is checked part by part: a Base64 text part next
  to a 7bit attachment is no longer a binary attachment.
- In image groups, an image's file name in a field before `Content-Type`
  (or after a `Content-ID`) now counts: such a photo is no longer a
  misplaced binary.
- `newgroup <name> moderated` is checked against `poison_groups` by its
  group name; before, the `moderated` argument hid anchored entries such
  as the shipped `^newsmon$`.
- `score_exclude` can be extended with `%config_append`; before, the
  addition was ignored. An addition to a list set to `'0'` replaces the
  `0` instead of adding a literal `0` alternative.
- With `do_phr = 0`, `flood_groups` no longer turns PHN off for those
  groups. With `phr_aggressive`, `phr_exempt` now also covers the host
  taken from Path.
- `policy_log_matches = 0` now also silences the audit events of
  `*_mode = audit` checks and of the Supersedes audit.
- `MIDmaxlife = 0` keeps no rejected Message-IDs; before it meant one
  hour.
- `bad_reload_mode = articles` (or `both`) counts every article for
  `bad_rate_reload`, not only accepted ones, so a feed of rejected
  articles reloads the lists too.
- `bad_hosts` and `bad_hosts_central` entries are compared in lower case,
  like the posting host; entries with capitals now match.
- A filter reload no longer writes a status snapshot of its own; the first
  article after the reload writes one with the new counters. The top
  offender tables and the interval rates restart with the counters at
  every reload, and the top tables are kept only with `metrics_enabled`.
- The EMP histories now decay by every step due at each trim, as a
  restored history already did: after a long quiet spell the first post
  of a burst no longer meets the old count.
- `logart` with the internals bit (256) no longer writes the cached body
  copies; the body is written only with the body bit (4).
- The shipped `html_allowed` matches `^microsoft\.` literally:
  `microsoft365.*` and similar groups no longer get native HTML.
- `cleanfeed-admin.pl --check-config` fails on a regex list rule with a
  numbered back-reference (`\1`, `\g{1}`): cleanfeed joins and wraps the
  rules, so the number points at another group. Use `\g{-1}` or a named
  group.
- A `Content-Type` line quoted in the text of a multipart article no
  longer makes it a binary when the line before it is ordinary text
  without a colon (as in a pasted `HTTP/1.1 200 OK` response). A quoted
  header block after a blank line or a line with a colon, and every block
  in a body larger than `binary_scan_bytes` plus `binary_scan_tail_bytes`,
  is still read as a part header.
- Peer and hierarchy policies are now applied per destination group: a
  crosspost is checked against the policy of every group, each with its
  own mode, and the strictest outcome wins (reject, then quarantine, then
  audit). Before, the policies of all groups were merged in sorted order,
  so a limit set for one group could be lifted by a general policy applied
  again for another group. A crosspost to a group with a `reject` limit
  can now be rejected where it was accepted before; a group in `audit`
  mode never makes another group's limit reject. With
  `binary_byte_profile_scope => 'policy'` the byte profile runs when any
  destination forbids binary data under a mode other than off.
- A `cleanfeed.local` that fails validation is no longer used: the
  previous settings stay in effect after a reload, the built-in ones at the
  first load, and cleanfeed logs `Configuration validation failed` as an
  error. Check the log after every reload; before, the rejected values
  were used.
- `badurls_tool/badurl.py` writes host rules that end where the host ends:
  `example.com` no longer matches `example.community` or
  `example.com.other.net`. It still matches `notexample.com` and a path on
  another site; a start check in front of each rule made the scan many
  times slower. Regenerate `bad_url_central`. The default extraction `regex` in `config.py` now
  takes hosts of up to 253 characters (was 70); a copied `config.py` with
  `{6,70}` cuts longer hosts, and their rules then never match.
- The `samples/bad_url*` examples now end a host where it ends and a path
  before a CRLF line end; the `samples/bad_body` example matches a line of
  its own. Copied examples
  should be updated.

## 2026.12.8-gw

- The EMP dump (`emp_dump_file`) is now created with mode 0600, owner
  only: it holds posting hosts and accounts. Tools that read it as
  another user need a change; a mode or group set by hand on the dump
  file is replaced at every dump. A file or symlink at
  `<emp_dump_file>.tmp` is deleted before each dump.
- An HTML file attachment whose `Content-Disposition` or `Content-Base`
  header is folded onto the next line is now rejected as
  `CF-HTML-ATTACHMENT`, like an unfolded one.

## 2026.12.7-gw

- A filter reload no longer keeps policy table entries and `local_*`
  hooks that were removed from `cleanfeed.local` (or with
  `cleanfeed.local` itself); rules retired that way stop rejecting at
  the reload. A `cleanfeed.local` that fails to load still keeps the
  previous ones.
- Regex lists: a rule ending in a literal `\|` now matches, and so does
  the rule after it. A list whose first line starts or last line ends
  with an unescaped `|` no longer matches every article.
- With `bad_reload_mode` `mtime` (the default) or `both`, a list that
  could not be read is now loaded at the next poll after its permissions
  are repaired, without a forced reload; until
  then the poll retries it and logs `Cannot open` each
  `bad_reload_interval`.
- Configuration validation now rejects an EMP `*RateCutoff` equal to its
  `*RateCeiling`: such a cutoff never fired, because counts stop at the
  ceiling. A `supersedes_max_*` value equal to or above
  `supersedes_ceiling` is logged as a warning and the configuration still
  loads. Each `supersedes_max_*` must stay below `supersedes_ceiling`
  to fire (defaults: faq 45, all_moderated 35, moderated 10,
  unknown_active 10, unmoderated 6, against a ceiling of 50): a ceiling
  of 45 or lower needs `supersedes_max_faq` lowered too, lower ceilings
  the others.
- With `phr_aggressive => 1` and `flood_groups` set, articles without a
  posting host whose Path ends in a bare `.POSTED` marker are no longer
  counted by PHR; before, all such articles in a flood group shared one
  counter and were rejected as `CF-EMP-PHR` together.
- With `block_late_cancels => 1`, a cancel for a rejected Message-ID
  older than `MIDmaxlife` is now accepted at offer time even before the
  next history trim.
- With `emp_dump_file` set, a restored dump is aged by the time since it
  was saved, so fewer rejects follow a restart after a long downtime.
  The dump is now written through `<emp_dump_file>.tmp` in the same
  directory and renamed over the old file: the news user needs write
  access to that directory, and a symlink or file mode set on the dump
  file is replaced. A dump that cannot be parsed is logged as an error
  and not restored. At an INN throttle, the resume restores the dump only
  if this process saved it at the throttle; when that save failed, the
  live history is kept instead of an older dump.
- The `peer_*` and `hierarchy_*` counters (status file and HTML report)
  now count each article once, at its accept or reject. Audit,
  quarantine and trusted-bypass events count only in `reject_rule_*`, so
  the peer and hierarchy totals drop where such events occur.
- With `metrics_enabled => 0`, audit events no longer fill the rule,
  peer and hierarchy tables shown in the HTML report.
- A policy that resolves to mode `off` (a peer or hierarchy policy with
  `mode => 'off'`, or none with the global `policy_mode => 'off'`) now
  also skips the byte-profile check in its default `policy` scope, even
  when the policy inherits `allow_binary => 0`.
- The byte-profile threshold compares the exact share: a body just above
  `binary_nonprintable_ratio_percent` (10.5% against 10) is now a
  finding, and a reject with `binary_byte_profile_mode => 'reject'`.
- yEnc `part=0` without `total=` is now an `invalid_part_number`
  finding, and a reject with `malformed_encoding_mode => 'reject'`.
- The metrics CSV gets a row every `metrics_csv_interval` (default 300
  seconds) during traffic; before, rows followed `stats_interval`
  (default 3600). Expect about twelve times as many rows with the
  defaults.
- Status snapshots are written before the current article is counted:
  the first snapshot after a load or reload shows the counts before that
  article, and `articles` no longer runs one ahead of `accepted` plus
  `rejected`. A snapshot is written when the next article arrives, so on
  an idle feed the status files leave out the last articles until
  traffic resumes.
- `cleanfeed-admin.pl --check-config` now fails (exit 1) when a list
  exists but cannot be opened, and warns when a regex list has more than
  5000 alternatives (the default `external_regex_max_count`; the tool
  does not read a changed value), counted as cleanfeed's loader counts
  them.
- If you copied the EMP `saveart` lines of the example
  `local_filter_reject`, update your copy: they now test the short
  reason (`$short_reason`), and EMP rejects start appearing in the
  `reject.emp-*` files.
- Articles saved to the debug batch directory now have a blank line
  between headers and body.
- `badurls_tool/badurl.py`: the default expression now also counts
  https:// URLs, so totals rise. A full URL or `www.` host in
  `include_list` is written without its scheme and `www.`, and with the
  default `regex_safe = True` with every regex character escaped (`?`,
  `+`, `(`, `[` and the rest). A log whose first `hashlength` bytes
  contain non-ASCII text, invalid UTF-8 or CR characters (CRLF line
  ends) gets a new fingerprint once: the first scan after the upgrade takes it for a rotated log and
  counts its lines again until the old counts expire (`expire_hours`).
  Logs with only ASCII text and LF line ends there keep their
  fingerprint.
- MIME part headers in the body count only when the article's own
  `Content-Type` is `multipart/*` or `message/*`. A `text/plain` post,
  or one without `Content-Type`, that quotes lines such as
  `Content-Type: application/json` is no longer rejected as
  `CF-BINARY-MIME`.
- In `image_allowed` groups every binary MIME part must have an image
  file name: a photo together with a zip, or with an attachment without
  a file name, is now rejected as `CF-BINARY-MIME` whatever the order of
  the parts and whether the attachment has its own `Content-Type`.
- The multipart HTML checks (`CF-HTML-MULTIPART`,
  `CF-HTML-MULTIPART-NO-PLAIN`) now also read a part `Content-Type`
  folded onto the next line.
- `CF-HTML-ATTACHMENT` now needs the file name to end in `.htm` or
  `.html`; names such as `index.html.patch` are accepted.

## 2026.12.6-gw

- Images: a group that matches both `bin_allowed` and `image_allowed`
  (such as `alt.binaries.pictures.misc`) no longer counts twice toward
  image permission, so an image crossposted from such a group to a text
  group is now rejected as `CF-BINARY-IMAGE`. A destination matching
  `bad_bin` no longer allows images: an image posted or crossposted to
  `alt.binaries.pictures.d` (the default `bad_bin` matches `.d` groups)
  is now rejected too. Both apply with `block_binaries` or
  `block_all_binaries` on.
- With `policy_enabled => 0`, the byte-profile check in its default
  `policy` scope no longer runs at all (also not for
  `policy_default_allow_binary => 0`).
- History trimming and status-file writes now also run while a feed is
  rejected entirely by the lightweight guards or the policy engine.
- The configuration fingerprint uses a new format: every fingerprint
  changes once, even with an unchanged configuration. Compare servers
  only once they all run this release.
- `badurls_tool/badurl.py` keeps the last scanned line per log in a new
  `scan_position` table of its database (older copies ignore it). In an
  existing database whose entries for a log have already expired, the
  first scan treats the whole current log as expired; later appends count
  normally.
- `tools/cleanfeed-audit-analyzer.py` now counts events without a reason
  (accepts) and unescapes reasons, so its totals and reason keys change.
  It now also runs on Python 3.6.

## 2026.12.5-gw

- Reason codes: HTML, test-group crosspost, Big 8 source, unapproved,
  poison-group and obsolete control rejects now carry their specific
  codes (`CF-HTML-ATTACHMENT`, `CF-HTML-MULTIPART-NO-PLAIN`,
  `CF-HTML-MULTIPART`, `CF-HTML-IMAGE`, `CF-CROSSPOST-TEST`,
  `CF-CONTROL-BIG8-SOURCE`, `CF-CONTROL-UNAPPROVED`,
  `CF-CONTROL-POISON-GROUP`, `CF-CONTROL-OBSOLETE`) instead of
  `CF-HTML-ARTICLE`, `CF-CROSSPOST` and `CF-CONTROL-INVALID`; unwanted
  ihave/sendme controls stay `CF-CONTROL-INVALID`. A Supersedes
  header on a control message other than cancel, newgroup or rmgroup is
  `CF-SUPERSEDES` whatever the verb. Update log parsers, metrics and
  `rule=` matches.
- Control messages are checked whatever the case of their verb
  (`Control: Cancel`, `Newgroup`, `Sendsys`, `IHave`), as innd acts on
  them; such articles can now be rejected by the cancel, newgroup/rmgroup,
  obsolete-control and ihave/sendme checks.
- `image_extensions` must match the whole file extension: `x.jpgexe` or
  `archive.pngzip` is no longer an image and is rejected as a misplaced
  binary in `image_allowed` groups. Local values meant as substrings must
  list the full extensions. Entries match in any case (`JPE?G` allows
  `x.jpg`), as the option's comment always said.
- A regex option set to `''` (or `'0'`) now means "no entries" for
  `test_groups`, `adult_groups`, `not_adult_groups`, `faq_groups`,
  `ratio_exclude`, `local_approved_groups`, `phl_exempt`, `phr_exempt`,
  `bad_nph_hosts`, `supersedes_exempt` and `poison_groups`; before, it
  matched every group or host, or reused an unrelated earlier pattern.
- `badurls_tool/badurl.py` writes notes on their own comment lines.
  Regenerate every list an older badurl.py wrote that you still use:
  since 2026.12.3-gw those rules match nothing.
- MIME parameters: every `name=` inside a Content-Type parameter that does
  not parse (after a comment, with a comment before the `=`, in a stray
  quote) is no longer trusted, so such a `multipart/signed` article is
  scanned as a whole. The malformed-encoding audit reads the boundary the
  same way, also when the Content-Type has extra spaces after the colon.
- The local hook example (`examples/cleanfeed-local-hooks`) returns the
  reason instead of calling `reject()`; copies of the old example count
  and log each reject twice. Change `return reject($reason);` to
  `return $reason;` in your copy.

## 2026.12.4-gw

- MIME parameters: in a `multipart/signed` article, a `boundary=` or
  `protocol=` parameter given twice, in RFC 2231 form (`boundary*=`,
  `boundary*0=`) or in a segment that does not parse is no longer trusted.
  The article is then scanned without stripping the detached signature
  part, so a malformed signed article that carries a binary-looking part
  may be rejected as a binary.

## 2026.12.3-gw

- Regex list files (`bad_from`, `bad_subject`, `bad_body`, `bad_url*`,
  `trusted_*`) are read one whole expression per line. Only lines that
  start with `#` are comments. Split lines that hold several
  space-separated expressions, and move `# comments` to lines of their
  own; `--check-config` warns about ` #` in a rule.
- Injecting hosts with a two-letter label (`.de`, `.fr`, `.uk`, ...) are
  now read from `Injection-Info` / `X-Trace` instead of falling back to the
  first Path host. Check `%Peer_Policies`, `trusted_hosts` and
  `bad_nph_hosts` entries for such peers.
- Signature checks for bots and spam tools of the late 1990s and early
  2000s are removed. `block_extra_reposts` is still accepted but has no
  effect; the REPOST checks listed under 2026.12.2-gw are gone again.
  Non-Big-8 newgroups claiming `group-admin@isc.org` or `tale@` are no
  longer rejected by cleanfeed; INN's `control.ctl` decides.
- `anomaly_window => 0` with `anomaly_rate_enabled` on is now a
  configuration error (it used to make `filter_art` die, which turns Perl
  filtering off in innd).
- A single-part article declared as `Content-Disposition: attachment` with
  a Base64 or binary encoding (and not a text or message type) is now
  detected as a binary.
- The statfile and the HTML report no longer list Supersedes keys (poster
  hosts and IP addresses), only their number.
- `bad_paths`, `bad_cancel_paths`, `bad_adult_paths`, `bad_hosts` and
  `bad_hosts_central` hold exact tokens (as the code always matched them);
  `--check-config` now warns about regex syntax in them.

## 2026.12.2-gw

innd passes article bodies with CRLF line ends. Four body checks never
matched those lines before; they do now:

- Raw Base64 line count (`max_base64_lines`, default 150): misplaced raw
  Base64 is now rejected as a binary in groups that do not allow
  binaries. The count includes base64 lines inside MIME parts, so a
  multipart article with a base64-encoded text part longer than
  `max_base64_lines` lines (about 11 KB) is rejected too. Raise
  `max_base64_lines` if your text groups carry such articles.
- Short uuencoded html/htm/exe/text/txt/url check: it never matched before
  and now applies in every group, binary groups included. "UUencoded html"
  is rejected as `html.article` / `CF-HTML-ARTICLE`, the other forms as
  `binary.uuencode` / `CF-BINARY-UUENCODE`.
- OnlyURL: with the scoring filter on, a body of under 3 lines that is a
  single URL now gets the OnlyURL score.
- `block_extra_reposts` REPOST checks started to hit (removed again in
  2026.12.3-gw).

Also:

- PGP/MIME and S/MIME signatures are no longer rejected as misplaced
  binaries.
- Trusted lists (`Trusted_From`, `Trusted_Hosts`, `Trusted_Paths`,
  `Trusted_Message_IDs`) skip only the rule they bypass; the other checks
  (Bad_Body, Bad_URL, scoring, `local_filter_last`, ...) still run.
  Trusted senders that relied on being exempt from everything can see new
  rejects.
- Reason codes: Bad_Hosts rejects are `site.host` / `CF-BAD-HOST` (was
  `site.path` / `CF-BAD-PATH`); yEnc, uuencode and raw Base64 rejects are
  `binary.yenc` / `CF-BINARY-YENC`, `binary.uuencode` /
  `CF-BINARY-UUENCODE` and `binary.base64` / `CF-BINARY-BASE64` (all were
  `binary.mime` / `CF-BINARY-MIME`). Update log parsers and reports.
- A From or Subject of "0" is no longer rejected as malformed.
- Minimum Perl is 5.26 (was 5.38).
