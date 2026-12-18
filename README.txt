cleanfeed-ng
============

Current release: 2026.12.9-gw (go-while/cleanfeed-ng fork; upstream 2026.10.1
plus the fixes in RELEASE-NOTES-2026.12.2-gw.md to
RELEASE-NOTES-2026.12.9-gw.md; see UPGRADING.md before upgrading)
Minimum Perl: 5.26

cleanfeed-ng is a maintained continuation of Cleanfeed for INN transit filtering.

VERSIONING
----------
cleanfeed-ng uses Calendar Versioning (CalVer): YYYY.MM.N, where N starts at 1
and increments for each release in the same calendar month. Optional development
suffixes are -alN, -beN and -rcN. Historical July 2026 tags retain their
published names; the October release is 2026.10.1. A -gw suffix marks a
release of the go-while/cleanfeed-ng fork.

2026.10.1 CORRECTNESS AND OPERATIONS
------------------------------------
This release carries forward the RC3 PHN identity safety work and adds:

  * Followup-To-aware meow/topic arithmetic. fupcnt remains the historical
    effective-followup count; values subtracted from it are now counted from the
    same followup set instead of the Newsgroups+Followup-To union.
  * Immediate report publication after the first successful runtime
    initialization following load/reload. HTML, legacy text, key=value status
    and CSV output immediately identify the running version/configuration.
  * One common runtime-warning source for syslog, HTML, legacy text and status
    output. phn_aggressive is now visible alongside dontrejectfiltered and
    cleanfeed.local load warnings.
  * RFC 5536/5537 Path diag-match support: a valid "!!" no longer triggers
    path.empty_token or inflates the supplemental hop count.

PHN IDENTITY SAFETY
-------------------
PHN prefers posting-account, posting-host, NNTP-Posting-Host, and Path
.POSTED.<source> metadata. A shared injector is retained only as an audit signal
under the shipped defaults. Complete, copyable Message-IDs and Newsgroups values
are preserved in structured cleanfeed_event records.

CODE AND REASON-CODE NAVIGATION
-------------------------------
Use docs/REASON-CODES.md as the public rule/code index. It identifies the source
functions/areas that generate each family. In cleanfeed, reject_code is
the authoritative rule-to-CF-code map; deterministic legacy decisions are found
by searching reject(, modern audit/reject findings through mode_result( and
apply_finding_set(, and EMP logic under apply_*_filter routines.

PROJECT HISTORY AND CREDIT
--------------------------
Cleanfeed was originally developed by Jeremy Nixon, with further development by
Marco d'Itri and later updates and maintenance by Steve Crook. cleanfeed-ng
retains the historical copyright notices and continues that work for current
INN systems.

GITHUB REPOSITORY LAYOUT
------------------------
The source tree includes GitHub issue templates, a pull-request template, continuous-integration tests, contribution and security policies, a changelog, a VERSION file, and a central-lists area. See CONTRIBUTING.md before submitting changes.

GRANULAR AUDIT AND REJECT EVENTS
--------------------------------
Every independent structural or heuristic check has its own stable rule and CF-* code. Examples include CF-YENC-MISSING-END, CF-YENC-PART-SIZE, CF-MIME-BOUNDARY-MISSING, CF-PATH-HOP-COUNT and CF-PEER-RATE-ANOMALY. This allows administrators to identify exactly which condition generated an event.

For multipart yEnc, `=ybegin size` is the complete file size and is intentionally not compared with the current article part. The filter validates the part range against multipart `=yend size` instead. Single-part size fields remain comparable.

CLEANFEED-NG FOR INN TRANSIT SERVERS
=====================================

PURPOSE
-------
This package provides a maintained cleanfeed-ng distribution for the Perl filter
interface of INN2/innd. It is intended for server-to-server article transit,
not for reader/client filtering.

The package contains:

  cleanfeed                    Runtime filter loaded by INN2.
  cleanfeed.local.example      Exhaustive, heavily commented site config.
  samples/                     Safe, comment-only external bad_* examples.
  tests/                       Syntax, regression, policy and metrics tests.
  badurls_tool/                Optional offline URL-frequency analysis tool.
  TECHNICAL-REVIEW.md          Technical review and maintained-change summary.
  CHANGELOG.md                 Release history.
  CONTRIBUTING.md              Contribution and design rules.
  central-lists/               Shared-list layout and maintenance criteria.
  .github/                     CI and contribution templates.
  README.txt                   This installation/configuration guide.
  MANIFEST-SHA256.txt          Deployment-focused hashes for runtime, helper and sample files.

Historical HTML manuals, intermediate patches, duplicated source trees, reader
filters, packaging utilities and active blacklists are not included. The
optional Python URL tool is offline support software and is never executed in
the innd article-processing path.

REQUIREMENTS
------------
- INN2 with Perl filtering support enabled.
- Perl 5.26 or newer.
  This requirement applies to the Perl interpreter embedded in innd, which may
  differ from the /usr/bin/perl selected in an interactive shell.
- Digest::MD5 is strongly recommended.
- MIME::Base64 is recommended. If unavailable, decoded text/plain Base64
  preview processing is disabled, while independent binary signatures remain.
- The INN runtime user (normally news) must be able to read the configuration
  and write any enabled state, statistics or log files.

DIRECTORY LAYOUT AND CLEANFEED_CONFIG_DIR
-----------------------------------------
Cleanfeed historically defaults to:

  /usr/local/news/cleanfeed/etc

The directory can and normally should be selected without editing the filter by
setting CLEANFEED_CONFIG_DIR in the environment inherited by the innd process.
The three possible states are:

  CLEANFEED_CONFIG_DIR=/some/path
      Read cleanfeed.local and external bad_*/trusted_* files from /some/path.

  CLEANFEED_CONFIG_DIR=''
      Disable all external configuration files. This is intended mainly for
      syntax checks, regression tests and controlled diagnostics.

  CLEANFEED_CONFIG_DIR not set
      Use the compiled fallback /usr/local/news/cleanfeed/etc.

The examples below use /etc/news/cleanfeed. Use one location consistently.

SYSTEMD SETUP (DEBIAN/UBUNTU)
-----------------------------
On Debian and Ubuntu package installations, INN normally runs as the inn2
systemd service. Create a service override:

  systemctl edit inn2

Insert:

  [Service]
  Environment="CLEANFEED_CONFIG_DIR=/etc/news/cleanfeed"

Then apply the new process environment with:

  systemctl daemon-reload
  systemctl restart inn2

Verify the environment inherited by the running innd process:

  sh -c 'tr "\\0" "\\n" < /proc/$(pidof innd)/environ | \\
    grep "^CLEANFEED_CONFIG_DIR="'

IMPORTANT: ctlinnd reload filter.perl re-evaluates the Perl filter and reloads
its files, but it cannot alter environment variables already inherited by the
running innd process. A full INN restart is therefore required after adding or
changing CLEANFEED_CONFIG_DIR in systemd. Later edits to cleanfeed.local or the
external lists only need the normal filter reload.

On systems not using systemd, export CLEANFEED_CONFIG_DIR in the service
manager or startup script that launches innd. Editing the fallback $config_dir
inside cleanfeed also works, but is discouraged because a repository update can
overwrite that local modification.

PERL VERSION AND FAILED-LOAD DIAGNOSTICS
----------------------------------------
cleanfeed-ng checks the Perl version during the earliest bootstrap phase. If
innd is using Perl older than 5.26, the filter refuses to initialize and writes
an explicit fatal diagnostic through INN syslog when available, or directly to
the news.err facility as an early-startup fallback. Example:

  filter: cleanfeed-ng fatal: Perl 5.26.0 or newer is required; \
  the running interpreter is v5.24.1; filter not loaded

A successful load reports the actual embedded interpreter in the one-time
runtime banner:

  filter: cleanfeed-ng runtime version=2026.12.9-gw perl=v5.38.2 \
  initialization=ok ...

Check /var/log/news/news.err, the journal and the system log after any failed
filter reload. The output of "perl -V" only describes the interpreter selected
for a new shell command; it does not replace libperl already embedded in a
running innd process. After update-alternatives, Perl package, or libperl
changes, restart INN completely. A ctlinnd reload alone cannot replace the
embedded interpreter.

If a failed reload leaves an older filter_art() definition in the embedded
interpreter, the initialization guard makes that stale function fail open,
logs the bootstrap error once, and prevents access to undefined configuration
or history objects.

EFFECTIVE REJECTION AND INN DONTREJECTFILTERED
----------------------------------------------
A non-empty value returned by filter_art() is a cleanfeed-ng rejection verdict,
but INN controls the final local disposition. If inn.conf contains:

  dontrejectfiltered: true

INN accepts articles rejected by its Perl or Python filter and may store them
locally, optionally in a storage class marked "filtered". This is useful for
quarantine or analysis installations, but it is incompatible with a server
whose filter verdicts must categorically prevent local storage.

cleanfeed-ng reads the effective setting once during initialization, outside the
recurring article hot path. The runtime banner reports:

  dontrejectfiltered=0|1|unknown

When the value is 1, cleanfeed-ng emits a one-time warning in the INN news log
and repeats it in the HTML and legacy text reports. The key=value metrics file
also contains:

  inn_dontrejectfiltered=0|1|unknown

For effective rejection, use:

  dontrejectfiltered: false

Changes to inn.conf require an innd restart or "ctlinnd xexec innd". A
"ctlinnd reload filter.perl" command does not apply them. When
"dontrejectfiltered: true" is active, the cleanfeed-ng "rejected" counters are
filter verdicts and do not necessarily represent articles discarded from local
history, overview or storage.

INSTALLATION
------------
1. Locate the currently loaded INN Perl filter. Common paths include:

     /etc/news/filter/filter_innd.pl
     /usr/local/news/lib/filter/filter_innd.pl

   Check your inn.conf, startup scripts and current installation before
   replacing anything.

2. Back up the current filter:

     cp -a /etc/news/filter/filter_innd.pl \
       /etc/news/filter/filter_innd.pl.backup-$(date +%Y%m%d-%H%M%S)

3. Create the configuration and debug directories, and pre-create the web
   reports if /var/www is not writable by the news user:

     install -d -o news -g news -m 0750 /etc/news/cleanfeed
     install -d -o news -g news -m 0750 /var/spool/news/cleanfeed
     install -o news -g news -m 0644 /dev/null /var/www/cleanfeed.stat
     install -o news -g news -m 0644 /dev/null /var/www/cleanfeed.html

   cleanfeed-ng will create missing configured directories/files automatically
   when permissions permit. Otherwise it logs a one-time diagnostic explaining
   which path needs ownership/permission changes or should be disabled.

4. Install the runtime filter:

     install -o news -g news -m 0644 cleanfeed \
       /etc/news/filter/filter_innd.pl

5. Install the exhaustive configuration example as the active local config:

     install -o news -g news -m 0640 cleanfeed.local.example \
       /etc/news/cleanfeed/cleanfeed.local

6. Edit cleanfeed.local. Initially keep peer/hierarchy policies in audit mode
   and keep accepted-article logging disabled.

7. Copy only the external rule files you actually need. Example:

     install -o news -g news -m 0640 samples/bad_subject \
       /etc/news/cleanfeed/bad_subject

   Every supplied rule is commented out, so copying a sample does not activate
   a blacklist accidentally.

8. Compile-check the exact installed filter and config:

     CLEANFEED_CONFIG_DIR=/etc/news/cleanfeed \
       perl -c /etc/news/filter/filter_innd.pl

9. Run the regression suite from the unpacked package:

     prove -v tests

10. Reload the Perl filter:

      ctlinnd reload filter.perl 'cleanfeed-ng configuration reload'

11. Inspect the INN log immediately after reload:

      journalctl -u inn2 -n 200 --no-pager

    or the site-specific news.notice path.

ROLLBACK
--------
Restore the saved filter, compile-check it, and reload filter.perl. Keep the
last known-good cleanfeed.local under version control.

CONFIGURATION MODEL
-------------------
All site changes belong in cleanfeed.local. The file is Perl code and must end
with a true value, normally:

  1;

The supplied cleanfeed.local.example contains every runtime option, the shipped
value, expected type, operational meaning and, where useful, recommended bounds.
It is the canonical parameter reference. Do not maintain a second partial
configuration unless you deliberately accept that new options will be absent.

The local_config subroutine may define:

  %config_local       Replaces built-in values by key.
  %config_append      Appends regex alternatives to supported built-in regexes.
  %Peer_Policies      Rules selected by inferred incoming peer.
  %Hierarchy_Policies Rules selected by destination newsgroup hierarchy.
  %Restricted_Groups  Optional restricted crosspost boundaries.

VALUE RULES
-----------
- Boolean values: 0 or 1.
- Numeric values: non-negative decimal integers unless documented otherwise.
- Intervals: seconds unless explicitly stated otherwise.
- Regex values: Perl regex fragments without surrounding /.../ delimiters.
- File paths: use absolute paths on local storage.
- A value of 0 often disables a threshold or means unlimited; read the inline
  comment for the specific option.

Configuration validation checks booleans, non-negative numbers, policy modes,
rate cutoff/ceiling relationships and regex compilation. Validation should
remain enabled in production.

BINARY FILTERING
----------------
The cleanfeed-ng detector covers:

- yEnc single-part and multipart articles;
- short yEnc payloads and common malformed variants;
- yEnc markers beyond the old 4 KiB preview limit;
- uuencode headers and recognizable headerless multipart blocks;
- MIME application, image, audio, video, model and font entities;
- binary/base64 MIME attachments, including short payloads;
- long runs of raw Base64 lines;
- filename extensions used by binary-policy exceptions.

Important options include:

  block_binaries
      Reject detected binaries unless the complete distribution is permitted.

  block_all_binaries
      Reject detected binaries even in normally binary-allowed groups.

  binaries_in_mod_groups
      Permit binaries when every target group is moderated.

  binary_scan_bytes
      Number of bytes scanned from the start of the body. 0 means the
      default, 262144.

  binary_scan_tail_bytes
      Additional bytes scanned from the end, useful for MIME part headers.
      yEnc marker lines (=ybegin, =ypart, =yend) are searched in the whole
      body.
      0 means the default, 16384; it does not turn the tail scan off.

  detect_mime_binaries
      Enable MIME entity/attachment classification.

  detect_malformed_yenc
      No effect: any line starting with =ybegin makes a yEnc binary.  Kept
      so that existing configurations still load.

No content detector can identify every arbitrarily encrypted or deliberately
obfuscated payload without false positives. Combine content detection with
hierarchy policy, size limits and narrow site signatures.

PEER AND HIERARCHY POLICIES
---------------------------
Policies can operate in four modes:

  off         Do not evaluate/enforce the matched policy.
  audit       Accept, count and log the violation.
  quarantine  Accept and log/count it as logical quarantine. Routing to a
              separate feed/spool must be implemented in INN configuration.
  reject      Reject the article.

Start broad rules in audit mode. Promote to reject only after reviewing real
traffic and confirming peer identity/group matching.

Policy precedence is:

1. global defaults;
2. matching peer expressions, general before specific;
3. matching hierarchy expressions for every target group, general before
   specific.

Use anchored expressions. Peer identity is inferred from Injection-Info,
X-Trace and Path; verify the value recorded in logs before relying on it.

SUPERSEDES
----------
The excessive-Supersedes detector supports off, audit and reject modes with
configurable windows and thresholds for FAQ, moderated, unmoderated and unknown
active-file states.

Cancel-Lock and Cancel-Key are intentionally not implemented here. Their
cryptographic validation remains the responsibility of INN2.

REASON CODES AND AUDIT TAXONOMY
-------------------------------
Each independent anomaly emits a stable rule name and a stable `CF-*` code.
See `docs/REASON-CODES.md` for the complete list. Do not parse the human-readable
reason text in automation; use the rule name or `CF-*` code.

Generic containers such as `malformed.encoding`, `structure.path` and
`anomaly.rate` are no longer emitted by the new checks.

METRICS AND LOGGING
-------------------
The default metrics implementation is deliberately simple and synchronous-path
safe:

- atomic key=value status snapshot;
- append-only cumulative CSV history;
- optional compact syslog line;
- bounded counters by rule, peer and hierarchy (peer and hierarchy count each
  article once, at its verdict; audit, quarantine and bypass events count only
  by rule);

No HTTP listener or exporter process is embedded in cleanfeed-ng.

Default output values:

  statfile                 => /var/www/cleanfeed.stat
  html_statfile            => /var/www/cleanfeed.html
  inn_syslog_status        => 1
  metrics_enabled          => 1
  metrics_status_file      => /var/log/news/cleanfeed.status
  metrics_csv_file         => /var/log/news/cleanfeed-statistics.csv
  metrics_csv_interval     => 300
  metrics_syslog           => 0
  debug_batch_directory    => /var/spool/news/cleanfeed
  debug_batch_size         => 10485760
  policy_log_accepts       => 0

At the first article after load/reload, cleanfeed-ng prepares configured output
paths. Missing directories and files are created when the INN runtime user has
permission. Failures are reported once through the news log with a direct
instruction to fix ownership/permissions or disable the output.

/var/www is normally root-owned. Do not make the entire web root writable by
news. Pre-create cleanfeed.stat and cleanfeed.html as writable files owned by
news. Atomic replacement requires a writable parent directory; when only the
existing file is writable, cleanfeed-ng falls back to a direct update and logs
that fact once.

WARNING: cleanfeed.stat contains current configuration values and summaries of
loaded rule lists. Expose it over HTTP only if that disclosure is intentional.
The HTML status page is the safer public report.

The news user must be able to create/rename the metrics status file and append
to the CSV. Keep these files on local storage, not an NFS/network filesystem.
Set any file path or debug_batch_directory to an empty string to disable it.

EXTERNAL bad_* FILES
--------------------
The samples directory contains every supported external rule file:

  bad_paths
  bad_cancel_paths
  bad_adult_paths
  bad_hosts
  bad_hosts_central
  bad_from
  bad_subject
  bad_body
  bad_url
  bad_url_central

All rules are disabled with #. Read samples/README.txt and the comments inside
each file. bad_paths, bad_cancel_paths, bad_adult_paths, bad_hosts and
bad_hosts_central hold exact tokens (Path tokens or posting hosts), not
regular expressions. In the other files each active line is a Perl regex
fragment without /.../.

bad_body, bad_subject and similar direct-reject signatures must be extremely
specific. Broad terms such as product names, currencies, common URL fragments
or encoding markers will reject legitimate discussions and abuse reports.

The *_central files use the same syntax as their local equivalents and are
intended for generated/shared lists. Do not fetch or regenerate them from the
article-processing path.

OPTIONAL BADURLS TOOL
---------------------
The badurls_tool directory contains an offline Python 3 utility that scans
Cleanfeed mbox-style diagnostic logs, accumulates repeated URL/host matches in
SQLite and can generate bad_url_central. It is optional and does not run inside
INN or Cleanfeed.

Before use:

  cd badurls_tool
  edit config.py
  python3 -m py_compile badurl.py config.py
  ./badurl.py

Review every path and threshold in config.py. The supplied exclude_list,
include_list and logfile_list files contain comments/examples only. Generated
central lists should be reviewed before deployment, especially when a broad
regular expression or low threshold is used. A bad_url_central written by an
older badurl.py ends each rule with a "# count" note and matches nothing since
2026.12.3-gw; regenerate it with this version.

PERFORMANCE AND SAFETY
----------------------
cleanfeed-ng runs synchronously inside innd article acceptance. Therefore:

- never perform DNS, HTTP, SQL or other network requests per article;
- avoid catastrophic-backtracking regular expressions;
- keep accepted-event logging disabled on transit servers;
- use bounded peer/hierarchy counters;
- keep debug article capture disabled during normal operation;
- use atomic local-file writes and reasonable intervals;
- test configuration changes before reload;
- inspect logs after every reload;
- deploy new rejection policy in audit mode first.

TESTS
-----
Run:

  prove -v tests

The suite checks binary detection, configuration-key integrity, validation,
peer/hierarchy policy, metrics output and Supersedes-related configuration.

PACKAGE INTEGRITY
-----------------
Verify the runtime, helper, configuration and sample files covered by the deployment-focused manifest with:

  sha256sum -c MANIFEST-SHA256.txt

Repository metadata, prose documentation, licensing text, central-list project scaffolding and tests are intentionally outside this focused manifest.

2026 LIGHTWEIGHT OPERATIONAL FEATURES
-------------------------------------
This release adds the following low-overhead facilities. All potentially
site-sensitive detectors default to audit mode and can be disabled separately.

External list reload:
- bad_reload_mode selects mtime, articles, or both.
- bad_reload_interval controls inexpensive stat() checks.
- only changed files, and files that could not be read, cause a reload
  when mtime mode is used.

External regular-expression safety:
- syntax errors preserve the previous last-known-good compiled expression;
- executable Perl regex constructs are rejected;
- configurable length/count limits and simple nested-quantifier checks reduce
  the risk of catastrophic backtracking.

Stable rejection codes:
Every rejection is prefixed with a stable CF-* identifier, for example
CF-BINARY-YENC, CF-POLICY-SIZE, CF-BAD-SUBJECT, or CF-EMP-MD5. The human-readable
reason remains present after the code.

Article structure checks:
- configurable maximum header/body physical line lengths;
- lightweight MIME boundary and Base64 consistency checks;
- yEnc begin/end and declared-size consistency checks;
- raw-byte profile detection for opaque binary bodies without standard markers;
- Path hop, token-length, empty-token, and repeated-token checks.

Trusted lists:
The optional trusted_paths, trusted_hosts, trusted_from, and
trusted_message_ids files provide granular allowlisting. They never create an
unconditional bypass. Separate cleanfeed.local booleans control scoring,
content, binary, crosspost, and size bypass classes. Safe defaults bypass only
scoring/EMP checks. The bad_url and bad_url_central lists only add scoring
points, so only the scoring bypass covers them.

Diagnostics and fleet consistency:
- the status snapshot includes a SHA-256 configuration fingerprint;
- bounded top reject counters identify peers, posting hosts, and groups;
- bounded rate anomaly counters detect unusual per-peer or per-host bursts;
- optional IDN normalization activates only when Net::IDN::Encode is installed.

The fingerprint covers the release identifier and the names, lengths and
contents of loaded cleanfeed.local and list files, including comments.
A list refresh leaves pending cleanfeed.local edits out. If a replacement
regex list (trusted_*, bad_from, bad_subject, bad_body, bad_url*) fails
validation, the previous rules and their digest stay in use. A list
(regex or token: bad_paths, bad_cancel_paths, bad_adult_paths, bad_hosts*,
trusted_*) that exists but cannot be read (a file without read
permission, a dangling symlink, a directory in its place) keeps its live
rules and is read again at the next check; to empty a list, remove the
file or make it empty.
Compare fingerprints only across installations using the same format.

Standalone administration tool:
  ./cleanfeed-admin.pl --config-dir /etc/news/cleanfeed --check-config
  ./cleanfeed-admin.pl --config-dir /etc/news/cleanfeed --dump-rules
  ./cleanfeed-admin.pl --config-dir /etc/news/cleanfeed --test-article article.txt

The checker validates Perl syntax and all external regex files. The dump prints
rule counts and SHA-256 hashes, useful for comparing several transit servers.
The article tester checks the lightweight structural signatures without
connecting to INN or modifying the spool. The authoritative result remains the
filter result inside innd because EMP history, peer policy, active-file state,
and local hooks are runtime-specific.

DELIBERATELY NOT IMPLEMENTED
----------------------------
This package does not add antivirus scanning, DNSBL lookups, synchronous DNS or
HTTP, SQL databases, archive decompression, machine learning, GeoIP, a built-in
HTTP metrics server, automatic Internet blacklist updates, physical spool
quarantine, complex traffic shaping, or Cancel-Lock/Cancel-Key validation.
Those facilities would add latency, dependencies, or duplicate native INN2
functionality.


BYTE-PROFILE SCOPE AND SAFE REJECT MODE
---------------------------------------
The byte-profile detector is an intentionally lightweight heuristic. It counts
ASCII control bytes in a bounded body sample and can detect opaque binary data
that lacks conventional yEnc, MIME, Base64 or uuencode markers.

A binary article is not automatically unwanted. Binary payloads are expected in
binary-enabled groups and from peers/hierarchies whose effective policy permits
binary data. For that reason the shipped default is:

  binary_byte_profile_scope => 'policy'
  binary_byte_profile_mode  => 'audit'

With scope "policy", the detector runs only when policy_enabled is on and the
merged global, peer and hierarchy policy has allow_binary => 0 and a mode other
than off. Reject mode then rejects only a finding that occurs where binary data
is prohibited.

The "all" scope is intended only for diagnostics and performance measurement.
Using "all" together with "reject" on a binary transit feed would reject
legitimate binary articles and is therefore strongly discouraged.

MIXED CROSSPOSTS
----------------
An article posted both to a binary-enabled group and a text-only group must be
evaluated according to the effective policy for every destination. Do not use a
configuration that treats the presence of one alt.binaries group as permission
to inject the same payload into unrelated text hierarchies.

For the image placement check, every Newsgroups destination must match
image_allowed or bin_allowed. A match in both lists counts once. A bad_bin
match excludes that destination from both permissions.

PHN POSTING IDENTITY AND SAFE FALLBACK
--------------------------------------
The PHN detector counts repeated articles sent to the same sorted Newsgroups
distribution.  An injector hostname alone is not a poster identity: public
servers can carry many unrelated users, causing a shared counter to reject
legitimate articles.

The PHN detector selects the first usable per-poster identity in this order:

  1. Injection-Info posting-account
  2. Injection-Info posting-host
  3. NNTP-Posting-Host
  4. Path .POSTED.<source>

Strong identities use the normal PHN reject threshold.  If none exists, the
shared injector fallback follows these controls:

  phn_aggressive => 0
      Safe shipped default.  Do not reject solely from a shared injector key.

  phn_weak_identity_mode => 1
      Count the shared injector/Newsgroups key and emit audit events after the
      threshold.  Set to 0 to disable even that weak diagnostic.

Setting phn_aggressive to 1 restores the historical shared-injector rejection
and produces a startup warning.  This can aggregate unrelated users and is not
recommended for public or multi-user news services.

A site may append narrow group exceptions in cleanfeed.local, inside
sub local_config as cleanfeed.local.example does (a %config_append line at
file scope is overwritten when local_config() runs):

  sub local_config {
      # ... the rest of local_config from cleanfeed.local.example ...
      %config_append = (
          phn_exclude => '|^fr\.soc\.politique$|^de\.soc\.politik\.misc$',
      );
  }

These are real newsgroup names used only as syntax examples, not recommended
default exclusions.  Prefer strong identities and weak-identity audit over a
growing list of group exceptions.

Structured PHN events include identity_source, identity_strength, a truncated
SHA-256 correlation hash, count and cutoff.  The real Message-ID and complete
Newsgroups list are preserved so an operator can retrieve the article directly.
The account/host identity itself is not logged in clear text.

STABLE RULES AND CF-* CODES
---------------------------
Every maintained rule family now maps to a stable internal rule and CF-* code.
This includes the historical EMP family, bot signatures, HTML checks, cancel
policy, control-message validation, distribution rules, crosspost limits,
repost checks, header deny lists, and the newer structural heuristics.

The free-form reason text may improve between releases. Monitoring and log
analysis should therefore key on rule=... or the CF-* code, not exact English
sentences.

EXTERNAL REGEX EXAMPLES
-----------------------
All sample files contain disabled examples and explanations. A longer tutorial
is provided in docs/REGEX-COOKBOOK.md. In particular:

  * escape dots in hostnames and newsgroups;
  * anchor exact values with ^ and $;
  * use (?:^|!) and (?:!|$) for complete Path tokens;
  * avoid broad .*, .+, common words, and public provider domains;
  * never use executable Perl regex constructs;
  * test intended matches and legitimate non-matches;
  * keep behavioural changes in audit until real traffic proves them safe.

PERFORMANCE AND REPORTING
-------------------------
The filter runs synchronously inside INN. Body scans are bounded and cached,
and disabled checks are designed to add no body-scan cost. The HTML report is
written only at the normal statistics interval and now includes detailed rule,
peer, hierarchy and history information. Prometheus output is intentionally not
part of cleanfeed-ng; use CSV, key=value status, syslog or HTML.

Optional offline tools are in tools/: cleanfeed-audit-analyzer.py summarizes
audit/reject logs, while cleanfeed-benchmark.pl compares selected scanning
primitives. Neither tool is loaded by INN.

EXTERNAL BODY RULE COMPATIBILITY
--------------------------------

bad_body, bad_url and bad_url_central inspect a bounded, cached and normalized
text window.  The window is lowercased and top-level text/* Base64 is decoded
before matching.  This preserves historical Cleanfeed rule semantics while
preventing unbounded scans of large articles.
