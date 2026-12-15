# Security Policy

## Supported Versions

Security reports for cleanfeed-ng go to the upstream repository
[infybofh/cleanfeed-ng](https://github.com/infybofh/cleanfeed-ng), for every
release line.  Releases with a `-gw` suffix are built from the
`integration/<yyyy-mm>` branches; the go-while/cleanfeed-ng fork mirrors them.

| Version | Security support |
| ------- | ---------------- |
| The latest `-gw` release and the current `integration/<yyyy-mm>` branch | :white_check_mark: |
| Older `-gw` releases | :x: (upgrade to the latest first) |
| The latest upstream release (`2026.10.1`) | :white_check_mark: |
| Historical Cleanfeed (before cleanfeed-ng) | :x: |

If you run an older release, please check whether the problem is still
present in the latest `-gw` release before reporting it; it may already have
been fixed.

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through GitHub issues, pull
requests, discussions, Usenet newsgroups or mailing lists: they are all
**public**.

Report them **privately** through
[GitHub Security Advisories](https://github.com/infybofh/cleanfeed-ng/security/advisories/new)
of infybofh/cleanfeed-ng. This opens a private report that only you and the
maintainers can see until it is resolved and disclosed.

Please include as much of the following as you can:

- what the vulnerability is and its impact (see "What counts as a
  vulnerability" below);
- the cleanfeed-ng version (`VERSION`, or the `version=` field of the runtime
  banner) or commit you tested, ideally the commit that introduced the
  problem, plus the INN version and the embedded Perl version (`perl=` in
  the banner);
- the configuration it needs (`cleanfeed.local` settings, list files,
  `CLEANFEED_CONFIG_DIR`, INN's filter settings);
- the article that triggers it (headers and body, or a script that builds
  it) and step-by-step instructions to reproduce it, or a minimal proof of
  concept;
- a patch, if you have one;
- your assessment of the severity and of what an attacker needs, for
  instance:
  - an article that reaches the server through any feed, which can come
    from anywhere on Usenet;
  - an article posted by a local reader;
  - an article from a source listed in cleanfeed-ng's trusted lists;
  - local access to the news user, the configuration directory or the
    report directories.

Please do not disclose the issue publicly before a fix is available. If you
have several unrelated issues, please submit one report for each.

### Reporting from a script

Private vulnerability reporting is enabled for infybofh/cleanfeed-ng, so a report
can also be submitted through the GitHub API instead of the web form. Anyone
with a GitHub account can submit one; repository collaborator access is not
required. `gh` must be logged in:

```sh
gh api -X POST repos/infybofh/cleanfeed-ng/security-advisories/reports \
    -f summary='cleanfeed: one-line title' \
    -f description="$(cat report.md)"
```

## What counts as a vulnerability

cleanfeed-ng runs inside the Perl interpreter embedded in `innd`, in the path
of every incoming article. Report these privately:

- an article that stalls `innd` (for instance a regex with catastrophic
  backtracking) or makes it use unbounded memory or CPU;
- an article or configuration that makes `filter_art` die: `innd` then
  turns Perl filtering off, and articles pass unfiltered until an
  administrator turns it back on with `ctlinnd perl y` (a filter reload
  alone does not);
- a way for an untrusted poster or peer to be treated as trusted (matched by
  cleanfeed-ng's trusted lists through data they control), which skips
  checks;
- unbounded growth of rate-limit, history or counter state driven by article
  content;
- code execution, or unsafe evaluation of configuration or article content;
- disclosure of posting-account or posting-host identities that cleanfeed-ng
  is meant to hash or omit, through logs, status or report files;
- a spam or binary filter bypass: an article that a check should reject in
  the default configuration (or a documented one) but that passes, for
  instance misplaced binaries, banned URLs or bad bodies that evade their
  check.

A false reject or a wrong counter is a filter bug: report it as a normal
GitHub issue, unless it comes with one of the effects above. A crash of
`innd` itself, rather than a failure of the filter, belongs to INN: report it
through the
[INN Security Advisories](https://github.com/InterNetNews/inn/security/advisories/new).

## What to Expect

- The maintainers will acknowledge your report within a few days.
- We will investigate, keep you informed, and work on a fix in the private
  advisory.
- Once a fix is ready, we will agree with you on a date to release it and
  publish the advisory, and request a CVE where appropriate.
- You will be credited in the advisory and the release notes, unless you
  prefer to remain anonymous.

## Trusted administrative paths

`CLEANFEED_CONFIG_DIR` is trusted service configuration. Anyone able to alter
the environment of `innd` is already in an administrative security boundary.
Use an absolute path owned by root or the INN account and do not use a directory
writable by untrusted users. The same ownership rule applies to status, CSV and
HTML report directories because cleanfeed-ng creates atomic temporary files
there before rename.

Structured event fields intentionally avoid logging raw PHN posting-account or
posting-host identities; only the source type and a correlation hash are emitted.
Operational status files can disclose configuration and traffic counters, so do
not expose them publicly without an explicit access-control decision.

## Scope

This policy covers the source code in this repository: `cleanfeed`,
`cleanfeed-admin.pl`, the tools in `tools/` and `badurls_tool/`, the sample
configuration and lists, and the tests.

Problems in software that cleanfeed-ng runs in or uses (INN, Perl and its core
modules, the operating system) should be reported to those projects. If
cleanfeed-ng uses such software in an unsafe way, that is in scope here.
