# cleanfeed-ng 2026.12.8-gw release notes

`2026.12.8-gw` is a release of the go-while/cleanfeed-ng fork:
`2026.12.7-gw` plus the fixes below, from a review of 2026.12.7-gw by
Muse Ember 1.1, sent in by an anonymous submitter, on the fork's branch
`integration/2026-12`. The `-gw` suffix marks the fork. Read
`UPGRADING.md` before upgrading: it lists the behaviour changes of every
2026.12.x-gw release.

## Fixes

- An HTML file attachment whose `Content-Disposition` or `Content-Base`
  header was folded onto the next line (`filename="x.html"` on a
  continuation line) was not rejected as `CF-HTML-ATTACHMENT`.
- The EMP dump (`emp_dump_file`), which holds posting hosts and
  accounts, was created with the process umask (usually readable by all
  local users) and followed a symlink left at its temporary name
  `<emp_dump_file>.tmp`. It is now created with mode 0600, and a stale
  temporary file or symlink is removed instead of followed.

## Behaviour changes to check before upgrading

See `UPGRADING.md`, section 2026.12.8-gw: the EMP dump is now readable
by its owner only, so tools that read it as another user need a change.

## Not in this release

- A pasted header line inside the text part of a real multipart article
  is still read as a MIME part header.
- When `cleanfeed.local` loads but fails validation, its new values stay
  in effect while the log says the previous settings are in use.

## Tests

- Unit tests for both fixes; `tests/mime_html_linear.t` and
  `tests/emp_state.t` fail on `2026.12.7-gw` and pass at this release.
- Full suite on Perl 5.26.1 (openSUSE Leap 15.6), 5.40.1 (Debian 13) and
  5.44.0 (Arch).
- Go end-to-end tests (`tests/e2e`) inside a real innd 2.7.3 (Debian 13,
  Perl 5.40.1).

## Upgrading

Replace `cleanfeed` and reload the Perl filter
(`ctlinnd reload filter.perl 'cleanfeed-ng 2026.12.8-gw'`), or restart
INN when changing the embedded Perl. On the first article processed after
the reload, confirm the runtime banner shows `version=2026.12.8-gw`, and
run `cleanfeed-admin.pl --check-config`.
