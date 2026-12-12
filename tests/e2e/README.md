# cleanfeed-ng End-to-End Tests (real INN `innd`)

Self-contained Go end-to-end tests that run stock `innd` (with its embedded Perl
interpreter) in an isolated scratch directory, install `cleanfeed` as
`filter_innd.pl`, feed synthetic NNTP articles via `IHAVE` over loopback TCP
(`127.0.0.2` -> `127.0.0.1:<free-port>`), and verify:

1. Per-article accept (`235`) vs reject (`437`) and exact `CF-*` reason code
   immediately on the NNTP reply.
2. Metrics/status output in the scratch `cf/` directory (no system paths under
   `/var/www`, `/var/log/news`, or `/var/spool/news` are touched, and `newsfeeds`
   is `ME:*::` so nothing is posted out).
3. Post-run health and log verification (`AssertFilterHealthy`): `ctlinnd mode`
   still reports `Perl filtering enabled`, a sentinel poison crosspost is still
   rejected with `CF-GROUP-POISON`, `innd` is shut down cleanly so stdio-buffered
   `log/news` flushes to disk, every recorded article and `CF-*` code is checked
   in `log/news` once after shutdown, and syslog/`news.err` (when readable) is
   checked for `Perl function filter_art died` and expected rejection codes.

## Running on a test host

Run only on a disposable test host with stock Debian `inn2` (or a source INN
build) and Go 1.26+.

Both running as user `news` (e.g. via `runuser -u news -- ...`) and running as
`root` are supported: INN tools (`makedbz`, `innd`) drop privileges to user
`news` when started as `root`, so when `os.Geteuid() == 0` the harness looks up
user `news` and recursively `chown`s the scratch directory to `news` before
invoking `makedbz` and `innd`.

```sh
cd tests/e2e
CLEANFEED_E2E_EXPECT=base go test -count=1 -v -timeout 10m ./...
```

Or to verify a specific fix branch against its own filter file:

```sh
CLEANFEED_FILTER=/path/to/branch/cleanfeed \
CLEANFEED_E2E_EXPECT=fix/cf-trusted-bypass \
  ./tests/e2e/run-e2e.sh -v
```

### Environment variables

- `CLEANFEED_E2E_EXPECT`: Gates fix-specific tests to the branch(es) under test:
  - unset, empty, or `all`: run shared tests plus all 11 fix tests;
  - `base`, `282bf3d`, or `none`: run shared tests only (PGP/MIME & S/MIME
    baseline, 20 KiB header reject, omitted-`Content-Type` and hostile MIME
    checks, empty/missing/`0` required-header rejects, and filter health);
  - comma-separated branch or topic names (e.g. `fix/cf-trusted-bypass` or
    `trusted-bypass,url-gate,raw-base64-crlf`): run shared tests plus only the
    listed fix tests.
- `INN_PREFIX`: Optional path to an INN installation (`bin/innd`, `bin/ctlinnd`,
  `bin/makedbz`). When unset, defaults to stock Debian `inn2` (`/usr/lib/news`).
- `CLEANFEED_FILTER`: Optional path to the `cleanfeed` script under test.
  Defaults to `../../cleanfeed` relative to `tests/e2e/`.
- `INN_E2E_SYSLOG`: Optional path to a readable syslog file (for hosts without
  `journalctl`, e.g. `/var/log/news/news.notice` or `/var/log/messages`).
- `INN_E2E_NEWS_ERR`: Optional path to INN's error log (defaults to
  `/var/log/news/news.err` if readable) checked for `Perl function filter_art died`.
- `NNTP_TEST_DEADLINE`: Optional per-operation timeout (default `60s`).
