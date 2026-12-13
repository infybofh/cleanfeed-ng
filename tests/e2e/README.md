# cleanfeed-ng End-to-End Tests (real INN `innd`)

`cleanfeed_e2e.t` runs stock `innd` (with its embedded Perl interpreter) in a
scratch directory, installs `cleanfeed` as `filter_innd.pl`, feeds articles
over `IHAVE` on loopback (`127.0.0.2` -> `127.0.0.1:<free port>`) and checks:

1. Accept (`235`) or reject (`437`) and the `CF-*` code on the NNTP reply.
2. Metrics in the scratch `cf/` directory. No system path is touched, and
   `newsfeeds` is `ME:*::`, so nothing is fed out.
3. Filter health at the end of each test: `ctlinnd mode` still reports
   `Perl filtering enabled`, a poison crosspost is still rejected with
   `CF-GROUP-POISON`, `innd` shuts down cleanly, every article appears in
   `log/news` with its code, syslog (when readable) has every rejection
   with its code, and syslog and `news.err` hold no `Perl function
   filter_art died`.

Perl 5.26 or later with core modules only; the helpers are in
`lib/CFE2E.pm`. `prove -v tests` from the top directory does not run this
suite.

## Running on a test host

Run it only on a disposable test host with stock Debian `inn2` (or an INN
source build); the suite starts its own `innd`. As `root`, the scratch
directory is handed to user `news` first, because `makedbz` and `innd` drop
privileges to `news`. Running as `news` works too.

```sh
./tests/e2e/run-e2e.sh -v
CLEANFEED_FILTER=/path/to/branch/cleanfeed ./tests/e2e/run-e2e.sh -v
```

Every socket read and every program it starts has a time limit, and the
whole suite stops after 10 minutes.

### Environment variables

- `INN_PREFIX`: INN installation with `bin/innd`, `bin/ctlinnd` and
  `bin/makedbz`. Default `/usr/lib/news` (Debian `inn2`), then `PATH`.
- `CLEANFEED_FILTER`: the `cleanfeed` script under test. Default
  `../../cleanfeed` relative to `tests/e2e/`.
- `INN_E2E_SYSLOG`: a readable syslog file for hosts without `journalctl`
  (such as `/var/log/news/news.notice` or `/var/log/messages`).
- `INN_E2E_NEWS_ERR`: INN's error log, checked for `Perl function
  filter_art died`. Default `/var/log/news/news.err` when it exists.
- `NNTP_TEST_DEADLINE`: time limit of each step, such as `60s` (default) or
  `2m`.
