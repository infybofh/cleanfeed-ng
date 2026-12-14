#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

my ($python) = grep { -x } map { "$_/python3" } split /:/, $ENV{PATH};
plan skip_all => 'python3 unavailable' unless $python;
my $dir = tempdir(CLEANUP => 1);
my $root = "$FindBin::Bin/..";

open my $log, '>', "$dir/events" or die $!;
print {$log} <<'LOG';
cleanfeed_event action=accept rule=accepted peer=one groups=comp.misc
cleanfeed_event action=audit rule=emp.phn identity_source=shared_injector reason="first \"quote\" and \\path"
cleanfeed_event action=reject rule=body.pattern groups=comp.misc reason="second"
LOG
close $log or die $!;
open my $pipe, '-|', $python, "$root/tools/cleanfeed-audit-analyzer.py", "$dir/events" or die $!;
my $summary = do { local $/; <$pipe> };
close $pipe or die 'analyzer failed';
like($summary, qr/^structured_events=3$/m, 'count events without reasons');
like($summary, qr/^ +1  accept$/m, 'accept action');
like($summary, qr/^ +1  audit$/m, 'audit action');
like($summary, qr/^ +1  reject$/m, 'reject action');
like($summary, qr/^ +1  one$/m, 'peer includes accepts');
like($summary, qr/^ +2  comp\.misc$/m, 'groups include accepts');
like($summary, qr/^ +1  first "quote" and \\path$/m, 'unescape quoted reason');
unlike($summary, qr/^ +1  $/m, 'no invented empty reason');

# Keep both the database and the generated list isolated. Advance the clock
# past expiry, repeat the scan, then append and rotate the same log.
my $check = <<'PY';
import os, sys, sqlite3
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import badurl as b
os.chdir(sys.argv[2])
b.con = sqlite3.connect(':memory:')
b.cursor = b.con.cursor()
b.CheckTables()
c = b.config
c.filelist, c.include, c.exclude, c.textfile = 'files', 'empty', 'empty', 'output'
c.minimum_hits, c.threshold, c.hashlength = 1, 1, 8
Path('files').write_text('news.log\n')
Path('empty').touch()
log = Path('news.log')
log.write_text('Subject: old\n\n' + 'http://old.example\n' * 2)
b.utcnow = lambda: '2026-01-01 00:00:00'
b.hours_ago = lambda hours: '2025-12-01 00:00:00'
def scan(expected):
    b.ProcessLogfiles()
    assert dict(b.DB_Read()) == expected, b.DB_Read()
    rules = [s for s in Path('output').read_text().splitlines() if s and not s.startswith('#')]
    assert sorted(rules) == sorted(b.HostRule(b.RegexSafe(key)) for key in expected), rules
scan({'old.example': 2})
b.utcnow = lambda: '2026-03-01 00:00:00'
b.hours_ago = lambda hours: '2026-02-01 00:00:00'
scan({})
scan({})
with log.open('a') as f:
    f.write('http://new.example\n' * 2)
scan({'new.example': 2})
scan({'new.example': 2})
b.utcnow = lambda: '2026-03-02 00:00:00'
log.write_text('Rotated: yes\n\n' + 'http://next.example\n' * 2)
scan({'new.example': 2, 'next.example': 2})
# An append already present at the first scan past expiry starts a new count.
b.hours_ago = lambda hours: '2026-04-01 00:00:00'
b.utcnow = lambda: '2026-05-01 00:00:00'
with log.open('a') as f:
    f.write('http://next.example\n' * 2)
scan({'next.example': 2})
scan({'next.example': 2})
# An older database knows the rotation date but lacks a saved position.
b.cursor.execute('DROP TABLE IF EXISTS scan_position')
b.CheckTables()
b.hours_ago = lambda hours: '2026-06-01 00:00:00'
b.utcnow = lambda: '2026-07-01 00:00:00'
scan({})
scan({})
with log.open('a') as f:
    f.write('http://fresh.example\n' * 2)
scan({'fresh.example': 2})
PY
local $ENV{PYTHONOPTIMIZE} = '';
open my $run, '-|', $python, '-B', '-c', $check, "$root/badurls_tool", $dir or die $!;
my $output = do { local $/; <$run> };
ok(close($run), 'expiry survives rescan and preserves new hits') or diag $output;

# Run a check against badurl.py and its default config.py in a fresh
# directory and database; the check prints what failed.
sub badurl_check {
    my ($code, $name) = @_;
    my $work = tempdir(CLEANUP => 1);
    my $setup = <<'PY';
import os, sys, sqlite3
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import badurl as b
os.chdir(sys.argv[2])
b.con = sqlite3.connect(':memory:')
b.cursor = b.con.cursor()
b.CheckTables()
c = b.config
c.minimum_hits = 1
def hits(text):
    Path('news.log').write_bytes(text.encode('utf-8'))
    b.ScanFiles(['news.log'], '2000-01-01 00:00:00')
    return dict(b.DB_Read())
PY
    open my $py, '-|', $python, '-B', '-c', $setup . $code, "$root/badurls_tool", $work or die $!;
    my $out = do { local $/; <$py> };
    ok(close($py), $name) or diag $out;
}

# The fingerprint covers hashlength bytes, the unit of the size check: a
# short log with multibyte text keeps its fingerprint when it grows.
badurl_check(<<'PY', 'appending to a short multibyte log is not a rotation');
c.hashlength = 90
text = 'Subject: ' + '\u00e9' * 25 + '\n\n' + 'http://multibyte.example\n' * 2
assert len(text) < c.hashlength <= len(text.encode('utf-8'))
b.utcnow = lambda: '2026-01-01 00:00:00'
assert hits(text) == {'multibyte.example': 2}
b.utcnow = lambda: '2026-01-02 00:00:00'
got = hits(text + 'plain text\n')
assert got == {'multibyte.example': 2}, got
PY

# A row of only blanks is no entry; as '' it would match every host.
badurl_check(<<'PY', 'a whitespace-only list row is ignored');
Path('list').write_text('   \nreal.example  \n\t\n')
got = b.File2List('list')
assert got == ['real.example'], got
assert not b.Excluded('unrelated.example', got)
PY

# The default expression counts https:// URLs, once per line.
badurl_check(<<'PY', 'the default regex counts https URLs');
c.hashlength = 8
got = hits('Subject: x\n\nhttps://secure-only.example/a\nhttp://plain-only.example/b\n'
           'https://secure-only.example/c and https://second.example/d\n')
assert got == {'secure-only.example': 2, 'plain-only.example': 1}, got
PY
badurl_check(<<'PY', 'manual host rules end at the host boundary');
for key in ('include', 'exclude', 'textfile', 'filelist'):
    setattr(c, key, key)
    Path(key).touch()
Path(c.include).write_text('example.com\nhttps://www.Other.example\n/^regex[.]example$/\n')
Path(c.exclude).write_text('omit\n')
for host in ('example.com', 'example.community', 'other.example', 'regex.example', 'omit.example'):
    b.DB_Insert(host, 'article.log', c.threshold + 1, b.utcnow())
b.ProcessLogfiles()
active = [line for line in Path(c.textfile).read_text().splitlines() if line and not line.startswith('#')]
assert len(active) == 4, active
assert b.HostRule(b.RegexSafe('example.community')) in active, active
PY

badurl_check(<<'PY', 'CLI --insert strips scheme and www. prefixes');
for key in ('include', 'exclude', 'textfile', 'filelist'):
    setattr(c, key, key)
    Path(key).touch()
c.dbfile = 'cli.db'
b.con.close()
sys.argv = ['badurl.py', '--insert', 'https://www.spam.example']
b.Main()
sys.argv = ['badurl.py']
b.Main()
active = [line for line in Path(c.textfile).read_text().splitlines() if line and not line.startswith('#')]
assert active == [b.HostRule(b.RegexSafe('spam.example'))], active
sys.argv = ['badurl.py', '--delete', 'https://www.spam.example']
b.Main()
assert b.DB_Read() == [], b.DB_Read()
b.DB_Insert('https://www.old.example', 'Manual', c.threshold + 1, b.utcnow())
sys.argv = ['badurl.py', '--delete', 'https://www.old.example']
b.Main()
assert b.DB_Read() == [], b.DB_Read()
PY

done_testing();
