package CFE2E;
# Helpers for the end-to-end tests: a scratch INN site that runs stock innd
# with cleanfeed as filter_innd.pl, an IHAVE feeder over loopback, and the
# checks that run after each test. Core modules only.
use strict;
use warnings;
use Test::More;
use IO::Socket::INET;
use IO::Select;
use POSIX qw(WNOHANG setpgid);
use File::Temp qw(tempdir);
use File::Path qw(make_path remove_tree);
use File::Spec;
use FindBin;
use Time::HiRes qw(time sleep gettimeofday);
use Errno qw(EINTR);
use Fcntl qw(O_WRONLY O_CREAT O_TRUNC);

use constant {
    PEER_IP    => '127.0.0.2',      # the feeding peer in incoming.conf
    PATH_HOST  => 'e2e.invalid',    # pathhost and domain of the scratch site
    MAX_OUTPUT => 256 << 10,        # cap of a helper program's output
};

my @EXPORT = qw(t_run new_site msg_id now_date build_article
    build_custom_article load_fixture has_metric_line);

sub import {
    my $caller = caller;
    no strict 'refs';
    *{"${caller}::$_"} = \&{$_} for @EXPORT;
}

$SIG{PIPE} = 'IGNORE';    # a closed socket is an error, not the end of the test
$SIG{CHLD} = 'DEFAULT';   # an inherited SIG_IGN would reap our children for us

our @NAME;        # names of the running subtests
our $CLEANUPS;    # cleanups of the running subtest, run last-in first-out
our %LIVE;        # scratch sites not yet cleaned up, by directory
my $SEQ = 0;

# t_run runs one test as a subtest. A die ends the test as a failure and the
# others go on; the cleanups registered inside run at its end.
sub t_run {
    my ($name, $code) = @_;
    local @NAME = (@NAME, $name);
    local $CLEANUPS = [];
    subtest $name => sub {
        eval { $code->(); 1 } or fail("$name: $@");
        while (my $c = pop @$CLEANUPS) {
            eval { $c->(); 1 } or fail("$name cleanup: $@");
        }
    };
}

# deadline is the hang guard in seconds: NNTP_TEST_DEADLINE as a Go
# duration ("60s", "2m", "1m30s"), else 60.
sub deadline {
    my $v = $ENV{NNTP_TEST_DEADLINE};
    return 60 unless defined $v && $v ne '';
    my %unit = (h => 3600, m => 60, s => 1, ms => 1e-3, us => 1e-6, ns => 1e-9);
    my $d = 0;
    $d += $1 * $unit{$2} while $v =~ s/^(\d+(?:\.\d*)?|\.\d+)(h|ms|m|s|us|ns)//;
    return $v eq '' && $d > 0 ? $d : 60;
}

# inn_bin returns the directory with innd, ctlinnd and makedbz, or nothing.
sub inn_bin {
    my $prefix = $ENV{INN_PREFIX};
    if (defined $prefix && $prefix ne '') {
        -e "$prefix/bin/innd" or die "INN_PREFIX=$prefix: innd not found in $prefix/bin: $!\n";
        return "$prefix/bin";
    }
    return '/usr/lib/news/bin' if -e '/usr/lib/news/bin/innd';
    for my $d (File::Spec->path) {
        return $d if $d ne '' && -f "$d/innd" && -x _;
    }
    return;
}

sub find_filter {
    my $p = $ENV{CLEANFEED_FILTER};
    if (defined $p && $p ne '') {
        -e $p or die "CLEANFEED_FILTER=$p: $!\n";
        return $p;
    }
    $p = File::Spec->rel2abs("$FindBin::Bin/../../cleanfeed");
    -e $p or die "cleanfeed not found at $p (override with CLEANFEED_FILTER): $!\n";
    return $p;
}

sub _slurp {
    my ($path) = @_;
    open my $fh, '<:raw', $path or return;
    local $/;
    return scalar <$fh>;
}

sub _wait_for {
    my ($cond, $secs) = @_;
    my $until = time + $secs;
    while (1) {
        return 1 if $cond->();
        return 0 if time >= $until;
        sleep 0.01;
    }
}

# _spawn starts argv in its own process group, stdin from /dev/null, stdout
# to $out and stderr to $err (/dev/null when undef).
sub _spawn {
    my ($dir, $env, $out, $err, @argv) = @_;
    STDOUT->flush;
    STDERR->flush;
    my $pid = fork;
    die "fork: $!\n" unless defined $pid;
    if ($pid) {
        setpgid($pid, $pid);
        return $pid;
    }
    setpgid(0, 0);
    $SIG{PIPE} = 'DEFAULT';
    %ENV = (%ENV, %$env);
    open STDIN, '<', '/dev/null';
    open STDOUT, '>&', $out;
    $err ? open(STDERR, '>&', $err) : open(STDERR, '>', '/dev/null');
    if (!defined $dir || chdir $dir) {
        { exec { $argv[0] } @argv };
    }
    print STDERR "exec $argv[0]: $!\n";
    POSIX::_exit(127);
}

# _run_cmd runs argv within $limit seconds and returns its output (stdout,
# and stderr when $stderr is set; capped) and '' or what went wrong.
sub _run_cmd {
    my ($limit, $dir, $env, $stderr, @argv) = @_;
    pipe(my $r, my $w) or die "pipe: $!\n";
    my $pid = _spawn($dir, $env, $w, $stderr ? $w : undef, @argv);
    close $w;
    my $until = time + $limit;
    my ($out, $cut, $timeout, $status) = ('', 0, 0);
    my $sel = IO::Select->new($r);
    while (1) {
        my $left = $until - time;
        if ($left <= 0 || !$sel->can_read($left)) { $timeout = 1; last }
        my $n = sysread($r, my $buf, 65536);
        next if !defined $n && $! == EINTR;
        last unless $n;
        my $room = MAX_OUTPUT - length $out;
        $room = 0 if $room < 0;
        $out .= substr($buf, 0, $room);
        $cut += length($buf) - $room if length($buf) > $room;
    }
    close $r;
    my $reaped = sub { my $p = waitpid($pid, WNOHANG); $status = $? if $p; $p };
    if ($timeout || !_wait_for($reaped, $until - time)) {
        kill 'KILL', -$pid;
        waitpid($pid, 0);
        return ($out, "timed out after ${limit}s");
    }
    $out .= "\n[... $cut bytes truncated ...]\n" if $cut;
    return ($out, '') unless $status;
    return ($out, 'exit status ' . ($status >> 8) . ($status & 127 ? ', signal ' . ($status & 127) : ''));
}

sub _free_port {
    for (1 .. 20) {
        my $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0,
            Listen => 1, ReuseAddr => 1, Proto => 'tcp') or die "free port: $@\n";
        my $port = $l->sockport;
        close $l;
        # The port must be free on the wildcard address too.
        my $w = IO::Socket::INET->new(LocalAddr => '0.0.0.0', LocalPort => $port,
            Listen => 1, ReuseAddr => 1, Proto => 'tcp') or next;
        close $w;
        return $port;
    }
    die "free port: 20 ports of 127.0.0.1 were all in use on 0.0.0.0\n";
}

# INN tools drop privileges to user news when started as root, so a root-owned
# scratch tree is handed to news first.
sub _chown_tree {
    my ($path, $uid, $gid) = @_;
    chown $uid, $gid, $path or die "chown scratch tree $path to news ($uid:$gid): $!\n";
    return if -l $path || !-d _;
    opendir my $dh, $path or die "opendir $path: $!\n";
    _chown_tree("$path/$_", $uid, $gid) for grep { $_ ne '.' && $_ ne '..' } readdir $dh;
}

my @DEFAULT_GROUPS = (
    [control => 'n'], ['control.cancel' => 'n'], [junk => 'n'],
    ['comp.misc' => 'y'], ['alt.misc' => 'y'], ['misc.general' => 'y'],
    ['alt.binaries.misc' => 'y'], ['alt.binaries.misc.d' => 'y'],
    [newsmon => 'y'], ['e2e.moderated' => 'm'],
);

# new_site builds a scratch INN site in a short temporary directory, installs
# cleanfeed as etc/filter_innd.pl, starts innd -f on a free loopback port and
# checks that Perl filtering is enabled. Options: local_config (lines inside
# %config_local in cleanfeed.local), external_files (list name => contents).
sub new_site {
    my (%o) = @_;
    die "new_site outside t_run\n" unless $CLEANUPS;
    my $bin = inn_bin() or die "innd not found: set INN_PREFIX or install inn2\n";
    my $filter = find_filter();
    my $src = _slurp($filter);
    die "read cleanfeed $filter: $!\n" unless defined $src;

    my $base = $ENV{TMPDIR} || '/tmp';
    $base = '/tmp' if length($base) > 32 && -d '/tmp';
    my $dir = tempdir('ntXXXXXX', DIR => $base);
    my $self = bless { dir => $dir, bin => $bin, want => [], start => int(time) }, __PACKAGE__;
    $LIVE{$dir} = $self;
    push @$CLEANUPS, sub { $self->_cleanup };
    chmod 0755, $dir or die "chmod $dir: $!\n";

    my $port = $self->{port} = _free_port();
    $self->{config_dir} = "$dir/etc/cleanfeed";
    $self->{metrics_status} = "$dir/cf/cleanfeed.status";
    $self->{news_log} = "$dir/log/news";
    $self->{syslog_file} = $ENV{INN_E2E_SYSLOG} // '';
    if ($self->{syslog_file} ne '') {
        my @st = stat $self->{syslog_file};
        if (@st) { $self->{syslog_off} = $st[7] } else { $self->{syslog_err} = "$!" }
    }
    $self->{news_err} = $ENV{INN_E2E_NEWS_ERR} // '';
    $self->{news_err} = '/var/log/news/news.err'
        if $self->{news_err} eq '' && -e '/var/log/news/news.err';
    if ($self->{news_err} ne '') {
        my @st = stat $self->{news_err};
        if (@st) { $self->{news_err_off} = $st[7] } else { $self->{news_err} = '' }
    }
    $self->{env} = { INNCONF => "$dir/etc/inn.conf", CLEANFEED_CONFIG_DIR => $self->{config_dir} };

    make_path(map({ "$dir/$_" } qw(etc etc/cleanfeed db log run tmp http cf cf/debug
        spool/articles spool/overview spool/incoming spool/incoming/bad
        spool/outgoing spool/archive spool/innfeed)), { mode => 0755 });

    # Every INN path is set so that stock Debian inn2 stays inside $dir.
    my %conf = (
        mta => '"/bin/true %s"', ovmethod => 'tradindexed', hismethod => 'hisv6',
        pathhost => PATH_HOST, domain => PATH_HOST, pathnews => $dir, pathbin => $bin,
        pathetc => "$dir/etc", pathfilter => "$dir/etc", pathdb => "$dir/db",
        pathlog => "$dir/log", pathrun => "$dir/run", pathtmp => "$dir/tmp",
        pathhttp => "$dir/http", pathspool => "$dir/spool",
        patharticles => "$dir/spool/articles", pathoverview => "$dir/spool/overview",
        pathincoming => "$dir/spool/incoming", pathoutgoing => "$dir/spool/outgoing",
        patharchive => "$dir/spool/archive", port => $port, bindaddress => '127.0.0.1',
        server => '127.0.0.1', nnrpdloadlimit => 0, dontrejectfiltered => 'false',
        remembertrash => 'false', maxartsize => 2000000, artcutoff => 0,
        enableoverview => 'true',
    );
    $self->_write('etc/inn.conf', join('', map { "$_: $conf{$_}\n" } sort keys %conf));
    $self->_write('etc/storage.conf', "method tradspool {\n    newsgroups: *\n    class: 0\n}\n");
    $self->_write('etc/expire.ctl', "/remember/:10\n*:A:1:10:never\n");
    $self->_write('etc/incoming.conf', "peer e2e {\n    hostname: \"" . PEER_IP . "\"\n    streaming: true\n}\n");
    $self->_write('etc/readers.conf', "auth \"local\" {\n    hosts: \"127.0.0.1, ::1, localhost\"\n"
        . "    default: \"<local>\"\n}\naccess \"local\" {\n    users: \"<local>\"\n"
        . "    newsgroups: \"*\"\n    access: RPAN\n}\n");
    $self->_write('etc/newsfeeds', "ME:*::\n");
    $self->_write('etc/moderators', '');
    $self->_write('etc/control.ctl', "all:*:*:drop\n");
    $self->_write('etc/filter_innd.pl', $src);

    # cleanfeed.local sends every output file into $dir/cf.
    my $local = "sub local_config {\n    %config_local = (\n"
        . "        statfile => '$dir/cf/cleanfeed.stat',\n"
        . "        html_statfile => '$dir/cf/cleanfeed.html',\n"
        . "        metrics_status_file => '$self->{metrics_status}',\n"
        . "        metrics_csv_file => '$dir/cf/cleanfeed.csv',\n"
        . "        debug_batch_directory => '$dir/cf/debug',\n"
        . "        policy_log_matches => 1,\n        timer_info => 0,\n";
    for my $line (@{ $o{local_config} || [] }) {
        (my $l = $line) =~ s/[\r\n]+\z//;
        $local .= "        $l" . ($l =~ /,\s*\z/ ? '' : ',') . "\n";
    }
    $self->_write('etc/cleanfeed/cleanfeed.local', "$local    );\n}\n1;\n");
    my $ext = $o{external_files} || {};
    $self->_write("etc/cleanfeed/$_", $ext->{$_}) for sort keys %$ext;

    $self->_write('db/active', join('', map { "$_->[0] 0000000000 0000000001 $_->[1]\n" } @DEFAULT_GROUPS));
    $self->_write('db/active.times', '');
    $self->_write('db/newsgroups', join('', map { "$_->[0]\tGroup $_->[0].\n" } @DEFAULT_GROUPS));
    $self->_write('db/history', '');

    if ($> == 0) {
        my @pw = getpwnam('news')
            or die "running as root and user \"news\" not found (run as news or create user news)\n";
        _chown_tree($dir, @pw[2, 3]);
    }
    my ($out, $err) = $self->_run('makedbz', '-i', '-o');
    die "makedbz -i -o: $err\n$out" if $err;

    open my $log, '>', "$dir/innd.out" or die "open $dir/innd.out: $!\n";
    $self->{pid} = _spawn($dir, $self->{env}, $log, $log, "$bin/innd", '-f');
    close $log;
    my $until = time + deadline();
    while (defined(my $why = $self->_probe($until))) {
        die "innd exited before 127.0.0.1:$port was ready: status $self->{status} (last dial: $why)\n"
            if $self->_reaped;
        die "innd not ready on 127.0.0.1:$port within " . deadline() . "s: $why\n" if time >= $until;
        sleep 0.02;
    }
    my $mode = $self->ctlinnd('mode');
    die "innd started without Perl filtering enabled:\n$mode" unless $mode =~ /Perl filtering enabled/;
    return $self;
}

sub _write {
    my ($self, $rel, $content) = @_;
    sysopen(my $fh, "$self->{dir}/$rel", O_WRONLY | O_CREAT | O_TRUNC, 0644)
        or die "write $rel: $!\n";
    binmode $fh;
    print {$fh} $content or die "write $rel: $!\n";
    close $fh or die "write $rel: $!\n";
}

sub _run {
    my ($self, $name, @args) = @_;
    return _run_cmd(deadline(), $self->{dir}, $self->{env}, 1, "$self->{bin}/$name", @args);
}

# ctlinnd runs ctlinnd with a 10 s protocol timeout and dies on error.
sub ctlinnd {
    my ($self, @args) = @_;
    my ($out, $err) = $self->_run('ctlinnd', '-t', '10', @args);
    die "ctlinnd @args: $err\n$out" if $err;
    return $out;
}

sub _reaped {
    my ($self) = @_;
    return 1 if $self->{reaped};
    my $p = waitpid($self->{pid}, WNOHANG);
    @$self{qw(reaped status)} = (1, $?) if $p;
    return $self->{reaped};
}

sub _group_gone {
    my ($self) = @_;
    return $self->_reaped && !kill(0, -$self->{pid});
}

# _shutdown stops innd cleanly with ctlinnd shutdown, so that the buffered
# log/news is written to disk.
sub _shutdown {
    my ($self) = @_;
    return if $self->_reaped;
    my ($out, $err) = $self->_run('ctlinnd', '-t', '10', 'shutdown', 'e2e test done');
    if ($err) {
        diag("ctlinnd shutdown: $err\n$out");
        return;
    }
    _wait_for(sub { $self->_reaped }, 10) or fail('innd still running 10s after ctlinnd shutdown');
}

sub stop {
    my ($self) = @_;
    $self->_shutdown;
    die "innd did not stop\n" unless $self->_reaped;
}

# _kill sends SIGTERM to innd's process group, then SIGKILL after 10 s.
sub _kill {
    my ($self) = @_;
    return if $self->_group_gone;
    kill 'TERM', -$self->{pid};
    my $grace = deadline() < 10 ? deadline() : 10;
    return if _wait_for(sub { $self->_group_gone }, $grace);
    kill 'KILL', -$self->{pid};
    _wait_for(sub { $self->_reaped }, deadline());
}

sub _cleanup {
    my ($self) = @_;
    if ($self->{pid}) {
        $self->_shutdown;
        $self->_kill;
    }
    $self->_dump unless Test::More->builder->is_passing;
    delete $LIVE{ $self->{dir} };
    remove_tree($self->{dir}, { error => \my $e });
    fail("remove $self->{dir}: " . join(', ', map { values %$_ } @$e)) if $e && @$e;
}

# kill_all ends every running innd and removes the scratch sites (time limit).
sub kill_all {
    for my $s (values %LIVE) {
        kill 'KILL', -$s->{pid} if $s->{pid} && !$s->{reaped};
        remove_tree($s->{dir});
    }
    %LIVE = ();
}

# A signal or an exit outside a test's cleanups still ends every innd.
END { local $?; kill_all() }

sub _dump {
    my ($self) = @_;
    for my $f ("$self->{dir}/innd.out", glob("$self->{dir}/log/*")) {
        open my $fh, '<:raw', $f or next;
        my $size = -s $fh or next;
        seek $fh, $size - (64 << 10), 0 if $size > 64 << 10;
        local $/;
        diag("$f:\n" . <$fh>);
    }
    my $lines = $self->{pid} && $self->_try_syslog or return;
    my @l = @$lines;
    splice @l, 0, @l - 200 if @l > 200;
    diag("innd syslog:\n" . join("\n", @l));
}

# Connections: a hash with the socket and a read buffer. Every step waits at
# most deadline() seconds.
sub _read_line {
    my ($c, $until) = @_;
    my $sel = IO::Select->new($c->{sock});
    while (index($c->{buf}, "\n") < 0) {
        die "line longer than 64 KiB\n" if length $c->{buf} >= 64 << 10;
        my $left = $until - time;
        die "read timed out\n" if $left <= 0 || !$sel->can_read($left);
        my $n = sysread($c->{sock}, $c->{buf}, 65536, length $c->{buf});
        next if !defined $n && $! == EINTR;
        die 'read: ' . (defined $n ? 'EOF' : $!) . "\n" unless $n;
    }
    return substr($c->{buf}, 0, index($c->{buf}, "\n") + 1, '');
}

sub _strict_line {
    my ($c) = @_;
    my $line = _read_line($c, time + deadline());
    die "line without CRLF: '$line'\n" unless $line =~ s/\r\n\z//;
    die "bare CR in '$line'\n" if $line =~ /\r/;
    return $line;
}

sub _status {
    my ($c) = @_;
    my $line = _strict_line($c);
    die "bad status line '$line'\n" unless $line =~ /^([1-5][0-9][0-9])(?: |\z)/;
    return ($1, $line);
}

sub _send {
    my ($c, $data) = @_;
    my $until = time + deadline();
    my $sel = IO::Select->new($c->{sock});
    while (length $data) {
        my $left = $until - time;
        die "write timed out\n" if $left <= 0 || !$sel->can_write($left);
        my $n = syswrite($c->{sock}, $data);
        next if !defined $n && $! == EINTR;
        die "write: $!\n" unless defined $n;
        substr($data, 0, $n, '');
    }
}

sub _cmd {
    my ($c, $line) = @_;
    _send($c, "$line\r\n");
    return _status($c);
}

# _probe returns undef once innd answers a connection with a line, else why not.
sub _probe {
    my ($self, $until) = @_;
    my $left = $until - time;
    return 'deadline passed' if $left <= 0;
    my $sock = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $self->{port},
        Proto => 'tcp', Timeout => $left) or return "dial: $@";
    my $ok = eval { _read_line({ sock => $sock, buf => '' }, $until); 1 };
    my $why = $@;
    syswrite($sock, "QUIT\r\n") if $ok;
    close $sock;
    return $ok ? undef : "greeting: $why";
}

# feed_wire_exact offers wire bytes (dot-stuffed, ".\r\n"-terminated, sent
# as they are) over IHAVE from PEER_IP and returns the final code and line.
sub feed_wire_exact {
    my ($self, $id, $wire) = @_;
    my $sock = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $self->{port},
        LocalAddr => PEER_IP, Proto => 'tcp', Timeout => deadline())
        or die "dial 127.0.0.1:$self->{port} from " . PEER_IP . ": $@\n";
    my $c = { sock => $sock, buf => '' };
    eval { _strict_line($c); 1 } or die "peer greeting: $@";
    my ($code, $line) = _cmd($c, "IHAVE $id");
    die "IHAVE $id: got '$line', want 335\n" unless $code == 335;
    eval { _send($c, $wire); 1 } or die "send article $id: $@";
    ($code, $line) = eval { _status($c) };
    die "IHAVE $id final status: $@" unless defined $code;
    _cmd($c, 'QUIT');
    close $sock;
    return ($code, $line);
}

# feed_raw normalizes an article to CRLF, dot-stuffs and terminates it.
sub feed_raw {
    my ($self, $id, $raw) = @_;
    return $self->feed_wire_exact($id, wire_raw($raw));
}

# The assertions decide on the NNTP reply and record the article, so that
# assert_filter_healthy checks log/news once after innd stopped.
sub assert_accepted {
    my ($self, $id, $raw) = @_;
    my ($code, $line) = $self->feed_raw($id, $raw);
    ok($code == 235, "$id accepted") or return diag("IHAVE $id: got '$line' (code $code), want 235 accepted");
    push @{ $self->{want} }, [$id, ''];
}

sub assert_rejected {
    my ($self, $id, $raw, $want) = @_;
    $self->assert_rejected_wire_exact($id, wire_raw($raw), $want);
}

sub assert_rejected_wire_exact {
    my ($self, $id, $wire, $want) = @_;
    my ($code, $line) = $self->feed_wire_exact($id, $wire);
    ok($code == 437, "$id rejected") or return diag("IHAVE $id: got '$line' (code $code), want 437 [$want]");
    if ($want ne '') {
        ok(index($line, "[$want]") >= 0, "$id reply has [$want]") or diag("IHAVE $id: reply '$line' lacks [$want]");
    }
    push @{ $self->{want} }, [$id, $want];
}

sub assert_rejected_any {
    my ($self, $id, $raw, @want) = @_;
    my ($code, $line) = $self->feed_raw($id, $raw);
    my $list = join('] or [', @want);
    ok($code == 437, "$id rejected") or return diag("IHAVE $id: got '$line' (code $code), want 437 ([$list])");
    my ($match) = grep { $_ ne '' && index($line, "[$_]") >= 0 } @want;
    ok(defined $match, "$id reply has [$list]") or return diag("IHAVE $id: reply '$line' lacks any of [$list]");
    push @{ $self->{want} }, [$id, $match];
}

sub _parse_syslog_line {
    my ($rest) = @_;
    while (1) {
        $rest =~ s/^ +//;
        my $i = index($rest, ' ');
        my ($field, $tail) = $i < 0 ? ($rest, '') : (substr($rest, 0, $i), substr($rest, $i + 1));
        return { ident => $1, pid => $2 // 0, msg => $tail }
            if $field =~ /^([A-Za-z0-9_.-]+)(?:\[([0-9]+)\])?:\z/;
        return if $i < 0;
        $rest = $tail;
    }
}

# _read_raw_since returns the lines added to $path since $off (at most 2 MiB).
sub _read_raw_since {
    my ($path, $off) = @_;
    open my $fh, '<:raw', $path or return;
    $off = 0 if (-s $fh || 0) < $off;
    seek $fh, $off, 0 or return;
    defined read($fh, my $buf, 2 << 20) or return;
    return [map { s/\r\z//r } split /\n/, $buf];
}

# _try_syslog returns innd's syslog lines since the start, from INN_E2E_SYSLOG
# or journalctl, or nothing when neither is readable.
sub _try_syslog {
    my ($self) = @_;
    if ($self->{syslog_file} ne '') {
        return if $self->{syslog_err};
        my $raw = _read_raw_since($self->{syslog_file}, $self->{syslog_off}) or return;
        my @out = map { $_->{msg} }
            grep { $_ && $_->{ident} eq 'innd' && ($_->{pid} == 0 || $_->{pid} == $self->{pid}) }
            map { _parse_syslog_line($_) } @$raw;
        return @out ? \@out : undef;
    }
    my ($jc) = grep { $_ ne '' && -f "$_/journalctl" && -x _ } File::Spec->path or return;
    my ($out, $err) = _run_cmd(15, undef, {}, 0, "$jc/journalctl", '-q', '--no-pager', '-o', 'cat',
        '--since', '@' . ($self->{start} - 1), "_PID=$self->{pid}");
    return if $err;
    $out =~ s/\n+\z//;
    return $out eq '' ? undef : [split /\n/, $out, -1];
}

# assert_filter_healthy checks that Perl filtering is still enabled, feeds a
# poison crosspost as a sentinel, stops innd and checks log/news for every
# recorded article, and syslog and news.err for fatal Perl errors.
sub assert_filter_healthy {
    my ($self) = @_;
    like($self->ctlinnd('mode'), qr/Perl filtering enabled/, 'Perl filtering is still enabled at end of test');

    my $sid = msg_id();
    my ($code, $line) = $self->feed_raw($sid,
        build_article($sid, 'comp.misc,newsmon', 'Filter health sentinel', [], "Sentinel body.\r\n"));
    if (ok($code == 437 && index($line, '[CF-GROUP-POISON]') >= 0, 'sentinel poison crosspost rejected')) {
        push @{ $self->{want} }, [$sid, 'CF-GROUP-POISON'];
    } else {
        diag("sentinel poison article $sid: got '$line' (code $code), want 437 [CF-GROUP-POISON] (filtering may be off)");
    }

    $self->stop;

    if (open my $fh, '<:raw', $self->{news_log}) {
        my @news = <$fh>;
        for my $w (@{ $self->{want} }) {
            my ($id, $want) = @$w;
            my $tag = $want ne '' ? "[$want]" : '';
            ok(scalar(grep { index($_, $id) >= 0 && index($_, $tag) >= 0 } @news),
                $tag ne '' ? "log/news has $id $tag" : "log/news has accepted article $id");
        }
    } else {
        fail("read $self->{news_log} after shutdown: $!");
    }

    my @fatal = ('Perl function filter_art died', 'Perl function filter_messageid died',
        'cleanfeed-ng initialization failed');
    my $missing = sub {
        my ($lines) = @_;
        return grep {
            my ($id, $tag) = ($_->[0], "[$_->[1]]");
            $_->[1] ne '' && !grep { index($_, $id) >= 0 && index($_, $tag) >= 0 } @$lines;
        } @{ $self->{want} };
    };
    fail("INN_E2E_SYSLOG=$self->{syslog_file} cannot be read: $self->{syslog_err}")
        if $self->{syslog_file} ne '' && $self->{syslog_err};
    my $configured = $self->{syslog_file} ne '' && !$self->{syslog_err};
    # A configured file that never gives innd records fails below.
    my (@syslog, $syslog_ok);
    my @miss = $configured ? $missing->([]) : ();
    my $until = time + 10;
    while (1) {
        if (my $lines = $self->_try_syslog) {
            ($syslog_ok, @syslog) = (1, @$lines);
            @miss = $missing->($lines);
            last unless @miss;
        } elsif (!$configured && !$syslog_ok) {
            last;
        }
        last if time >= $until;
        sleep 0.1;
    }
    if ($syslog_ok || $configured) {
        my @bad = grep { my $l = $_; grep { index($l, $_) >= 0 } @fatal } @syslog;
        ok(!@bad, 'no fatal Perl filter error in syslog');
        diag("fatal Perl filter error in syslog: $_") for @bad;
        ok(!@miss, 'syslog has every rejected article with its code');
        diag("syslog lacks [$_->[1]] for rejected article $_->[0]") for @miss;
    } else {
        diag('syslog check skipped: no INN_E2E_SYSLOG and journalctl gave no innd records');
    }
    if ($self->{news_err} ne '') {
        if (my $lines = _read_raw_since($self->{news_err}, $self->{news_err_off})) {
            my @bad = grep { my $l = $_; grep { index($l, $_) >= 0 } @fatal } @$lines;
            ok(!@bad, "no fatal Perl filter error in $self->{news_err}");
            diag("fatal Perl filter error in $self->{news_err}: $_") for @bad;
        }
    }
}

sub metrics_status { $_[0]{metrics_status} }

# msg_id returns a unique Message-ID named after the running test.
sub msg_id {
    (my $name = join('/', @NAME)) =~ tr{/ }{._};
    my ($s, $us) = gettimeofday();
    return sprintf('<%s.%d%06d000.%d@%s>', $name, $s, $us, ++$SEQ, PATH_HOST);
}

my @DAY = qw(Sun Mon Tue Wed Thu Fri Sat);
my @MON = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);

sub now_date {
    my @t = gmtime;
    return sprintf('%s, %02d %s %04d %02d:%02d:%02d +0000',
        $DAY[$t[6]], $t[3], $MON[$t[4]], $t[5] + 1900, @t[2, 1, 0]);
}

# build_custom_article joins header lines and a body with CRLF line ends.
sub build_custom_article {
    my ($headers, $body) = @_;
    my $art = join('', map { s/[\r\n]+\z//r . "\r\n" } @$headers) . "\r\n" . $body;
    $art .= "\r\n" if $body ne '' && $body !~ /\n\z/;
    return $art;
}

# build_article builds a valid article with optional extra header lines.
sub build_article {
    my ($id, $groups, $subject, $extra, $body) = @_;
    return build_custom_article([
        'Path: peer.example!not-for-mail',
        'From: E2E Tester <tester@example.invalid>',
        "Newsgroups: $groups",
        "Subject: $subject",
        "Message-ID: $id",
        'Date: ' . now_date(),
        @{ $extra || [] },
    ], $body);
}

# load_fixture reads testdata/<name>, fills in @MSGID@ and @DATE@ and
# normalizes line ends to CRLF.
sub load_fixture {
    my ($name, $id) = @_;
    my $art = _slurp("$FindBin::Bin/testdata/$name");
    die "read fixture $name: $!\n" unless defined $art;
    my %fill = ('@MSGID@' => $id, '@DATE@' => now_date());
    $art =~ s/(\@MSGID\@|\@DATE\@)/$fill{$1}/g;
    $art =~ s/\r\n/\n/g;
    $art =~ s/\n/\r\n/g;
    return $art;
}

# wire_raw dot-stuffs a CRLF article and adds the "." terminator.
sub wire_raw {
    my ($raw) = @_;
    $raw =~ s/\r\n/\n/g;
    my @lines = split /\n/, $raw, -1;
    pop @lines if @lines && $lines[-1] eq '';
    return join('', map { (/^\./ ? '.' : '') . "$_\r\n" } @lines) . ".\r\n";
}

sub has_metric_line {
    my ($text, $want) = @_;
    return scalar grep { s/^\s+|\s+\z//gr eq $want } split /\n/, $text;
}

1;
