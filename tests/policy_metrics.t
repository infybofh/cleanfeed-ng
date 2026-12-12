#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

BEGIN {
    $ENV{CLEANFEED_CONFIG_DIR} = '';
    package INN;
    sub syslog { return 1 }
    sub newsgroup { return '' }
    sub addhist { return 1 }
    sub cancel { return 1 }
    sub filesfor { return '' }
    sub head { return '' }
}

package main;
our (%hdr, %state, %config, %Peer_Policies, %Hierarchy_Policies,
     %policy_rule_count, %policy_peer_count, %policy_hierarchy_count,
     @groups, %status, $now, $Start_Time, %timer, $config_dir);
our ($Runtime_Banner_Logged, $Last_Trim, $Last_Stats, $Last_Bad_Mtime_Check,
     $Last_Metrics_CSV);

do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: $@ $!";

$config{policy_enabled} = 1;
$config{policy_mode} = 'audit';
$config{policy_default_max_bytes} = 0;
$config{policy_default_allow_binary} = 1;
$config{policy_log_matches} = 0;
$config{metrics_enabled} = 1;
$config{metrics_by_rule} = 1;
$config{metrics_by_peer} = 1;
$config{metrics_by_hierarchy} = 1;
$config{policy_max_peer_counters} = 10;
$config{policy_max_hierarchy_counters} = 10;

%Peer_Policies = (
    '^text-peer\\.example$' => { mode => 'reject', max_bytes => 100, allow_binary => 0 },
);
%Hierarchy_Policies = (
    '^it\\.' => { mode => 'audit', max_bytes => 50, allow_binary => 0 },
    '^it\\.binaries\\.' => { mode => 'off', max_bytes => 0, allow_binary => 1 },
);

$state{peer} = 'text-peer.example';
$state{article_bytes} = 200;
@groups = ('it.test');
%hdr = (Newsgroups => 'it.test', 'Message-ID' => '<x@example>', __BODY__ => 'x' x 200);
my $p = policy_for_article();
is($p->{mode}, 'audit', 'hierarchy policy overrides peer mode');
is($p->{max_bytes}, 50, 'hierarchy max size selected');
is($p->{allow_binary}, 0, 'text hierarchy disallows binary');

@groups = ('it.binaries.test');
$p = policy_for_article();
is($p->{mode}, 'off', 'more specific hierarchy policy applied last');
is($p->{allow_binary}, 1, 'binary hierarchy override allows binary');

is(policy_reason_key('EMP (md5)'), 'emp.md5', 'MD5 rejection categorized');
is(policy_reason_key('UUencoded payload'), 'binary.uuencode', 'uuencode categorized');
is(policy_reason_key('Excessive Supersedes'), 'supersedes', 'Supersedes categorized');

my $dir = tempdir(CLEANUP => 1);
my $status_file = "$dir/status";
$config{metrics_status_file} = $status_file;
$config{metrics_csv_file} = '';
$config{metrics_syslog} = 0;
$status{articles}=10; $status{accepted}=8; $status{rejected}=2;
$now=time; $Start_Time=$now-60;
write_metrics();
ok(-s $status_file, 'atomic key=value status file written');
open my $fh, '<', $status_file or die $!;
my $text = do { local $/; <$fh> };
like($text, qr/^articles=10$/m, 'status contains article count');
like($text, qr/^accepted=8$/m, 'status contains accepted count');

# Reaching policy_max_peer_counters or policy_max_hierarchy_counters must only
# stop new keys from being added; existing keys must keep incrementing.
{
    %policy_peer_count = ();
    %policy_hierarchy_count = ();
    $config{metrics_by_peer} = 1;
    $config{metrics_by_hierarchy} = 1;
    $config{policy_max_peer_counters} = 2;
    $config{policy_max_hierarchy_counters} = 2;

    policy_count('accepted', 'peer1.example', 'comp.misc');
    policy_count('accepted', 'peer2.example', 'alt.misc');
    policy_count('accepted', 'peer1.example', 'comp.lang.perl');
    policy_count('accepted', 'peer3.example', 'misc.test');

    is($policy_peer_count{'peer1.example'}, 2,
        'existing peer counter still increments at policy_max_peer_counters cap');
    ok(!exists $policy_peer_count{'peer3.example'},
        'new peer is not added once policy_max_peer_counters cap is reached');
    is(scalar(keys %policy_peer_count), 2,
        'peer counter table stays bounded at policy_max_peer_counters');

    is($policy_hierarchy_count{'comp'}, 2,
        'existing hierarchy counter still increments at policy_max_hierarchy_counters cap');
    ok(!exists $policy_hierarchy_count{'misc'},
        'new hierarchy is not added once policy_max_hierarchy_counters cap is reached');
    is(scalar(keys %policy_hierarchy_count), 2,
        'hierarchy counter table stays bounded at policy_max_hierarchy_counters');
}

{
    local $config_dir = $dir;
    my $write = sub {
        my ($name, $value) = @_;
        open my $out, '>', "$dir/$name" or die $!;
        print {$out} "$value\n";
        close $out or die $!;
    };
    $write->('cleanfeed.local', '$config_local{maxgroups} = 7;');
    $write->('bad_subject', 'example');
    get_config();
    read_hashes();
    my $first = $main::Config_Fingerprint;
    like($first, qr/^sha256:[0-9a-f]{64}$/, 'fingerprint is available');
    rename "$dir/bad_subject", "$dir/bad_body" or die $!;
    read_hashes();
    my $second = $main::Config_Fingerprint;
    isnt($second, $first, 'identical bytes in a different list change the fingerprint');
    $write->('cleanfeed.local', '$config_local{maxgroups} = 8;');
    read_hashes();
    is($config{maxgroups}, 7, 'list refresh leaves local settings alone');
    is($main::Config_Fingerprint, $second, 'list refresh ignores pending local edit');
    get_config();
    read_hashes();
    my $third = $main::Config_Fingerprint;
    is($config{maxgroups}, 8, 'local setting changes on configuration load');
    isnt($third, $second, 'local edit appears on configuration load');
    $write->('bad_body', '[');
    read_hashes();
    is($main::Config_Fingerprint, $third, 'invalid replacement keeps previous digest');
    unlink "$dir/bad_body" or die $!;
    read_hashes();
    isnt($main::Config_Fingerprint, $third, 'removing the list clears its digest');
    my $without_hosts = $main::Config_Fingerprint;
    $write->('bad_hosts', 'news.example.invalid');
    read_hashes();
    isnt($main::Config_Fingerprint, $without_hosts, 'token lists contribute to fingerprint');
    $write->('cleanfeed.local', '$config_local{config_fingerprint_enabled} = 0;');
    get_config();
    read_hashes();
    is($main::Config_Fingerprint, '', 'disabling fingerprint clears the old value');
}

# Counters and snapshots from filter_art(): peer and hierarchy tables count
# each article once, metrics_enabled => 0 leaves the tables empty, the CSV
# row follows its own interval, and a snapshot never counts an article whose
# verdict is still open.
{
    get_config();
    my $mdir = tempdir(CLEANUP => 1);
    $config{$_} = '' for qw(statfile html_statfile metrics_status_file
        metrics_csv_file debug_batch_directory emp_dump_file);
    $config{$_} = 0 for qw(malformed_encoding_check binary_byte_profile_enabled
        path_sanity_enabled anomaly_rate_enabled block_late_cancels do_md5
        do_phl do_phn do_phr do_fsl do_scoring_filter timer_info
        metrics_syslog inn_syslog_status policy_log_matches);
    $config{long_line_mode} = 'off';
    $config{policy_enabled} = 1;
    $config{policy_mode} = 'audit';
    $config{policy_default_max_bytes} = 10;
    $config{policy_default_allow_binary} = 1;
    local %Peer_Policies = ();
    local %Hierarchy_Policies = ();
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = $Last_Metrics_CSV = time;

    my $art = sub {
        my ($n) = @_;
        %hdr = (
            From => 'poster@example.invalid',
            Subject => "Metrics check $n",
            Newsgroups => 'comp.misc',
            'Message-ID' => "<metrics-$n\@example.invalid>",
            Path => 'peer.example!not-for-mail',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => "A plain body longer than the size limit.\r\n",
            __LINES__ => 1,
        );
        return filter_art();
    };
    my $reset = sub {
        %policy_rule_count = ();
        %policy_peer_count = ();
        %policy_hierarchy_count = ();
        %status = map { $_ => 0 }
            qw(articles accepted rejected refused audited quarantined);
    };
    my $sum = sub { my $s = 0; $s += $_ for values %{$_[0]}; return $s };
    my $slurp = sub {
        open my $in, '<', $_[0] or return '';
        local $/;
        return scalar <$in>;
    };

    $reset->();
    is($art->(1), '', 'size audit accepts the article');
    is($status{audited}, 1, 'size audit is counted as audited');
    is($policy_rule_count{'policy.size'}, 1, 'audit event is counted by rule');
    is($policy_rule_count{accepted}, 1, 'acceptance is counted by rule');
    is($sum->(\%policy_peer_count), 1,
        'audited accepted article is counted once in the peer table');
    is($sum->(\%policy_hierarchy_count), 1,
        'audited accepted article is counted once in the hierarchy table');

    $reset->();
    $config{metrics_enabled} = 0;
    is($art->(2), '', 'size audit accepts the article with metrics off');
    is($status{audited}, 1, 'audit decision still runs with metrics off');
    is(mode_result('audit', 'structure.body_line', 'Body line too long'), '',
        'audit finding accepts with metrics off');
    is(scalar(keys %policy_rule_count) + scalar(keys %policy_peer_count)
        + scalar(keys %policy_hierarchy_count), 0,
        'metrics off leaves the rule, peer and hierarchy tables empty');
    $config{metrics_enabled} = 1;

    # CSV due, statistics not due: one row, no HTML regeneration.
    my $csv = "$mdir/metrics.csv";
    my $html = "$mdir/stats.html";
    $config{metrics_csv_file} = $csv;
    $config{html_statfile} = $html;
    $config{metrics_csv_interval} = 300;
    $config{stats_interval} = 3600;
    $Last_Stats = time;
    $Last_Metrics_CSV = time - 301;
    $reset->();
    $art->(3);
    my @rows = split /\n/, $slurp->($csv);
    is(scalar(@rows), 2, 'due CSV row is written during traffic between statistics runs');
    ok(!-e $html, 'the CSV row does not regenerate the HTML statistics');
    $art->(4);
    @rows = split /\n/, $slurp->($csv);
    is(scalar(@rows), 2, 'no second CSV row before metrics_csv_interval');
    $config{metrics_csv_file} = '';
    $config{html_statfile} = '';

    my $status_file = "$mdir/status";
    $config{metrics_status_file} = $status_file;
    my $snapshot = sub {
        my %v = $slurp->($status_file) =~ /^(articles|accepted|rejected)=(\d+)$/mg;
        return \%v;
    };

    # The forced snapshot after (re)load, on the first article.
    $reset->();
    $Runtime_Banner_Logged = 0;
    $Last_Stats = time;
    is($art->(5), '', 'first article after load is accepted');
    my $s = $snapshot->();
    ok(defined $s->{articles}, 'first article after load writes a snapshot');
    is($s->{articles}, ($s->{accepted} || 0) + ($s->{rejected} || 0),
        'load snapshot counts no article without its verdict');

    # The periodic snapshot on a rejected article.
    $config{policy_mode} = 'reject';
    $reset->();
    unlink $status_file;
    like($art->(6), qr/^\[CF-POLICY-SIZE\]/, 'size policy rejects in reject mode');
    ok(!-e $status_file, 'no snapshot before stats_interval');
    $Last_Stats = time - 3601;
    like($art->(7), qr/^\[CF-POLICY-SIZE\]/, 'second article is rejected too');
    $s = $snapshot->();
    is($s->{articles}, 1, 'periodic snapshot holds the article with a verdict');
    is($s->{articles}, ($s->{accepted} || 0) + ($s->{rejected} || 0),
        'periodic snapshot counts no article without its verdict');
}

# A reload drops policy tables and local hooks the new cleanfeed.local no
# longer defines.  A replacement that fails to load keeps the previous ones.
{
    no strict 'refs';
    my $dir = tempdir(CLEANUP => 1);
    local $config_dir = $dir;
    my $load = sub {
        open my $out, '>', "$dir/cleanfeed.local" or die $!;
        print {$out} $_[0];
        close $out or die $!;
        get_config();
    };
    my $hook = sub { defined &{"main::$_[0]"} ? &{"main::$_[0]"}() : 'undefined' };
    $load->(<<'EOF');
%Peer_Policies = ('^old-peer\.example$' => { mode => 'reject' });
sub local_config { $Hierarchy_Policies{'^old\.'} = { mode => 'reject' }; }
sub local_filter_first { return 'old first hook'; }
sub local_filter_reject { return 'old reject hook'; }
1;
EOF
    ok(exists $Peer_Policies{'^old-peer\.example$'}, 'peer policy loaded');
    ok(exists $Hierarchy_Policies{'^old\.'}, 'hierarchy policy loaded by local_config');
    is($hook->('local_filter_first'), 'old first hook', 'first hook loaded');
    # A call site compiled while the hook exists, as after an INN filter reload.
    my $call_site = eval 'sub { defined &local_filter_first ? local_filter_first() : "none" }'
        or die $@;

    $load->("%Peer_Policies = (;\n");
    is($main::Local_Conf_Err, 1, 'broken replacement fails to load');
    ok(exists $Peer_Policies{'^old-peer\.example$'}, 'failed load keeps the peer policy');
    ok(exists $Hierarchy_Policies{'^old\.'}, 'failed load keeps the hierarchy policy');
    is($hook->('local_filter_first'), 'old first hook', 'failed load keeps the first hook');
    is($hook->('local_filter_reject'), 'old reject hook', 'failed load keeps the reject hook');
    is($call_site->(), 'old first hook', 'failed load keeps the hook for compiled call sites');

    $load->("\$config_local{maxgroups} = 9;\n1;\n");
    is($main::Local_Conf_Err, 0, 'replacement without policies or hooks loads');
    is($config{maxgroups}, 9, 'replacement setting applied');
    is(scalar(keys %Peer_Policies), 0, 'reload drops the removed peer policy');
    is(scalar(keys %Hierarchy_Policies), 0, 'reload drops the removed hierarchy policy');
    for my $name (qw(local_config local_filter_first local_filter_reject)) {
        is($hook->($name), 'undefined', "reload drops the removed $name");
    }
    is($call_site->(), 'none', 'compiled call sites no longer see the removed hook');
}

done_testing();
