#!/usr/bin/perl
# Regression tests for the findings of the third Astra review of
# 2026.12.8-gw (F1-F23).  Each block names its finding.
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);
use Config;

BEGIN {
    $ENV{CLEANFEED_CONFIG_DIR} = '';
    package INN;
    sub syslog { push @main::Captured_Syslog, [ @_ ]; return 1 }
    sub newsgroup { return '' }
    sub addhist   { return 1 }
    sub cancel    { return 1 }
    sub filesfor  { return '' }
    sub head      { return '' }
}

package main;
our (@Captured_Syslog, %hdr, %state, %config, %gr, @groups, %status, %timer,
     %Peer_Policies, %Hierarchy_Policies, %Bad_Hosts, %Bad_Hosts_Central,
     %Bad_File_Mtime, %top_peer_reject, %policy_peer_count,
     $MIDhistory, $PHNhistory, $PHRhistory, $MD5history,
     $Runtime_Banner_Logged, $Last_Trim, $Last_Stats, $Last_Bad_Mtime_Check,
     $now, $Cleanfeed_Bootstrap_OK, $config_dir, $Start_Time,
     $url3, $hws, $HTTP, $score);
our $body;

do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: " . ($@ || $!);

my $root = "$FindBin::Bin/..";

sub slurp {
    my ($path) = @_;
    open my $fh, '<', $path or die "$path: $!";
    local $/;
    return scalar <$fh>;
}

sub write_file {
    my ($path, $text) = @_;
    open my $fh, '>', $path or die "$path: $!";
    print $fh $text;
    close $fh or die "$path: $!";
}

# A filter with only the checks a block turns on.
sub quiet_config {
    get_config();
    $config{$_} = '' for qw(statfile html_statfile metrics_status_file
        metrics_csv_file debug_batch_directory);
    $config{$_} = 0 for qw(policy_enabled malformed_encoding_check
        binary_byte_profile_enabled path_sanity_enabled anomaly_rate_enabled
        block_late_cancels do_md5 do_phl do_phn do_phr do_fsl
        do_scoring_filter do_supersedes_filter timer_info bad_rate_reload
        block_html block_mime_html block_html_images block_binaries
        block_all_binaries);
    $config{long_line_mode} = 'off';
    %Peer_Policies = ();
    %Hierarchy_Policies = ();
    clear_group_class_cache();
    $Cleanfeed_Bootstrap_OK = 1;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = $now = time;
    ensure_mid_history();
}

my $serial = 0;
sub article {
    my (%extra) = @_;
    $serial++;
    my %a = (
        __BODY__ => "plain text body\r\n",
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        'Injection-Info' => '',
        'X-Trace' => '',
        'NNTP-Posting-Host' => '',
        Path => 'peer.example!not-for-mail',
        Newsgroups => 'comp.misc',
        'Followup-To' => '',
        'Message-ID' => "<r3-$serial\@example.invalid>",
        From => 'poster@example.invalid',
        Subject => "test $serial",
        %extra,
    );
    $a{__LINES__} = () = $a{__BODY__} =~ /\n/g;
    return %a;
}

sub run_article {
    %hdr = article(@_);
    return filter_art();
}

# F1: a bare web-host prefix is a URL only with a dot and a host label.
{
    my $only_url = qr/^$hws*$url3\S*$hws*\r?$/;
    for my $text ("websocket\r\n", "usernotfound\r\n", "homework\r\n") {
        unlike($text, $only_url, "F1: '$text' alone is no URL");
    }
    for my $text ("www.example.com\r\n", "http://example.com/x\r\n",
                  "web2.example.org\r\n", "members.example.net/~u\r\n") {
        like($text, $only_url, "F1: '$text' alone is still a URL");
    }
}

# F2: the image name counts in any field order of the part header.
{
    my $part = sub {
        my (@fields) = @_;
        %hdr = (Newsgroups => 'rec.photo.pictures',
                'Content-Type' => 'multipart/mixed; boundary=x',
                __BODY__ => "--x\n" . join('', map { "$_\n" } @fields)
                    . "\n/9j/4AAQSkZJRg==\n--x--\n");
        %state = (lines => 4);
        undef $body;
        my $type = is_binary();
        return ($type, $state{file_extension});
    };
    my ($type, $ext) = $part->('Content-Disposition: attachment; filename="photo.jpg"',
        'Content-Type: image/jpeg', 'Content-Transfer-Encoding: base64');
    ok($type, 'F2: the photo is a binary part');
    ok(is_image_extension($ext), 'F2: filename before Content-Type still names an image');
    ($type, $ext) = $part->('Content-Type: image/jpeg', 'Content-ID: <p1@example.invalid>',
        'Content-Disposition: attachment; filename="photo.jpg"', 'Content-Transfer-Encoding: base64');
    ok(is_image_extension($ext), 'F2: Content-ID between the fields does not hide the name');
    ($type, $ext) = $part->('Content-Type: image/jpeg', 'Content-Transfer-Encoding: base64');
    ok(!is_image_extension($ext), 'F2: a nameless image part is still no named image');
    ($type, $ext) = $part->('Content-Disposition: attachment; filename="tool.exe"',
        'Content-Type: application/octet-stream', 'Content-Transfer-Encoding: base64');
    ok(!is_image_extension($ext), 'F2: a program named before Content-Type is no image');
}

# F2 (round 1): the look back over a part header is bounded, so a long run
# of header-like lines costs at most 30 lines per Content-Type.
{
    my $text = "--x\n" . ("X-Filler: a\n" x 100);
    my $back = mime_fields_before($text . "Content-Type: image/x\n", length($text) - 1);
    my $lines = () = $back =~ /\n/g;
    ok($lines <= 30, "F2: at most 30 header lines are read back (got $lines)");
    # The caller passes the position of the line break before Content-Type.
    for my $eol ("\n", "\r\n") {
        my $part = "--x${eol}Content-Disposition: attachment; filename=\"a.jpg\"${eol}Content-Type: image/jpeg$eol";
        my $back = mime_fields_before($part, index($part, "${eol}Content-Type"));
        like($back, qr/filename="a\.jpg"/, 'F2: the field right before Content-Type is read back' . ($eol eq "\n" ? '' : ' (CRLF)'));
        unlike($back, qr/--x/, 'F2: the boundary line is not read back' . ($eol eq "\n" ? '' : ' (CRLF)'));
    }
}

# F3: nested multipart parts keep their own headers.
{
    my $nested = sub {
        my ($inner) = @_;
        %hdr = (Newsgroups => 'comp.misc',
                'Content-Type' => 'multipart/signed; boundary=outer; protocol="application/x-none"',
                __BODY__ => "--outer\nContent-Type: multipart/mixed; boundary=inner\n\n"
                    . $inner . "--inner--\n--outer--\n");
        %state = (lines => 20);
        undef $body;
        return is_binary();
    };
    is($nested->("--inner\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\nSGVsbG8gd29ybGQ=\n"
        . "--inner\nContent-Type: text/x-patch\nContent-Disposition: attachment; filename=\"fix.patch\"\nContent-Transfer-Encoding: 7bit\n\ndiff a b\n"),
        0, 'F3: a Base64 text part and a 7bit patch part are no binary');
    like($nested->("--inner\nContent-Type: text/plain\n\nsee attachment\n"
        . "--inner\nContent-Disposition: attachment; filename=\"x.bin\"\nContent-Transfer-Encoding: base64\n\nQUJDRA==\n"),
        qr/MIME attachment/, 'F3: a nested attachment without Content-Type is still found');
}

# F4: HTML parts are found with or without a space after the colon.
{
    quiet_config();
    $config{block_mime_html} = 1;
    $config{block_html_multipart} = 0;
    my $mp = sub {
        my ($parts) = @_;
        return run_article('Content-Type' => 'multipart/alternative; boundary="b"',
            __BODY__ => $parts . "--b--\r\n");
    };
    like($mp->("--b\r\nContent-Type:text/html\r\n\r\n<p>x</p>\r\n"),
        qr/HTML Multipart without Text\/Plain/, 'F4: compact text/html without text/plain');
    is($mp->("--b\r\nContent-Type:text/plain\r\n\r\nx\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n"),
        '', 'F4: a compact text/plain alternative counts');
    is($mp->("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b\r\nContent-Type: text/htmlx\r\n\r\n<p>x</p>\r\n"),
        '', 'F4: text/htmlx is no text/html');
    like($mp->("--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>x</p>\r\n"),
        qr/HTML Multipart without Text\/Plain/, 'F4: spaced text/html with a parameter');
}

# F5: a suppressed rejection goes on to the next check and is counted.
{
    quiet_config();
    $config{block_html} = 1;
    no warnings qw(redefine once);
    local *main::local_filter_reject = sub {
        my ($verbose, $short) = @_;
        return if ($short // '') eq 'HTML';
        return @_;
    };
    local *main::local_filter_last = sub { return ('Editorial rule', 'Editorial rule') };
    like(run_article('Content-Type' => 'text/html'), qr/Editorial rule/,
        'F5: the last hook still runs after a suppressed HTML rejection');
    undef *main::local_filter_last;
    my %before = %status;
    is(run_article('Content-Type' => 'text/html'), '',
        'F5: a suppressed HTML rejection alone accepts the article');
    is(($status{accepted} - ($before{accepted} || 0)) + ($status{rejected} - ($before{rejected} || 0)),
        $status{articles} - ($before{articles} || 0), 'F5: accepted plus rejected equals articles');
}

# F6: a newgroup applies the group policy to the name, not the arguments.
{
    quiet_config();
    my %ctl = (Approved => 'admin@example.invalid', Newsgroups => 'control.newgrp');
    like(run_article(%ctl, Control => 'newgroup newsmon moderated'),
        qr/Newgroup for poison group newsmon/, 'F6: "moderated" does not hide a poison group');
    like(run_article(%ctl, Control => 'newgroup newsmon'),
        qr/Newgroup for poison group newsmon/, 'F6: the bare name still matches');
    is(run_article(%ctl, Control => 'newgroup newsmonitor.example moderated'), '',
        'F6: a nearby name is not the anchored poison group');
}

# F7: score_exclude can be appended, and a disabled base is no alternative.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/cleanfeed.local", <<'EOF');
sub local_config {
    %config_local = (test_groups => '0');
    %config_append = (
        score_exclude => '|^example\.notices$',
        test_groups => '^example\.tests$',
    );
}
1;
EOF
    local $config_dir = $dir;
    get_config();
    like('example.notices', qr/$config{score_exclude}/, 'F7: appended score_exclude applies');
    like('alt.anonymous.messages', qr/$config{score_exclude}/, 'F7: the shipped score_exclude stays');
    is($config{test_groups}, '^example\.tests$', 'F7: an addition to a disabled 0 replaces it');
}
$config_dir = '';
get_config();

# F8 and F9: PHN and PHR switches.
{
    quiet_config();
    $config{do_phn} = 1;
    $config{PHNRateCutoff} = 1;
    # Not a *.test group: PHN skips test groups.
    $config{flood_groups} = '^misc\.flood\.example$';
    clear_group_class_cache();
    $PHNhistory = Cleanfeed::RateLimit->new();
    $PHNhistory->init(1, 20, 1800);
    my @v = map { run_article(Newsgroups => 'misc.flood.example',
            'Injection-Info' => 'news.example; posting-account="acct-f8"',
            __BODY__ => "distinct body $_\r\n") } 1 .. 2;
    like($v[1], qr/\[CF-EMP-PHN\]/, 'F8: flood_groups does not skip PHN while PHR is off');
    $config{do_phr} = 1;
    $PHRhistory = Cleanfeed::RateLimit->new();
    $PHRhistory->init(50, 80, 3600);
    $PHNhistory = Cleanfeed::RateLimit->new();
    $PHNhistory->init(1, 20, 1800);
    @v = map { run_article(Newsgroups => 'misc.flood.example',
            'Injection-Info' => 'news.example; posting-account="acct-f8"',
            __BODY__ => "distinct body on $_\r\n") } 1 .. 2;
    is($v[1], '', 'F8: with PHR on, flood_groups still hands the group to PHR');

    quiet_config();
    $config{do_phr} = 1;
    $config{phr_aggressive} = 1;
    # The same group as F8: group classes compile flood_groups once (/o).
    $config{flood_groups} = '^misc\.flood\.example$';
    $config{phr_exempt} = '^inj1\.example$';
    clear_group_class_cache();
    $PHRhistory = Cleanfeed::RateLimit->new();
    $PHRhistory->init(2, 80, 3600);
    @v = map { run_article(Newsgroups => 'misc.flood.example',
            Path => 'hub.example!relay.example!inj1.example!not-for-mail',
            __BODY__ => "phr body $_\r\n") } 1 .. 3;
    is_deeply([ map { $_ ne '' ? 1 : 0 } @v ], [ 0, 0, 0 ], 'F9: phr_exempt covers the Path key');
    @v = map { run_article(Newsgroups => 'misc.flood.example',
            Path => 'hub.example!relay.example!inj2.example!not-for-mail',
            __BODY__ => "phr other $_\r\n") } 1 .. 3;
    is_deeply([ map { $_ ne '' ? 1 : 0 } @v ], [ 0, 0, 1 ], 'F9: another Path host still trips PHR');
}

# F11: no match events while match logging is off.
{
    quiet_config();
    $config{policy_log_matches} = 0;
    @Captured_Syslog = ();
    mode_result('audit', 'header.example', 'audited finding');
    is(scalar(grep { $_->[1] =~ /cleanfeed_event/ } @Captured_Syslog), 0,
        'F11: an audit logs no event with policy_log_matches off');
    $config{policy_log_matches} = 1;
    mode_result('audit', 'header.example', 'audited finding');
    is(scalar(grep { $_->[1] =~ /cleanfeed_event/ } @Captured_Syslog), 1,
        'F11: with policy_log_matches on the audit is logged');
}

# F12: MIDmaxlife 0 keeps no rejected Message-IDs.
{
    quiet_config();
    $config{MIDmaxlife} = 0;
    init_mid_history();
    $MIDhistory->add('<f12@example.invalid>');
    ok(!$MIDhistory->check('<f12@example.invalid>'), 'F12: MIDmaxlife 0 keeps nothing');
    $config{MIDmaxlife} = 1;
    init_mid_history();
    $MIDhistory->add('<f12@example.invalid>');
    ok($MIDhistory->check('<f12@example.invalid>'), 'F12: MIDmaxlife 1 keeps the ID');
}

# F14: the article-count reload counts rejected articles too.
{
    quiet_config();
    $config{bad_reload_mode} = 'articles';
    $config{bad_rate_reload} = 2;
    %status = (articles => 2, accepted => 0, rejected => 2);
    @Captured_Syslog = ();
    maybe_reload_bad_files();
    ok((grep { $_->[1] =~ /Reloading external cleanfeed lists/ } @Captured_Syslog),
        'F14: two rejected articles reach the reload count of 2');
}

# F15: a list replaced while the others load is read again later.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/$_", "\n") for bad_file_names();
    utime(time - 600, time - 600, "$dir/$_") for bad_file_names();
    local $config_dir = $dir;
    no warnings 'redefine';
    my $orig = \&load_external_regex;
    local *main::load_external_regex = sub {
        if ($_[0] eq 'bad_body') {
            write_file("$dir/bad_hosts_central", "new.example\n");
            utime(time + 60, time + 60, "$dir/bad_hosts_central");
        }
        return $orig->(@_);
    };
    read_hashes();
    ok(bad_files_changed(), 'F15: the replaced list counts as changed after the load');
}
$config_dir = '';

# F17: a live history ages like the same history restored.
{
    my $h = Cleanfeed::RateLimit->new();
    $h->init(5, 85, 7200);
    $h->{history} = { burst => [ 6, time - 90000 ], fresh => [ 6, time ] };
    $h->trim;
    is($h->add('burst'), 0, 'F17: a fully aged burst does not reject the next hit');
    is($h->add('fresh'), 1, 'F17: a fresh burst still does');
}

# F18: the internals dump leaves the cached body out.
{
    quiet_config();
    my $dir = tempdir(CLEANUP => 1);
    $config{debug_batch_directory} = $dir;
    %hdr = article(__BODY__ => "SECRET-BODY-TEXT\r\n");
    $state{binary_scan_body} = $hdr{__BODY__};
    $state{external_regex_body} = lc $hdr{__BODY__};
    $state{posting_host} = 'reader.example';
    logart('f18', 'internals', 256 | 2);
    my $out = slurp("$dir/f18");
    unlike($out, qr/SECRET-BODY-TEXT/i, 'F18: format 256 without the body bit has no body');
    like($out, qr/state\{posting_host\}: reader\.example/, 'F18: other internals are still written');
}

# F19: the URL samples and the generator end a host where it ends.  They
# start with the host itself: a check in front of every rule made the scan
# of long bodies many times slower (review round 2).
{
    my @sample = map { substr($_, 2) } grep { /^# [a-z(]\S*\\\.\S*\(\?!/ } split /\n/, slurp("$root/samples/bad_url");
    my ($host_rule) = grep { /malware-domain/ } @sample;
    my ($path_rule) = grep { /campaign-4711/ } @sample;
    ok(defined $host_rule && defined $path_rule, 'F19: the samples are found');
    is(scalar(grep { /^\(\?<[=!]|^\(\?:\(\?<[=!]/ } @sample), 0, 'F19: no sample starts with a look-behind');
    my $host = qr/$HTTP\S*($host_rule)/i;
    like("see https://malware-domain.example\r\n", $host, 'F19: the host before CRLF');
    like("see https://x.malware-domain.example/a", $host, 'F19: a subdomain');
    like("see www.Malware-Domain.example/a", $host, 'F19: www. and mixed case');
    unlike("see https://malware-domain.example.org/", $host, 'F19: another domain is no match');
    unlike("see https://malware-domain.examples/", $host, 'F19: a longer label is no match');
    my $path = qr/$HTTP\S*($path_rule)/i;
    like("https://legitimate-host.example/promo/campaign-4711\r\n", $path, 'F19: the path before CRLF');
    like("https://www.legitimate-host.example/promo/campaign-4711?x=1", $path, 'F19: the path with a query');
    unlike("https://legitimate-host.example/promo/campaign-47110", $path, 'F19: a longer path is no match');

    my $py = slurp("$root/badurls_tool/badurl.py");
    my ($host_end) = $py =~ /^HOST_END = r'([^']+)'/m;
    ok(defined $host_end, 'F19: the generator host end is found');
    unlike($py, qr/^HOST_START\b/m, 'F19: the generator writes no start check');
    my $gen = qr/$HTTP\S*(spam\.example$host_end)/i;
    like("https://www.spam.example/x", $gen, 'F19: generated rule matches its host');
    like("https://cdn.spam.example:8080/x", $gen, 'F19: generated rule matches a subdomain');
    like("see https://spam.example\r\n", $gen, 'F19: generated rule matches before CRLF');
    like("see https://spam.example.", $gen, 'F19: generated rule matches before a full stop');
    unlike("https://spam.example.org/x", $gen, 'F19: generated rule skips another domain');
    unlike("https://spam.examples/x", $gen, 'F19: generated rule skips a longer label');
    # Known limit, documented in UPGRADING.md: the end of a longer host.
    like("https://notspam.example/x", $gen, 'F19: the end of a longer host still matches (documented)');
}

# F20: the bad_body sample sentence matches a CRLF line of its own.
{
    my ($rule) = map { substr($_, 2) } grep { /campaign-id-12345/ } split /\n/, slurp("$root/samples/bad_body");
    my $re = qr/($rule)/i;
    like(lc "Hello\r\nLimited  time offer campaign-id-12345\r\nbye\r\n", $re, 'F20: the sentence on a CRLF line');
    unlike(lc "Hello\r\nlimited time offer campaign-id-12345 and more\r\n", $re, 'F20: not inside a longer line');
}

# F21: host deny entries are compared in lower case.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/bad_hosts", "Reader7.Example 2001:DB8::A\n");
    write_file("$dir/bad_hosts_central", "Central.Example\n");
    local $config_dir = $dir;
    read_hashes();
    ok(exists $Bad_Hosts{'reader7.example'}, 'F21: a mixed-case host entry matches the lowercased host');
    ok(exists $Bad_Hosts{'2001:db8::a'}, 'F21: an uppercase IPv6 entry matches');
    ok(exists $Bad_Hosts_Central{'central.example'}, 'F21: the central list too');
}
$config_dir = '';
read_hashes();

# F22: the checker refuses numbered back-references.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/bad_subject", "^(notice)-\\1\$\n");
    write_file("$dir/bad_from", "^(a)\\g{-1}\$\n");
    open my $fh, '-|', $Config{perlpath}, "$root/cleanfeed-admin.pl",
        '--config-dir', $dir, '--check-config' or die $!;
    my $out = do { local $/; <$fh> };
    close $fh;
    is($? >> 8, 1, 'F22: a numbered back-reference fails the check');
    like($out, qr/bad_subject rule .* numbered back-reference/, 'F22: the rule is named');
    unlike($out, qr/bad_from rule .* numbered back-reference/, 'F22: a relative reference is fine');
}

# F23: the shipped html_allowed has literal dots.
{
    get_config();
    unlike('microsoft365.support', qr/$config{html_allowed}/, 'F23: microsoft365 is not microsoft.');
    like('microsoft.public.test', qr/$config{html_allowed}/, 'F23: microsoft. still matches');
}

# F16: a reload writes no snapshot that mixes new totals with old tables, and
# the top tables restart with the counters.  This reloads cleanfeed in the
# same interpreter, so it comes last.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/cleanfeed.local", <<"EOF");
sub local_config {
    %config_local = (metrics_enabled => 1, metrics_status_file => '$dir/metrics.status');
}
1;
EOF
    local $ENV{CLEANFEED_CONFIG_DIR} = $dir;
    $Start_Time = time - 100;
    %policy_peer_count = ('old-peer' => 5);
    %top_peer_reject = ('old-peer' => 5);
    do "$root/cleanfeed" or die "Cannot reload cleanfeed: " . ($@ || $!);
    my $snapshot = -e "$dir/metrics.status" ? slurp("$dir/metrics.status") : '';
    unlike($snapshot, qr/old-peer/, 'F16: the reload writes no stale peer table');
    is(scalar(keys %top_peer_reject), 0, 'F16: the top tables restart at the reload');
}

done_testing();
