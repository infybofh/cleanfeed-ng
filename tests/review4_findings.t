#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
use Time::HiRes ();
use File::Temp qw(tempdir);
use FindBin;

BEGIN {
    $ENV{CLEANFEED_CONFIG_DIR} = '';
    package INN;
    sub syslog { 1 }
    sub newsgroup { '' }
    sub addhist { 1 }
    sub cancel { 1 }
    sub filesfor { '' }
    sub head { '' }
}

package main;
our (%hdr, %state, %config, %Restricted_Groups, @Restricted_List, @groups,
    %Peer_Policies, %Hierarchy_Policies, $Suphistory, $Last_Trim,
    $config_dir, $Local_Conf_Err, $Cleanfeed_Bootstrap_OK, $score);
do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: $@ $!";
die 'bootstrap failed' unless $Cleanfeed_Bootstrap_OK;
$config_dir = tempdir(CLEANUP => 1);
$config{$_} = '' for qw(metrics_csv_file statfile html_statfile metrics_status_file debug_batch_directory);
$config{$_} = 0 for qw(do_phl do_fsl do_scoring_filter do_md5 do_phn timer_info);
$config{phr_exempt} = '^192[.]0[.]2[.]7$';
$config{flood_groups} = '^alt[.]sample$';
$config{PHRRateCutoff} = 2;
$config{supersedes_window} = 60;
setup_stuff();

my $seq = 0;
sub article {
    my ($body, %fields) = @_;
    ++$seq;
    $body //= ('a' x 198) . "\r\n";
    %hdr = (Path => 'peer.example!not-for-mail', Subject => 'An ordinary article',
        From => 'Poster <reader@example.invalid>', 'Message-ID' => "<case-$seq\@example.invalid>",
        Newsgroups => 'comp.misc', 'Content-Type' => 'text/plain',
        __BODY__ => $body, __LINES__ => scalar($body =~ tr/\n//), %fields);
    return filter_art() || '';
}

# filter_art() gets the body in wire format, as innd passes it.
is(article("..\r\n.\r\n"), '', 'stuffed dot line in wire format');
is($state{article_bytes}, 3, 'terminator removed and the dot line unstuffed');
is(article("a\r\n..b\r\n"), '', 'body without the dot line');
is($state{article_bytes}, 8, 'a body that does not end in the dot line is left alone');
my $wire = "..\r\n...end\r\n.\r\n";
article($wire, __LINES__ => 2);
is($state{article_bytes}, length(".\r\n..end\r\n"), 'unstuff each line exactly once');
is($hdr{__BODY__}, $wire, 'caller retains the wire body');
article(".\r\n", __LINES__ => 0);
is($state{article_bytes}, 0, 'empty wire body');
{
    local $config{do_md5} = 1;
    local $config{MD5RateCutoff} = 5;
    setup_stuff();
    for my $topic (qw(画像 音声 入門書 辞書 日本語 勉強会)) {
        is(article("Python $topic\r\n"), '', 'distinct UTF-8 discussion');
    }
    article("Python 画像\r\n") for 1..4;
    like(article("Python 画像\r\n"), qr/CF-EMP-MD5/, 'identical articles still counted');
}
{
    my @mixed = ('Content-Type' => 'multipart/mixed; boundary=b');
    my $plain = "--b\r\nContent-Type: text/plain\r\n\r\nHTTP/1.1 200 OK\r\n";
    is(article($plain . "Content-Type: text/html\r\n\r\nexample\r\n--b--\r\n", @mixed),
        '', 'quoted HTTP Content-Type');
    is(article($plain . "Content-Disposition: attachment; filename=x.html\r\n\r\nx\r\n--b--\r\n", @mixed),
        '', 'quoted HTTP disposition');
    my $html = "--b\r\nContent-Type: text/html\r\n\r\nexample\r\n--b--\r\n";
    like(article($html, @mixed), qr/CF-HTML-MULTIPART/, 'real MIME HTML');
    is(article($html, Newsgroups => 'gmane.test', 'Content-Type' =>
        'multipart/related; type="text/html"; boundary=b'), '', 'related is not native HTML');
    like(article($html, Newsgroups => 'gmane.test', 'Content-Type' => 'text/html'),
        qr/CF-HTML-ARTICLE/, 'native HTML');
    open my $fh, '<', "$FindBin::Bin/e2e/testdata/mime_b64_text_plus_7bit_patch.art" or die $!;
    my $forward = do { local $/; <$fh> };
    my @msg = ('Content-Type' => 'message/rfc822');
    is(article($forward, @msg), '', 'forwarded text and 7bit patch stay separate');
    $forward =~ s{text/x-patch}{application/octet-stream};
    like(article($forward, @msg), qr/CF-BINARY-MIME/, 'forwarded binary still classified');
    for my $name ("filename*=UTF-8''caf%C3%A9.jpg", "filename*=UTF-8''photo%2Ejpg",
            "filename*=UTF-8''file.zip", "filename=x.zip; filename*=UTF-8''photo.jpg",
            "filename=x.jpg; filename*=UTF-8''photo.zip") {
        my $part = "--b\r\nContent-Type: image/jpeg\r\nContent-Disposition: attachment; $name\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n/9j/4AAQ\r\n--b--\r\n";
        my $result = article($part, @mixed, Newsgroups => 'alt.pictures.misc');
        if ($name =~ /zip/) { like($result, qr/CF-BINARY-MIME/, $name) }
        else { is($result, '', $name) }
    }
}
{
    local $hdr{'Injection-Info'} = q{source.example; logging-data="a\"; posting-account=ignored; b";}
        . "\r\n\t" . q{posting-account="real; account"};
    is(injection_info_parameter('posting-account'), 'real; account', 'escaped quotes and folds');
    local $config{do_phn} = 1;
    local $config{PHNRateCutoff} = 1;
    setup_stuff();
    for my $who (10, 11) {
        is(article(undef, 'Injection-Info' => qq{source.example; logging-data="region=1; posting-account=guest; session=id$who"; posting-host="192.0.2.$who"}),
            '', 'quoted metadata cannot join two posting hosts');
        is($state{posting_host}, "192.0.2.$who", 'reads field following quoted semicolons');
    }
}
{
    local $config{do_scoring_filter} = 1;
    is(article("https://example.org/\r\n", 'Followup-To' => 'poster'), '', 'private reply adds no target');
    is($state{fupcnt}, 0, 'zero public destinations');
    is(article("<html>Message</html>\r\n", 'Followup-To' => 'poster', Newsgroups => 'linux.misc',
        'Content-Type' => 'text/html'), '', 'private reply preserves exclusion');
    like(article("https://example.org/\r\n", 'Followup-To' => 'alt.misc'),
        qr/CF-SCORING/, 'public expansion still scored');
    # OnlyURL on a one-line body: a 16 kB URL and a word, in well under a second.
    my $t0 = Time::HiRes::time();
    article('http://' . ('a' x 16000) . " b\r\n");
    cmp_ok(Time::HiRes::time() - $t0, '<', 1, 'a 16 kB URL and a word: under a second');
    unlike($score, qr/OnlyURL/, 'a URL and a word is no OnlyURL');
    article("http://www.example.com/x\r\n");
    like($score, qr/OnlyURL/, 'a body that is only a URL still scores OnlyURL');
    local $config{do_ratio_scoring} = 1;
    for (qw(https HTTPS)) {
        like(article("$_://example.org/\r\n", Subject => 'BUG'), qr/CF-SCORING/, "$_ ratio scoring");
    }
}
{
    local %Hierarchy_Policies = (
        '^example[.]alpha$' => {mode => 'reject', max_bytes => 100},
        '^example[.]zulu$' => {mode => 'reject', max_bytes => 10});
    no warnings 'once';
    local *local_filter_reject = sub { return 0 if $_[0] =~ /limit 100/; return @_ };
    like(article(undef, Newsgroups => 'example.alpha,example.zulu'), qr/limit 10\z/,
        'local hook suppresses only one limit');
}
{
    no warnings 'once';
    local *local_filter_reject = sub { return 0 if $_[0] =~ /^Binary Image: misplaced/; return @_ };
    local $config{block_all_binaries} = 1;
    like(article("=ybegin line=128 size=4 name=photo.jpg\r\nabcd\r\n=yend size=4\r\n"),
        qr/CF-BINARY-YENC/, 'placement suppression leaves global binary rule active');
}
{
    no warnings 'once';
    local *local_flag_localfeed = sub { scalar grep { /^local[.]/ } @groups };
    article(undef, Newsgroups => 'local.one');
    is(article(undef, Approved => 'yes'), '', 'flag hook sees current groups');
}
{
    local %Restricted_Groups = (local => '^local[.]', local_only => '^private[.]');
    local @Restricted_List = keys %Restricted_Groups;
    like(article(undef, Newsgroups => 'private.one,comp.misc'), qr/CF-DISTRIBUTION-HIERARCHY/,
        'restriction labels do not collide with derived flags');
}
{
    $Suphistory->{history}{'192.0.2.9'} = [6, time - 600];
    $Last_Trim = time;
    is(article(undef, 'NNTP-Posting-Host' => '192.0.2.9', Supersedes => '<prior@example.invalid>'),
        '', 'expire quiet histories even before scheduled trim');
    is($Suphistory->value('192.0.2.9'), 1, 'new count after quiet interval');
}
{
    local %Peer_Policies = ('^inj[.]example$' => {mode => 'reject', max_bytes => 10});
    for (qw(POSTED posted)) {
        like(article(undef, Path => "hub.example!inj.example!.$_.192.0.2.7!not-for-mail"),
            qr/CF-POLICY-SIZE/, "peer before $_");
    }
}
for my $path ('inj.example!.POSTED.192.0.2.7', 'inj.example!.POSTED.192.0.2.8',
        'near.example', '!near.example', 'relay.example!far.example') {
    my $result;
    $result = article(undef, Newsgroups => 'alt.sample', Path => "hub.example!$path!not-for-mail") for 1..3;
    if ($path =~ /2\.8|far/) { like($result, qr/CF-EMP-PHR/, "PHR counts $path") }
    else { is($result, '', "PHR exempts $path") }
}
{
    local $config{max_body_line_bytes} = 76;
    local $config{long_line_mode} = 'reject';
    for ("\n", "\r\n") {
        is(article(('a' x 76) . $_), '', 'line exactly at limit');
        like(article(('a' x 77) . $_), qr/CF-BODY-LINE-LONG/, 'line over limit');
    }
    local $config{max_header_line_bytes} = 100;
    is(article("Hello\r\n", 'X-Trace' => 'a' x 91), '', 'header exactly at limit');
    like(article("Hello\r\n", 'X-Trace' => 'a' x 92), qr/CF-HEADER-LINE-LONG/, 'include field name');
}
{
    local $config{malformed_encoding_mode} = 'reject';
    is(article("=ybegin line=128 size=3 name=sample part=2.bin\r\nabc\r\n=yend size=3\r\n",
        Newsgroups => 'alt.binaries.misc'), '', 'yEnc name extends to end of line');
}
{
    is(article("=ybegin line=128 size=4 name=photo.jpg\r\nabcd\r\n=yend size=4\r\n",
            Newsgroups => ' alt.pictures.misc'),
        '', 'leading space in Newsgroups adds no empty group');
    is($groups[0], 'alt.pictures.misc', 'first sorted group is the real destination');
    is(article(undef, Newsgroups => "\r\n bofh.general", Distribution => 'bofh'),
        '', 'folded Newsgroups stays within a restricted hierarchy');
    is(article("<html>Message</html>\r\n", Newsgroups => 'linux.misc',
            'Followup-To' => " \r\n linux.misc", 'Content-Type' => 'text/html'),
        '', 'folded Followup-To preserves allexclude');
    is($state{fupcnt}, 1, 'leading whitespace in Followup-To adds no empty target');
}
{
    our %rate_host;
    local %rate_host = ();
    local $config{anomaly_rate_enabled} = 1;
    local $config{anomaly_host_articles} = 2;
    local $config{anomaly_mode} = 'reject';
    my @host = ('NNTP-Posting-Host' => '198.51.100.77');
    is(article(undef, @host), '', 'anomaly reject: article 1 within limit');
    is(article(undef, @host), '', 'anomaly reject: article 2 at limit');
    like(article(undef, @host), qr/CF-HOST-RATE-ANOMALY/, 'anomaly reject: article 3 over limit');
    like(article(undef, @host), qr/CF-HOST-RATE-ANOMALY/, 'anomaly reject: article 4 still rejected');
}
for my $key (qw(phn_exclude refuse_messageids)) {
    open my $fh, '>', "$config_dir/cleanfeed.local" or die $!;
    print $fh q{sub local_config { %config_local=(refuse_messageids=>q{^<campaign\|}); }},
        "%config_append=($key=>q{^other});\n";
    close $fh or die $!;
    get_config();
    ok(!$Local_Conf_Err, "valid literal pipe with $key append");
    like('other', qr/$config{$key}/, 'appended pattern is active');
    like('<campaign|tag>', qr/$config{refuse_messageids}/, 'literal pipe preserved');
    unlike('<campaignXtag>', qr/$config{refuse_messageids}/, 'pipe is not alternation');
}
# cleanfeed.local keeps its old pragmas: a hook with a symbolic reference
# runs in filter_art() instead of dying (innd would turn filtering off).
{
    open my $fh, '>', "$config_dir/cleanfeed.local" or die $!;
    print $fh q{sub local_filter_last { my $n = 'main::cf_local_symref'; ${$n}++; return ''; }}, "\n";
    close $fh or die $!;
    my $test_settings = sub {
        $config{$_} = '' for qw(metrics_csv_file statfile html_statfile metrics_status_file debug_batch_directory);
        $config{$_} = 0 for qw(do_phl do_fsl do_scoring_filter do_md5 do_phn timer_info);
    };
    get_config();
    $test_settings->();
    ok(!$Local_Conf_Err, 'a cleanfeed.local hook with a symbolic reference loads');
    our $cf_local_symref = 0;
    is(eval { article(); 1 } ? 'ran' : "died: $@", 'ran', 'the hook runs in filter_art()');
    is($cf_local_symref, 1, 'the symbolic reference worked');
    unlink "$config_dir/cleanfeed.local";
    get_config();
    $test_settings->();
}
# innd copies the reject text into its NNTP reply: a reason quoting a
# folded header must stay on one line.
{
    my $rej = reject("Forged approval: mod\@example.invalid,\r\n other\@example.invalid",
        'Forged Approval');
    unlike($rej, qr/[\r\n]/, 'a reason quoting a folded header has no line end');
    like($rej, qr/mod\@example\.invalid, +other\@example\.invalid/, 'the text stays readable');
}
# A reason cut at its limit never ends inside an escape.
for my $ch ('\\', '"') {
    like(policy_quoted_value(('r' x 239) . $ch . 'x', 240), qr/\A"(?:[^"\\]|\\.)*"\z/s,
        "a reason cut after an escaped $ch stays one quoted value");
}
# Whitespace trims run before allexclude on header values innd does not
# limit: a long inner run of spaces must not cost quadratic time.
# get_config() above restored the defaults: switch the EMP checks off again.
$config{$_} = 0 for qw(do_phl do_fsl do_scoring_filter do_md5 do_phn timer_info);
for my $field (['NNTP-Posting-Host' => 'a' . (' ' x 200000) . 'b'],
               [Control => 'cancel' . (' ' x 200000) . '<trim@example.invalid>']) {
    my $t0 = Time::HiRes::time();
    article(undef, @$field);
    cmp_ok(Time::HiRes::time() - $t0, '<', 2, "$field->[0] with 200000 inner spaces: under 2 seconds");
}
# A hook in cleanfeed.local that dies does not end filter_art() (innd would
# turn filtering off): the article is checked without it, and a dying
# reject hook keeps the rejection.
{
    open my $fh, '>', "$config_dir/cleanfeed.local" or die $!;
    print $fh "sub local_flag_localfeed { die qq{flag boom\\n} }\n",
        "sub local_filter_first { die qq{first boom\\n} }\n",
        "sub local_filter_reject { die qq{reject boom\\n} }\n";
    close $fh or die $!;
    get_config();
    $config{$_} = '' for qw(metrics_csv_file statfile html_statfile metrics_status_file debug_batch_directory);
    $config{$_} = 0 for qw(do_phl do_fsl do_scoring_filter do_md5 do_phn timer_info);
    ok(!$Local_Conf_Err, 'a cleanfeed.local with dying hooks loads');
    my $r = eval { article() };
    is($r, '', 'an ordinary article passes although two hooks die') or diag($@);
    $r = eval { article("=ybegin line=128 size=3 name=a.exe\r\nabc\r\n=yend size=3\r\n") };
    like($r // "died: $@", qr/^\[CF-BINARY/, 'a binary in a text group is still rejected when the reject hook dies');
    # A flag hook still runs in scalar context: a match whose capture is
    # empty is true.  A reject hook whose cleanup clears $@ still counts as
    # failed, so the rejection stays.
    open $fh, '>', "$config_dir/cleanfeed.local" or die $!;
    print $fh "sub local_flag_spamsource { return 'peer!myhost' =~ /(?:^|!)myhost(!|\\z)/ }\n",
        "package CF::ClearsError; sub DESTROY { eval { 1 } }\n",
        "package main;\n",
        "sub local_filter_reject { my \$guard = bless {}, 'CF::ClearsError'; die qq{reject boom\\n} }\n",
        "package CF::StringOnly; use overload q{\"\"} => sub { 'object boom' }, fallback => 0;\n",
        "package main;\n",
        "sub local_filter_first { die bless {}, 'CF::StringOnly' }\n";
    close $fh or die $!;
    get_config();
    $config{$_} = '' for qw(metrics_csv_file statfile html_statfile metrics_status_file debug_batch_directory);
    $config{$_} = 0 for qw(do_phl do_fsl do_scoring_filter do_md5 do_phn timer_info);
    $r = eval { article() };
    is($r, '', 'a hook dying with an object that only overloads "" does not end the filter') or diag($@);
    ok($state{spamsource}, 'a flag hook runs in scalar context (an empty capture is still true)');
    $r = eval { article("=ybegin line=128 size=3 name=a.exe\r\nabc\r\n=yend size=3\r\n") };
    like($r // "died: $@", qr/^\[CF-BINARY/, 'a reject hook whose cleanup clears $@ keeps the rejection');
    unlink "$config_dir/cleanfeed.local";
    get_config();
    $config{$_} = '' for qw(metrics_csv_file statfile html_statfile metrics_status_file debug_batch_directory);
    $config{$_} = 0 for qw(do_phl do_fsl do_scoring_filter do_md5 do_phn timer_info);
}
# After the clock steps back, the timers restart from now instead of
# waiting until the clock catches up with their old timestamps.
{
    our ($Last_Stats, $Last_Trim, $Last_Bad_Mtime_Check, $Last_Metrics_CSV);
    our %timer;
    local ($Last_Stats, $Last_Trim, $Last_Bad_Mtime_Check, $Last_Metrics_CSV) =
        (time + 86400) x 4;
    local @timer{qw(time articles)} = (time + 86400, 5000);
    article();
    cmp_ok($_, '<=', time, 'a timestamp from the future is reset')
        for $Last_Stats, $Last_Trim, $Last_Bad_Mtime_Check, $Last_Metrics_CSV, $timer{time};
    cmp_ok($timer{articles}, '<=', 1, 'the interval-rate counters restart with it');
}
# A long quoted parameter costs linear time: Injection-Info logging-data and
# a Content-Type parameter, 900 kB each.
{
    local %hdr = ('Injection-Info' => 'news.example; logging-data="' . ('x' x 900000)
        . '\"q\""; posting-host="h.example"');
    my $t0 = Time::HiRes::time();
    is(injection_info_parameter('posting-host'), 'h.example', 'posting-host after a long quoted value');
    is(length injection_info_parameter('logging-data'), 512, 'a long value is cut to 512 characters as before');
    local $hdr{'Injection-Info'} = 'news.example; logging-data="a\\"q\\"b"; posting-host="h.example"';
    is(injection_info_parameter('logging-data'), 'a"q"b', 'escaped quotes are still unescaped');
    is(injection_info_parameter('posting-host'), 'h.example', 'posting-host after escaped quotes');
    cmp_ok(Time::HiRes::time() - $t0, '<', 1, '900 kB quoted Injection-Info value: under 1 second');
    local $hdr{'Injection-Info'} = 'news.example; "' . ('\\"' x 150000);
    $t0 = Time::HiRes::time();
    is(injection_info_parameter('posting-host'), '', 'no value in an unterminated quote');
    cmp_ok(Time::HiRes::time() - $t0, '<', 1, 'an unterminated quote with 150000 escaped quotes: under 1 second');
    $t0 = Time::HiRes::time();
    my $ct = mime_ct_params('multipart/mixed; x-note="' . ('y' x 900000) . '\\"q"; boundary="b1"');
    my $dt = Time::HiRes::time() - $t0;
    is($ct->{boundary}, 'b1', 'the boundary after a 900 kB quoted Content-Type parameter is read');
    cmp_ok($dt, '<', 0.1, '900 kB quoted Content-Type parameter: under 0.1 seconds (per character: about 0.3)');
}
# Alternating names reuse one compiled pattern each; names stay case-blind.
{
    local %main::Injection_Info_Param_RE;
    local %hdr = ('Injection-Info' => 'news.example; posting-account="a1"; POSTING-HOST="h.example"');
    is(injection_info_parameter($_->[0]), $_->[1], "alternating name $_->[0]")
        for ['Posting-Host', 'h.example'], ['posting-account', 'a1'], ['posting-host', 'h.example'],
            ['posting-account', 'a1'];
    is_deeply([sort keys %main::Injection_Info_Param_RE], [qw(posting-account posting-host)],
        'one cached pattern per parameter name');
}
# The ctlinnd mode stats line labels the EMP numbers as table sizes.
like(filter_stats(), qr/  EMP keys MD5: \d+  PHL: \d+  PHN: \d+  PHR: \d+  FSL: \d+/,
    'stats line: EMP numbers are labelled as keys');
done_testing();
