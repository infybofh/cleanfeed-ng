#!/usr/bin/perl
use strict; use warnings; use Test::More; use FindBin; use File::Temp qw(tempdir);
BEGIN { $ENV{CLEANFEED_CONFIG_DIR}=''; package INN; sub syslog{1} sub newsgroup{''} sub addhist{1} sub cancel{1} sub filesfor{''} sub head{''} }
package main;
our (%hdr,%state,%config,@groups,%status,$now,$Start_Time,%timer,%Bad_File_Mtime,$Last_Bad_Mtime_Check,$Config_Fingerprint,%Peer_Policies,%Hierarchy_Policies,%gr,%Group_Class_Cache,$Group_Class_Cache_Size,$Trusted_From_RE,$Bad_Body,$Bad_Body_RE,$MD5history,$Runtime_Banner_Logged,$Last_Trim,$Last_Stats,%policy_rule_count,$Suphistory,$score,$Bad_URL,$Bad_URL_RE,$Bad_URL_Central,$Bad_URL_Central_RE,$HTTP,%Bad_Hosts);
do "$FindBin::Bin/../cleanfeed" or die "$@ $!";

is(reject_code('binary.yenc'),'CF-BINARY-YENC','stable yEnc code');
is(reject_code('policy.size'),'CF-POLICY-SIZE','stable policy size code');
is(reject_code('yenc.metadata.part_size'),'CF-YENC-PART-SIZE','stable multipart yEnc size code');
is(reject_code('path.hop_count'),'CF-PATH-HOP-COUNT','stable path hop code');
ok(!external_regex_safe('(a+)+$','x'),'nested quantifier rejected');
ok(!external_regex_safe('(?{ die })','x'),'executable regex rejected');
ok(external_regex_safe('^safe-[0-9]+$','x'),'normal regex accepted');

%hdr=(__BODY__=>"x\n",Path=>'a!b!c','Content-Type'=>'multipart/mixed');
$config{malformed_encoding_check}=1;
my @f=encoding_findings();
is($f[0][0],'mime.multipart.boundary_missing','missing MIME boundary has granular rule');
$hdr{'Content-Type'}='text/plain'; delete @state{qw(binary_scan_body yenc_markers)}; $hdr{__BODY__}="=ybegin line=128 size=100 name=x.bin\nabc\n";
@f=encoding_findings();
is($f[0][0],'yenc.structure.missing_end','missing yend has granular rule');

# The multipart boundary is the real top-level parameter, not a decoy.
for my $case (['multipart/mixed; x-boundary="real"', 'mime.multipart.boundary_missing', 'x-boundary is not a boundary'],
              ['multipart/mixed; x-boundary="zzz"; boundary="real"', '', 'x-boundary decoy before the boundary'],
              ['multipart/mixed; boundary="re\al"', '', 'quoted boundary with a quoted-pair'],
              ['multipart/mixed; boundary="gone"', 'mime.multipart.boundary_not_found', 'boundary absent from the body'],
              ['multipart/mixed; boundary="zzz"; boundary="real"', '', 'boundary given twice is not trusted'],
              # innd strips only one space after the colon.
              ['  multipart/mixed; boundary="gone"', 'mime.multipart.boundary_not_found', 'leading whitespace before the type'],
              [' multipart/mixed', 'mime.multipart.boundary_missing', 'leading whitespace, no boundary']) {
    delete @state{qw(binary_scan_body yenc_markers)};
    local $hdr{'Content-Type'} = $case->[0];
    local $hdr{__BODY__} = "--real\nContent-Type: text/plain\n\nhi\n--real--\n";
    my $got = join ',', grep { /^mime\.multipart\./ } map { $_->[0] } encoding_findings();
    is($got, $case->[1], "multipart boundary: $case->[2]");
}
delete @state{qw(binary_scan_body yenc_markers)};

# In multipart yEnc, =ybegin size is the complete file and =yend size is this part.
$hdr{__BODY__}="=ybegin part=2 total=20 line=128 size=488636416 name=x.bin\n=ypart begin=250001 end=500000\nabc\n=yend size=250000 part=2 pcrc32=12345678\n";
@f=encoding_findings();
is(scalar(@f),0,'valid multipart total/part size difference is not anomalous');
delete @state{qw(binary_scan_body yenc_markers)};
$hdr{__BODY__}="=ybegin part=2 total=20 line=128 size=488636416 name=x.bin\n=ypart begin=250001 end=500000\nabc\n=yend size=200000 part=2 pcrc32=12345678\n";
@f=encoding_findings();
is($f[0][0],'yenc.metadata.part_size','multipart part size checked against ypart range');
delete @state{qw(binary_scan_body yenc_markers)};
$hdr{__BODY__}="=ybegin line=128 size=250000 name=x.bin\nabc\n=yend size=250000 crc32=12345678\n";
@f=encoding_findings();
is(scalar(@f),0,'valid single-part sizes accepted');

# Part numbers start at 1; total= is optional, so part=0 is invalid without it.
for my $case (['part=0 total=2', 1, 'part=0 with a total'],
              ['part=0', 1, 'part=0 without a total'],
              ['part=1', 0, 'part=1 without a total']) {
    delete @state{qw(binary_scan_body yenc_markers)};
    local $hdr{__BODY__} = "=ybegin $case->[0] line=128 size=3 name=x.bin\n"
        . "=ypart begin=1 end=3\nabc\n=yend size=3 pcrc32=12345678\n";
    my $invalid = grep { $_->[0] eq 'yenc.structure.invalid_part_number' } encoding_findings();
    is($invalid, $case->[1], "invalid_part_number: $case->[2]");
}
delete @state{qw(binary_scan_body yenc_markers)};

# Short Base64 bodies are payloads too; plain text is not.
for my $case (["VGhhbmtzIQ0K\n", 0, 'short Base64 body'], ["0JRhIQ0K\r\n", 0, 'short Base64 body with CRLF'],
              ["QQ==\n", 0, 'one-byte Base64 body'], ["Thanks, see you!\n", 1, 'plain text under base64']) {
    delete @state{qw(binary_scan_body yenc_markers)};
    local $hdr{'Content-Type'} = 'text/plain';
    local $hdr{'Content-Transfer-Encoding'} = 'base64';
    local $hdr{__BODY__} = $case->[0];
    my $missing = grep { $_->[0] eq 'mime.base64.payload_missing' } encoding_findings();
    is($missing, $case->[1], "payload_missing: $case->[2]");
}
delete @state{qw(binary_scan_body yenc_markers)};

$config{path_sanity_enabled}=1; $config{path_max_hops}=2; $hdr{Path}='a!b!c';
@f=path_sanity_findings();
is($f[0][0],'path.hop_count','excessive path hops have granular rule');
$config{path_max_hops}=100; $config{path_repeat_ceiling}=1; $hdr{Path}='a!b!a';
@f=path_sanity_findings();
is($f[0][0],'path.repeated_token','repeated path token has granular rule');

$config{path_repeat_ceiling}=3;
$hdr{Path}='fontana.bofh.team!news.bofh.team!nnrp.usenet.blueworldhosting.com!!news.usenet.blueworldhosting.com!spool1.usenet.blueworldhosting.com!injection-bsd1!not-for-mail';
@f=path_sanity_findings();
ok(!grep($_->[0] eq 'path.empty_token', @f),
    'RFC diag-match double bang is not an empty Path token');

$hdr{Path}='foo.isp.example!.SEEN.isp.example!foo-news!.MISMATCH.2001:DB8:0:0:8:800:200C:417A!bar.isp.example!!old.site.example!barbaz!!baz.isp.example!.POSTED.dialup123.baz.isp.example!not-for-mail';
@f=path_sanity_findings();
ok(!grep($_->[0] eq 'path.empty_token', @f),
    'RFC 5537 Path example accepts every diag-match');

$config{path_max_hops}=2; $hdr{Path}='a!!b';
@f=path_sanity_findings();
ok(!grep($_->[0] eq 'path.hop_count', @f),
    'diag-match does not inflate Path hop count');

$config{path_max_hops}=100;
for my $bad_path ('!a!b', 'a!b!', 'a!!!b') {
    $hdr{Path}=$bad_path;
    @f=path_sanity_findings();
    ok(grep($_->[0] eq 'path.empty_token', @f),
        "malformed Path $bad_path still reports an empty token");
}

$config{binary_byte_profile_enabled}=1; $config{binary_ratio_min_bytes}=10; $config{binary_ratio_scan_bytes}=100;
$config{binary_nonprintable_ratio_percent}=10; $config{binary_byte_profile_scope}='all'; $hdr{__BODY__}="\x00"x20 . "a"x20;
@f=byte_profile_findings();
like($f[0][1],qr/nonprintable ratio/,'opaque byte profile detected');

# The recommended policy scope must not flag or reject a legitimate binary
# article when the effective policy explicitly allows binary payloads.
$config{binary_byte_profile_scope}='policy';
$config{policy_default_allow_binary}=1;
%Peer_Policies=(); %Hierarchy_Policies=();
@f=byte_profile_findings();
is(scalar(@f),0,'policy scope skips byte profile when binary is allowed');

# The same opaque body becomes relevant when the effective policy forbids
# binaries.  This proves that reject mode would act only in the intended scope.
$config{policy_default_allow_binary}=0;
@f=byte_profile_findings();
is($f[0][0],'binary.byte_profile','policy scope profiles body when binary is forbidden');

# A hierarchy policy with mode off switches the policy off for its groups,
# also for the byte profile that inherits allow_binary => 0.
{
    local %Hierarchy_Policies=('^alt\.binaries\.' => { mode => 'off' });
    local @groups=('alt.binaries.misc');
    @f=byte_profile_findings();
    is(scalar(@f),0,'policy scope skips byte profile when the hierarchy policy is off');
    $Hierarchy_Policies{'^alt\.binaries\.'}{mode}='reject';
    @f=byte_profile_findings();
    is($f[0][0],'binary.byte_profile','policy scope profiles again once the hierarchy mode is not off');
}

# The threshold compares the exact share: 10.5% is above 10%.
{
    local $config{binary_byte_profile_scope}='all';
    local $config{binary_ratio_scan_bytes}=5000;
    local $config{binary_nonprintable_ratio_percent}=10;
    for my $case ([500, 0], [525, 1], [550, 1]) {
        my ($bad, $want) = @$case;
        local $hdr{__BODY__} = ("\x00" x $bad) . ('a' x (5000 - $bad));
        @f=byte_profile_findings();
        is(scalar(@f), $want, "$bad of 5000 control bytes against a 10% threshold");
    }
}

# Historical EMP reasons must remain precisely classified even when an old
# local hook still uses the text classifier instead of an explicit rule.
is(policy_reason_key('EMP (md5)'),'emp.md5','legacy MD5 reason is not other');
is(policy_reason_key('EMP (phl)'),'emp.phl','legacy PHL reason is not other');
is(policy_reason_key('EMP (phn)'),'emp.phn','legacy PHN reason is not other');
is(policy_reason_key('EMP (phr)'),'emp.phr','legacy PHR reason is not other');
is(policy_reason_key('EMP (fsl)'),'emp.fsl','legacy FSL reason is not other');

# Representative historical reasons must have stable categories.  These tests
# protect against future reordering that would collapse precise findings into
# rule=other or an unrelated broad category.
my %historical_reason_rules = (
    'Bot signature'              => 'bot.signature',
    'HTML'                       => 'html.article',
    'Rogue cancel'               => 'cancel.rogue',
    'Invalid Header'             => 'header.invalid',
    'Bad site'                   => 'site.path',
    'Bad Reply-To'               => 'header.reply_to',
    'Bad Sender'                 => 'header.sender',
    'U2 violation'               => 'distribution.invalid',
    'Topic Filter'               => 'crosspost.topic',
    'Too many newsgroups'        => 'crosspost',
    'Scoring filter'             => 'scoring',
    'Bad control message'        => 'control.invalid',
);
for my $reason (sort keys %historical_reason_rules) {
    is(policy_reason_key($reason), $historical_reason_rules{$reason},
        "historical reason '$reason' has a stable rule");
}

$config{top_offenders_enabled}=1; $config{top_offenders_max_keys}=10; $config{top_offenders_limit}=3;
$state{peer}='peer.example'; $state{posting_host}='host.example'; @groups=('it.test');
record_top_offender('x'); my @lines; append_top_metrics(\@lines);
like(join("\n",@lines),qr/top_reject_peer_1=peer.example,1/,'top peer metric emitted');


# External body regexes historically matched a lowercase representation.  The
# bounded 2026 scan must preserve that behavior, otherwise a lowercase sample
# rule silently stops matching uppercase or mixed-case spam text.
$config{external_regex_body_bytes}=65536;
$config{nobase64}=0;
%hdr=(__BODY__=>'Buy CIALIS now; cheap Cialis',
     'Content-Type'=>'text/plain; charset=UTF-8',
     'Content-Transfer-Encoding'=>'8bit');
%state=();
like(external_regex_body(), qr/cialis/, 'external regex body is normalized to lowercase');
my $case_rule=qr/(cialis)/i;
like(external_regex_body(), $case_rule, 'bad_body-style rule matches mixed-case body');

# Textual Base64 articles were decoded before administrator bad_body/bad_url
# checks in historical Cleanfeed.  Preserve that security behavior while still
# bounding and caching the decoded prefix.
require MIME::Base64;
my $decoded_text='Visit https://spam.example/path and BUY CIALIS now';
%hdr=(__BODY__=>MIME::Base64::encode_base64($decoded_text),
     'Content-Type'=>'text/plain; charset=UTF-8',
     'Content-Transfer-Encoding'=>'base64');
%state=();
like(external_regex_body(), qr/spam\.example/, 'external regex body decodes text/plain Base64 URLs');
like(external_regex_body(), qr/buy cialis/, 'decoded Base64 text is lowercased for bad_body compatibility');
my $cached=external_regex_body();
is($cached, $state{external_regex_body}, 'normalized external body is cached per article');


# Compare the cached bitmask against the historical per-regex semantics for
# representative group names before testing cache mechanics.
sub historical_group_mask {
    my ($group)=@_;
    local $_=$group;
    my $mask=0;
    $mask |= GC_BINARY()    if $config{bin_allowed} and /$config{bin_allowed}/;
    $mask |= GC_IMAGE()     if $config{image_allowed} and /$config{image_allowed}/;
    $mask |= GC_BAD_BIN()   if $config{bad_bin} and /$config{bad_bin}/;
    $mask |= GC_HTML()      if $config{html_allowed} and /$config{html_allowed}/;
    $mask |= GC_MIME_HTML() if $config{mime_html_allowed} and /$config{mime_html_allowed}/;
    $mask |= GC_POISON()    if $config{poison_groups} and /$config{poison_groups}/;
    $mask |= GC_REPORTS()   if $config{spam_report_groups} and /$config{spam_report_groups}/;
    $mask |= GC_NO_CANCEL() if $config{no_cancel_groups} and /$config{no_cancel_groups}/;
    $mask |= GC_TEST()      if /$config{test_groups}/;
    $mask |= GC_ADULT()     if /$config{adult_groups}/ and not /$config{not_adult_groups}/;
    $mask |= GC_FAQ()       if /$config{faq_groups}/;
    $mask |= GC_RATIO()     if /$config{ratio_exclude}/;
    $mask |= GC_APPROVED()  if /$config{local_approved_groups}/;
    $mask |= GC_SKIP()      if $config{allexclude} and /$config{allexclude}/;
    $mask |= GC_FSLSKIP()   if $config{fsl_exclude} and /$config{fsl_exclude}/;
    $mask |= GC_MD5SKIP()   if $config{md5exclude} and /$config{md5exclude}/;
    $mask |= GC_PHNSKIP()   if $config{phn_exclude} and /$config{phn_exclude}/;
    $mask |= GC_PHLSKIP()   if $config{phl_exclude} and /$config{phl_exclude}/;
    $mask |= GC_SCORESKIP() if $config{score_exclude} and /$config{score_exclude}/;
    $mask |= GC_PHRINC()    if $config{flood_groups} and /$config{flood_groups}/;
    $mask |= GC_LOW_XPOST() if $config{low_xpost_groups} and /$config{low_xpost_groups}/;
    $mask |= GC_MEOW()      if $config{meow_groups} and /$config{meow_groups}/;
    $mask |= GC_TOPIC1()    if $config{topic1_groups} and /$config{topic1_groups}/;
    $mask |= GC_TOPIC2()    if $config{topic2_groups} and /$config{topic2_groups}/;
    $mask |= GC_LOCALHIER() if /^local\./;
    return $mask;
}
for my $group (qw(
    alt.binaries.test
    news.admin.net-abuse.test
    soc.sexual.abuse
    fr.misc.bavardages.dinosaures
    local.example
    misc.jobs
    alt.fan.karl-malden.nose
)) {
    is(classify_group_uncached($group),historical_group_mask($group),
       "cached mask preserves historical classification for $group");
}

# The group cache stores only deterministic regex classifications. Repeated
# groups must hit the cache without growing it; disabling and bounds must remain
# predictable and light.
$config{group_class_cache_enabled}=1;
$config{group_class_cache_entries}=2;
clear_group_class_cache();
my $group_mask=group_classification('alt.binaries.test');
ok($group_mask & GC_BINARY(), 'binary-group classification bit is set');
ok($group_mask & GC_TEST(), 'test-group classification bit is set');
is($Group_Class_Cache_Size,1,'first group classification populates one cache entry');
is(group_classification('alt.binaries.test'),$group_mask,'repeated group returns identical cached mask');
is($Group_Class_Cache_Size,1,'cache hit does not grow the cache');
group_classification('news.admin.net-abuse.test');
is($Group_Class_Cache_Size,2,'second distinct group reaches configured cache bound');
group_classification('local.example');
is($Group_Class_Cache_Size,1,'next miss clears the bounded cache before insertion');
ok(!exists $Group_Class_Cache{'alt.binaries.test'},'full-clear policy removes the previous generation');
ok(group_classification('local.example') & GC_LOCALHIER(),'local hierarchy bit survives cached classification');
clear_group_class_cache();
$config{group_class_cache_enabled}=0;
group_primary_classification('alt.binaries.test');
group_followup_classification('alt.binaries.test');
is($Group_Class_Cache_Size,0,'disabled group cache stores no entries');
$config{group_class_cache_enabled}=1;
$config{group_class_cache_entries}=8192;
clear_group_class_cache();
group_classification('x' x 256);
is($Group_Class_Cache_Size,0,'oversized group name is classified but not cached');

# Bypassing one rule for a trusted source must not short-circuit filter_art()
# and skip non-bypassed checks or accepted-article accounting.
{
    get_config();
    $config{statfile} = '';
    $config{html_statfile} = '';
    $config{metrics_status_file} = '';
    $config{metrics_csv_file} = '';
    $config{debug_batch_directory} = '';
    $config{policy_enabled} = 0;
    $config{long_line_mode} = 'off';
    $config{malformed_encoding_check} = 0;
    $config{binary_byte_profile_enabled} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{block_late_cancels} = 0;
    $config{do_md5} = 1;
    $config{do_phl} = 0;
    $config{do_phn} = 0;
    $config{do_phr} = 0;
    $config{do_fsl} = 0;
    $config{do_scoring_filter} = 0;
    $config{timer_info} = 0;
    $config{trusted_bypass_scoring} = 1;
    $config{trusted_bypass_content} = 0;

    # Keep the default MD5RateCutoff (5) and send enough copies to cross it.
    is($config{MD5RateCutoff}, 5, 'default MD5RateCutoff is 5');
    local $MD5history = Cleanfeed::RateLimit->new();
    $MD5history->init($config{MD5RateCutoff}, $config{MD5RateCeiling},
        $config{MD5RateBaseInterval});
    local $Trusted_From_RE = qr/\btrusted\@example\.invalid\b/i;
    local $Bad_Body = 'forbidden-payload-token';
    local $Bad_Body_RE = qr/(forbidden-payload-token)/i;
    local %Peer_Policies = ();
    local %Hierarchy_Policies = ();
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $bad_dup_body = "Line one of duplicate body.\r\nLine two has forbidden-payload-token here.\r\nLine three of body.\r\nLine four of body.\r\n";
    for my $n (1 .. $config{MD5RateCutoff}) {
        %hdr = (
            From => 'trusted@example.invalid',
            Subject => 'Trusted bypass check',
            Newsgroups => 'comp.misc',
            'Message-ID' => "<tb-badbody-seed-$n\@example.invalid>",
            Path => 'peer.example!not-for-mail',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => $bad_dup_body,
            __LINES__ => 4,
        );
        like(filter_art(), qr/^\[CF-BAD-BODY\]/,
            "seed copy $n under MD5RateCutoff still hits Bad_Body");
    }

    my $bypass_before = $policy_rule_count{'trusted.bypass'} || 0;
    %hdr = (
        From => 'trusted@example.invalid',
        Subject => 'Trusted bypass check',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<tb-badbody@example.invalid>',
        Path => 'peer.example!not-for-mail',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => $bad_dup_body,
        __LINES__ => 4,
    );
    like(filter_art(), qr/^\[CF-BAD-BODY\]/,
        'trusted EMP md5 bypass over default cutoff still enforces Bad_Body when trusted_bypass_content is 0');
    is(($policy_rule_count{'trusted.bypass'} || 0) - $bypass_before, 1,
        'trusted EMP md5 bypass over default cutoff recorded one bypass');

    my $clean_dup_body = "Line one of clean duplicate body.\r\nLine two of clean duplicate body.\r\nLine three of clean body.\r\nLine four of clean body.\r\n";
    for my $n (1 .. $config{MD5RateCutoff}) {
        %hdr = (
            From => 'trusted@example.invalid',
            Subject => 'Trusted bypass clean check',
            Newsgroups => 'comp.misc',
            'Message-ID' => "<tb-clean-seed-$n\@example.invalid>",
            Path => 'peer.example!not-for-mail',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => $clean_dup_body,
            __LINES__ => 4,
        );
        is(filter_art(), '',
            "clean seed copy $n under MD5RateCutoff is accepted");
    }

    my $accepted_before = $status{accepted} || 0;
    $bypass_before = $policy_rule_count{'trusted.bypass'} || 0;
    %hdr = (
        From => 'trusted@example.invalid',
        Subject => 'Trusted bypass clean check',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<tb-clean@example.invalid>',
        Path => 'peer.example!not-for-mail',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => $clean_dup_body,
        __LINES__ => 4,
    );
    is(filter_art(), '',
        'trusted EMP md5 bypass accepts when no subsequent check rejects');
    is(($policy_rule_count{'trusted.bypass'} || 0) - $bypass_before, 1,
        'clean duplicate crossing default MD5RateCutoff recorded one bypass');
    is($status{accepted}, $accepted_before + 1,
        'trusted EMP md5 bypass still increments accepted counter');

    # Scoring-class bypass: trusted_bypass_scoring=1 (default) with
    # trusted_bypass_content=0 must still continue after a bypassed scoring
    # rejection to run local_filter_last (and enforce a non-bypassed reject),
    # while a clean high-scoring trusted article counts accepted.
    $config{do_md5} = 0;
    $config{do_scoring_filter} = 1;
    $config{block_binaries} = 0;
    $config{block_all_binaries} = 0;

    my %high_score_base = (
        Subject => '!!! FREE OFFER 99999',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<12345@example.invalid>',
        Path => 'peer.example!not-for-mail',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => "High-scoring clean article body.\r\n",
        __LINES__ => 1,
    );
    %hdr = (%high_score_base, From => 'untrusted@example.invalid');
    like(filter_art(), qr/^\[CF-SCORING\]/,
        'untrusted article over scoring threshold is rejected as CF-SCORING');

    {
        no warnings qw(once redefine);
        local *local_filter_last = sub {
            return ('Post-scoring content reject', 'Bad Body', 'body.pattern');
        };
        $bypass_before = $policy_rule_count{'trusted.bypass'} || 0;
        %hdr = (%high_score_base, From => 'trusted@example.invalid');
        like(filter_art(), qr/^\[CF-BAD-BODY\]/,
            'trusted scoring bypass still runs local_filter_last and enforces CF-BAD-BODY');
        is(($policy_rule_count{'trusted.bypass'} || 0) - $bypass_before, 1,
            'scoring rejection was bypassed once before local_filter_last rejected');
    }

    $accepted_before = $status{accepted} || 0;
    $bypass_before = $policy_rule_count{'trusted.bypass'} || 0;
    %hdr = (%high_score_base, From => 'trusted@example.invalid');
    is(filter_art(), '',
        'trusted clean article over scoring threshold is accepted via scoring bypass');
    is(($policy_rule_count{'trusted.bypass'} || 0) - $bypass_before, 1,
        'trusted scoring bypass recorded one bypass');
    is($status{accepted}, $accepted_before + 1,
        'trusted scoring bypass still increments accepted counter');

    # With block_all_binaries=1 and trusted_bypass_binary=1, a trusted
    # misplaced binary must be counted as bypassed once, not twice.
    $config{do_scoring_filter} = 0;
    $config{block_binaries} = 1;
    $config{block_all_binaries} = 1;
    $config{trusted_bypass_binary} = 1;
    $bypass_before = $policy_rule_count{'trusted.bypass'} || 0;
    %hdr = (
        From => 'trusted@example.invalid',
        Subject => 'Trusted misplaced binary',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<tb-misplaced-bin@example.invalid>',
        Path => 'peer.example!not-for-mail',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => "=ybegin line=128 size=4 name=payload.bin\nabcd\n=yend size=4\n",
        __LINES__ => 3,
    );
    is(filter_art(), '',
        'trusted misplaced binary is accepted when trusted_bypass_binary is 1');
    is(($policy_rule_count{'trusted.bypass'} || 0) - $bypass_before, 1,
        'trusted misplaced binary with block_all_binaries=1 increments bypass counter once');

    # The short uuencode check and is_binary() both reject a short uuencoded
    # .exe as binary.uuencode; a trusted bypass of both counts once.
    $config{block_all_binaries} = 0;
    $bypass_before = $policy_rule_count{'trusted.bypass'} || 0;
    my $uu_body = "begin 644 tool.exe\r\n" . (("M" . ("A" x 60) . "\r\n") x 4) . "`\r\nend\r\n";
    %hdr = (
        From => 'trusted@example.invalid',
        Subject => 'Trusted short uuencode',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<tb-short-uuencode@example.invalid>',
        Path => 'peer.example!not-for-mail',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => $uu_body,
        __LINES__ => 7,
    );
    is(filter_art(), '',
        'trusted short uuencoded exe is accepted when trusted_bypass_binary is 1');
    is(($policy_rule_count{'trusted.bypass'} || 0) - $bypass_before, 1,
        'short uuencode check and is_binary() bypass of binary.uuencode counts once');

    # apply_policy_engine() in reject mode must evaluate subsequent
    # matches when an earlier match is bypassed for a trusted source.
    $config{block_binaries} = 0;
    $config{block_all_binaries} = 0;
    $config{policy_enabled} = 1;
    $config{policy_mode} = 'reject';
    $config{policy_default_max_bytes} = 10;
    $config{policy_default_allow_binary} = 0;
    $config{trusted_bypass_size} = 1;
    $config{trusted_bypass_binary} = 0;
    $bypass_before = $policy_rule_count{'trusted.bypass'} || 0;
    %hdr = (
        From => 'trusted@example.invalid',
        Subject => 'Trusted oversize binary policy check',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<tb-policy-size-bin@example.invalid>',
        Path => 'peer.example!not-for-mail',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => "=ybegin line=128 size=4 name=payload.bin\nabcd\n=yend size=4\n",
        __LINES__ => 3,
    );
    like(filter_art(), qr/^\[CF-POLICY-BINARY\]/,
        'trusted oversize binary with bypassed policy.size still rejects with CF-POLICY-BINARY');
    is(($policy_rule_count{'trusted.bypass'} || 0) - $bypass_before, 1,
        'skipped policy.size match recorded one bypass before policy.binary rejected');

    $config{trusted_bypass_binary} = 1;
    $hdr{'Message-ID'} = '<tb-policy-both-bypassed@example.invalid>';
    $accepted_before = $status{accepted} || 0;
    $bypass_before = $policy_rule_count{'trusted.bypass'} || 0;
    is(filter_art(), '',
        'trusted oversize binary is accepted when both policy.size and policy.binary are bypassed');
    is(($policy_rule_count{'trusted.bypass'} || 0) - $bypass_before, 2,
        'bypassing both policy.size and policy.binary recorded two bypasses');
    is($status{accepted}, $accepted_before + 1,
        'bypassing all policy matches still increments accepted counter');
}

# Excessive Supersedes must preserve IPv4/IPv6 digits and colons so distinct
# IPv4 hosts do not share one "..." bucket and digit-only IPv6 hosts are counted.
{
    get_config();
    $config{statfile} = '';
    $config{html_statfile} = '';
    $config{metrics_status_file} = '';
    $config{metrics_csv_file} = '';
    $config{debug_batch_directory} = '';
    $config{policy_enabled} = 0;
    $config{long_line_mode} = 'off';
    $config{malformed_encoding_check} = 0;
    $config{binary_byte_profile_enabled} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{block_late_cancels} = 0;
    $config{do_md5} = 0;
    $config{do_phl} = 0;
    $config{do_phn} = 0;
    $config{do_phr} = 0;
    $config{do_fsl} = 0;
    $config{do_scoring_filter} = 0;
    $config{timer_info} = 0;
    $config{do_supersedes_filter} = 1;
    $config{supersedes_mode} = 'reject';
    $config{supersedes_window} = 900;
    $config{supersedes_ceiling} = 20;
    $config{supersedes_max_unmoderated} = 2;
    $config{supersedes_max_unknown_active} = 2;

    local $Suphistory = Cleanfeed::RateLimit->new();
    $Suphistory->init(0, $config{supersedes_ceiling}, $config{supersedes_window});
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $send_supersedes = sub {
        my ($host, $n) = @_;
        %hdr = (
            From => 'poster@example.invalid',
            Subject => "Supersedes check $n",
            Newsgroups => 'comp.misc',
            'Message-ID' => "<sup-$n\@example.invalid>",
            Supersedes => '<old@example.invalid>',
            Path => 'peer.example!not-for-mail',
            'NNTP-Posting-Host' => $host,
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => "Replacement body $n\r\n",
            __LINES__ => 1,
        );
        return filter_art();
    };

    is($send_supersedes->('192.0.2.10', 1), '', 'first IPv4 host supersedes #1 accepted');
    is($send_supersedes->('192.0.2.10', 2), '', 'first IPv4 host supersedes #2 accepted');
    is($send_supersedes->('192.0.2.11', 3), '', 'second IPv4 host supersedes #1 does not share counter with first host');
    is($send_supersedes->('192.0.2.11', 4), '', 'second IPv4 host supersedes #2 accepted below limit');
    like($send_supersedes->('192.0.2.10', 5), qr/^\[CF-SUPERSEDES\]/,
        'first IPv4 host exceeding limit is rejected');

    is($send_supersedes->('2001:470:1:2::3', 6), '', 'digit-only IPv6 host supersedes #1 accepted');
    is($send_supersedes->('2001:470:1:2::3', 7), '', 'digit-only IPv6 host supersedes #2 accepted');
    like($send_supersedes->('2001:470:1:2::3', 8), qr/^\[CF-SUPERSEDES\]/,
        'digit-only IPv6 host is counted and rejected above limit');
    is($Suphistory->value('2001:470:1:2::3'), 3,
        'digit-only IPv6 host keeps its full key in Supersedes history');

    is($send_supersedes->('dsl-12-34.pool.example.invalid', 9), '',
        'first numbered pool hostname supersedes #1 accepted');
    is($send_supersedes->('dsl-12-35.pool.example.invalid', 10), '',
        'second numbered pool hostname supersedes #2 shares pool counter');
    like($send_supersedes->('dsl-12-34.pool.example.invalid', 11), qr/^\[CF-SUPERSEDES\]/,
        'third supersedes alternating numbered pool hostnames exceeds max 2');
    is($Suphistory->value('dsl.pool.example.invalid'), 3,
        'numbered pool hostnames aggregate onto one stripped pool key');
}

# Missing '|' separators in $drugs and $one_point_words previously glued
# nizoral+sildenafil and torture+suduc(?:e|tress); each word must score alone.
{
    get_config();
    $config{statfile} = '';
    $config{html_statfile} = '';
    $config{metrics_status_file} = '';
    $config{metrics_csv_file} = '';
    $config{debug_batch_directory} = '';
    $config{policy_enabled} = 0;
    $config{long_line_mode} = 'off';
    $config{malformed_encoding_check} = 0;
    $config{binary_byte_profile_enabled} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{block_late_cancels} = 0;
    $config{do_md5} = 0;
    $config{do_phl} = 0;
    $config{do_phn} = 0;
    $config{do_phr} = 0;
    $config{do_fsl} = 0;
    $config{do_scoring_filter} = 1;
    $config{aggressive} = 1;
    $config{timer_info} = 0;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my @cases = (
        ['nizoral',    qr/!!Sub2Pt\(nizoral\)/],
        ['sildenafil', qr/!!Sub2Pt\(sildenafil\)/],
        ['torture',    qr/!Sub1Pt\(torture\)/],
        ['suduce',     qr/!Sub1Pt\(suduce\)/],
    );
    my $n = 0;
    for my $case (@cases) {
        my ($word, $expected) = @$case;
        $n++;
        %hdr = (
            From => 'poster@example.invalid',
            Subject => "Discuss $word here",
            Newsgroups => 'comp.misc',
            'Message-ID' => "<wl-$n\@example.invalid>",
            Path => 'peer.example!not-for-mail',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => "Ordinary body text.\r\n",
            __LINES__ => 1,
        );
        filter_art();
        like($score || '', $expected, "scoring wordlist matches '$word' on its own");
    }
}

# bad_url and bad_url_central must gate on the external_regex_body() window
# (default 64 KiB) rather than the shorter 16 KiB $body preview.
{
    get_config();
    $config{statfile} = '';
    $config{html_statfile} = '';
    $config{metrics_status_file} = '';
    $config{metrics_csv_file} = '';
    $config{debug_batch_directory} = '';
    $config{policy_enabled} = 0;
    $config{long_line_mode} = 'off';
    $config{malformed_encoding_check} = 0;
    $config{binary_byte_profile_enabled} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{block_late_cancels} = 0;
    $config{do_md5} = 0;
    $config{do_phl} = 0;
    $config{do_phn} = 0;
    $config{do_phr} = 0;
    $config{do_fsl} = 0;
    $config{do_scoring_filter} = 1;
    $config{bad_url_score} = 5;
    $config{body_preview_bytes} = 16384;
    $config{external_regex_body_bytes} = 65536;
    $config{timer_info} = 0;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $late_url_body = ("Ordinary discussion text line for padding.\r\n" x 460)
        . "Visit https://spam-late.example/offer today.\r\n";

    {
        local $Bad_URL = 'spam-late\.example';
        local $Bad_URL_RE = qr/(?=spam-late\.example)/i;
        local $Bad_URL_Central = '';
        local $Bad_URL_Central_RE = undef;

        %hdr = (
            From => 'poster@example.invalid',
            Subject => 'Late URL scoring test',
            Newsgroups => 'comp.misc',
            'Message-ID' => '<late-url-1@example.invalid>',
            Path => 'peer.example!not-for-mail',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => $late_url_body,
            __LINES__ => 461,
        );
        filter_art();
        like($score || '', qr/!!!!!bad_url\b/,
            'bad_url score applies when banned URL appears past 16 KiB inside external_regex_body_bytes');
    }

    {
        local $Bad_URL = '';
        local $Bad_URL_RE = undef;
        local $Bad_URL_Central = 'spam-late\.example';
        local $Bad_URL_Central_RE = qr/(?=spam-late\.example)/i;

        %hdr = (
            From => 'poster@example.invalid',
            Subject => 'Late central URL scoring test',
            Newsgroups => 'comp.misc',
            'Message-ID' => '<late-url-2@example.invalid>',
            Path => 'peer.example!not-for-mail',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => $late_url_body,
            __LINES__ => 461,
        );
        filter_art();
        like($score || '', qr/!!!!!bad_url_cen\b/,
            'bad_url_central score applies when banned URL appears past 16 KiB inside external_regex_body_bytes');
    }

    {
        local $Bad_URL = '';
        local $Bad_URL_RE = undef;
        local $Bad_URL_Central = '';
        local $Bad_URL_Central_RE = undef;

        %hdr = (
            From => 'poster@example.invalid',
            Subject => 'No URL list cheap path test',
            Newsgroups => 'comp.misc',
            'Message-ID' => '<late-url-3@example.invalid>',
            Path => 'peer.example!not-for-mail',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => $late_url_body,
            __LINES__ => 461,
        );
        filter_art();
        ok(!exists $state{external_regex_body},
            'external_regex_body() is not built when no external URL/body lists are loaded');
    }
}

# binary_byte_profile_scope => 'text-only' must classify the current article's
# groups instead of reading stale %gr from the previous article.
{
    get_config();
    $config{statfile} = '';
    $config{html_statfile} = '';
    $config{metrics_status_file} = '';
    $config{metrics_csv_file} = '';
    $config{debug_batch_directory} = '';
    $config{policy_enabled} = 0;
    $config{long_line_mode} = 'off';
    $config{malformed_encoding_check} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{block_late_cancels} = 0;
    $config{do_md5} = 0;
    $config{do_phl} = 0;
    $config{do_phn} = 0;
    $config{do_phr} = 0;
    $config{do_fsl} = 0;
    $config{do_scoring_filter} = 0;
    $config{timer_info} = 0;
    $config{binary_byte_profile_enabled} = 1;
    $config{binary_byte_profile_scope} = 'text-only';
    $config{binary_byte_profile_mode} = 'reject';
    $config{binary_ratio_min_bytes} = 10;
    $config{binary_ratio_scan_bytes} = 100;
    $config{binary_nonprintable_ratio_percent} = 10;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $opaque = ("\x00" x 30) . ('a' x 30) . "\r\n";
    my $run_art = sub {
        my ($newsgroups, $payload, $n) = @_;
        %hdr = (
            From => 'poster@example.invalid',
            Subject => "Byte profile test $n",
            Newsgroups => $newsgroups,
            'Message-ID' => "<bp-$n\@example.invalid>",
            Path => 'peer.example!not-for-mail',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => $payload,
            __LINES__ => 1,
        );
        return filter_art();
    };

    is($run_art->('alt.binaries.misc', $opaque, 1), '',
        'text-only byte profile allows binary payload in binary group');
    like($run_art->('comp.misc', $opaque, 2), qr/^\[CF-BINARY-BYTE-PROFILE\]/,
        'text-only byte profile rejects binary payload in text group immediately after binary group');

    is($run_art->('comp.misc', "Ordinary text message.\r\n", 3), '',
        'ordinary text article in text group is accepted');
    is($run_art->('alt.binaries.misc', $opaque, 4), '',
        'text-only byte profile allows binary payload in binary group immediately after text group');

    like($run_art->('alt.binaries.misc,comp.misc', $opaque, 5), qr/^\[CF-BINARY-BYTE-PROFILE\]/,
        'text-only byte profile rejects mixed binary/text crosspost');
    like($run_art->('alt.binaries.misc.d', $opaque, 6), qr/^\[CF-BINARY-BYTE-PROFILE\]/,
        'text-only byte profile rejects bad_bin group');
}

# header_line_exceeds_limit() must ignore INN __*__ pseudo-headers (especially
# __BODY__) so a long body line under max_body_line_bytes never triggers
# structure.header_line.
{
    get_config();
    $config{long_line_mode} = 'reject';
    $config{max_header_line_bytes} = 16384;
    $config{max_body_line_bytes} = 1048576;
    $config{malformed_encoding_check} = 0;
    $config{binary_byte_profile_enabled} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{block_late_cancels} = 0;
    $config{policy_log_matches} = 0;
    $now = time;
    @groups = ('comp.misc');
    %state = (peer => 'peer.example', posting_host => 'host.example');

    %hdr = (
        From => 'poster@example.invalid',
        Subject => 'Short header',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<long-body@example.invalid>',
        Path => 'peer.example!not-for-mail',
        __BODY__ => ('a' x 20480) . "\n",
        __LINES__ => 1,
    );
    ok(!header_line_exceeds_limit(16384),
        '20 KiB body line does not count as an oversized header line');
    is(apply_lightweight_guards(), '',
        '20 KiB body line under max_body_line_bytes is not rejected by structure.header_line');

    $config{max_body_line_bytes} = 10000;
    like(apply_lightweight_guards(), qr/^\[CF-BODY-LINE-LONG\]/,
        'structure.body_line still rejects body lines exceeding max_body_line_bytes');

    $config{max_body_line_bytes} = 1048576;
    $hdr{'X-Long'} = 'b' x 20480;
    ok(header_line_exceeds_limit(16384),
        'real 20 KiB header still triggers header_line_exceeds_limit');
    like(apply_lightweight_guards(), qr/^\[CF-HEADER-LINE-LONG\]/,
        'real 20 KiB header still rejects with CF-HEADER-LINE-LONG');
}

# A literal "0" header value (such as Subject: 0) is falsy in Perl and must not
# be rejected as a missing/empty Malformed article header.
{
    get_config();
    $config{statfile} = '';
    $config{html_statfile} = '';
    $config{metrics_status_file} = '';
    $config{metrics_csv_file} = '';
    $config{debug_batch_directory} = '';
    $config{policy_enabled} = 0;
    $config{long_line_mode} = 'off';
    $config{malformed_encoding_check} = 0;
    $config{binary_byte_profile_enabled} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{block_late_cancels} = 0;
    $config{do_md5} = 0;
    $config{do_phl} = 0;
    $config{do_phn} = 0;
    $config{do_phr} = 0;
    $config{do_fsl} = 0;
    $config{do_scoring_filter} = 1;
    $config{timer_info} = 0;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my %base = (
        From => 'poster@example.invalid',
        Subject => '0',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<subj-zero@example.invalid>',
        Path => 'peer.example!not-for-mail',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => "Ordinary body text.\r\n",
        __LINES__ => 1,
    );

    %hdr = %base;
    is(filter_art(), '', 'Subject: 0 is not rejected as a malformed article');

    %hdr = (%base, From => '0', Subject => 'Normal subject', 'Message-ID' => '<from-zero@example.invalid>');
    is(filter_art(), '', 'From: 0 is not rejected as a malformed article');

    %hdr = (%base, Subject => '', 'Message-ID' => '<subj-empty@example.invalid>');
    like(filter_art(), qr/^\[CF-HEADER-INVALID\]/,
        'empty Subject is still rejected as malformed');

    %hdr = (%base, 'Message-ID' => '<subj-missing@example.invalid>');
    delete $hdr{Subject};
    like(filter_art(), qr/^\[CF-HEADER-INVALID\]/,
        'missing Subject is still rejected as malformed');

    %hdr = (%base, From => '', 'Message-ID' => '<from-empty@example.invalid>');
    like(filter_art(), qr/^\[CF-HEADER-INVALID\]/,
        'empty From is still rejected as malformed');
}

# Bad_Hosts and misplaced/blocked binaries must emit their specific stable
# CF-* reason codes rather than collapsing into CF-BAD-PATH or CF-BINARY-MIME.
{
    get_config();
    $config{statfile} = '';
    $config{html_statfile} = '';
    $config{metrics_status_file} = '';
    $config{metrics_csv_file} = '';
    $config{debug_batch_directory} = '';
    $config{policy_enabled} = 0;
    $config{long_line_mode} = 'off';
    $config{malformed_encoding_check} = 0;
    $config{binary_byte_profile_enabled} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{block_late_cancels} = 0;
    $config{block_binaries} = 1;
    $config{block_all_binaries} = 0;
    $config{max_base64_lines} = 10;
    $config{do_md5} = 0;
    $config{do_phl} = 0;
    $config{do_phn} = 0;
    $config{do_phr} = 0;
    $config{do_fsl} = 0;
    $config{do_scoring_filter} = 0;
    $config{timer_info} = 0;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $make_art = sub {
        my (%a) = @_;
        my $art_body = defined $a{body} ? $a{body} : "Ordinary body.\n";
        %hdr = (
            From => 'poster@example.invalid',
            Subject => 'Reason code check',
            Newsgroups => ($a{groups} || 'comp.misc'),
            'Message-ID' => ($a{mid} || '<rc-check@example.invalid>'),
            Path => 'peer.example!not-for-mail',
            'NNTP-Posting-Host' => ($a{host} || '192.0.2.50'),
            'Content-Type' => (exists $a{ct} ? $a{ct} : 'text/plain; charset=UTF-8'),
            'Content-Transfer-Encoding' => (exists $a{cte} ? $a{cte} : '8bit'),
            __BODY__ => $art_body,
            __LINES__ => ($art_body =~ tr/\n//),
        );
        return filter_art();
    };

    {
        local %Bad_Hosts = ('bad-host.example' => 1);
        like($make_art->(host => 'bad-host.example', mid => '<rc-host@example.invalid>'),
            qr/^\[CF-BAD-HOST\]/,
            'Bad_Hosts reject uses explicit site.host / CF-BAD-HOST code');
    }

    like($make_art->(
            mid => '<rc-yenc@example.invalid>',
            body => "=ybegin line=128 size=4 name=payload.bin\nabcd\n=yend size=4\n",
        ),
        qr/^\[CF-BINARY-YENC\]/,
        'misplaced yEnc article rejects with CF-BINARY-YENC');

    my $uu_line = 'M' . ('A' x 60) . "\n";
    like($make_art->(
            mid => '<rc-uu@example.invalid>',
            body => "begin 644 payload.bin\n" . ($uu_line x 4) . "end\n",
        ),
        qr/^\[CF-BINARY-UUENCODE\]/,
        'misplaced uuencoded article rejects with CF-BINARY-UUENCODE');

    like($make_art->(
            mid => '<rc-b64@example.invalid>',
            ct => '',
            cte => '',
            body => ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx\n" x 15),
        ),
        qr/^\[CF-BINARY-BASE64\]/,
        'misplaced raw Base64 article rejects with CF-BINARY-BASE64');

    like($make_art->(
            mid => '<rc-mime@example.invalid>',
            ct => 'application/zip; name="payload.zip"',
            cte => 'base64',
            body => "QUJDRA==\n",
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'misplaced MIME binary article rejects with CF-BINARY-MIME');

    like($make_art->(
            mid => '<rc-mime-uu@example.invalid>',
            ct => 'application/x-uuencode; name="payload.uu"',
            cte => 'base64',
            body => "QUJDRA==\n",
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'misplaced top-level application/x-uuencode MIME binary rejects with CF-BINARY-MIME');

    like($make_art->(
            mid => '<rc-mime-part-uu@example.invalid>',
            ct => 'multipart/mixed; boundary="m"',
            cte => '',
            body => "--m\nContent-Type: text/plain\n\nText.\n"
                  . "--m\nContent-Type: application/x-uuencode; name=\"payload.uu\"\n"
                  . "Content-Transfer-Encoding: base64\n\nQUJDRA==\n--m--\n",
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'misplaced multipart application/x-uuencode MIME part rejects with CF-BINARY-MIME');

    # image_extensions must match the whole file extension: x.jpgexe is
    # not an image and stays a misplaced binary in an image_allowed group.
    like($make_art->(
            groups => 'rec.photo.pictures',
            mid => '<rc-pic-jpgexe@example.invalid>',
            body => "=ybegin line=128 size=4 name=x.jpgexe\nabcd\n=yend size=4\n",
        ),
        qr/^\[CF-BINARY-YENC\]/,
        'yEnc x.jpgexe in an image_allowed group is a misplaced binary');
    like($make_art->(
            groups => 'rec.photo.pictures',
            mid => '<rc-pic-pngzip@example.invalid>',
            body => "begin 644 archive.pngzip\n" . ($uu_line x 4) . "end\n",
        ),
        qr/^\[CF-BINARY-UUENCODE\]/,
        'uuencoded archive.pngzip in an image_allowed group is a misplaced binary');
    is($make_art->(
            groups => 'rec.photo.pictures',
            mid => '<rc-pic-jpg@example.invalid>',
            body => "=ybegin line=128 size=4 name=x.jpg\nabcd\n=yend size=4\n",
        ),
        '',
        'yEnc x.jpg in an image_allowed group is accepted as an image');
    {
        # image_extensions is not case sensitive; file_extension is lowercase.
        local $config{image_extensions} = 'JPE?G|PNG';
        is($make_art->(
                groups => 'rec.photo.pictures',
                mid => '<rc-pic-jpg-uc@example.invalid>',
                body => "=ybegin line=128 size=4 name=x.jpg\nabcd\n=yend size=4\n",
            ),
            '',
            'uppercase image_extensions still allow x.jpg');
    }

    $config{block_all_binaries} = 1;
    like($make_art->(
            groups => 'alt.binaries.misc',
            mid => '<rc-allbin-yenc@example.invalid>',
            body => "=ybegin line=128 size=4 name=payload.bin\nabcd\n=yend size=4\n",
        ),
        qr/^\[CF-BINARY-YENC\]/,
        'block_all_binaries rejects yEnc payload with CF-BINARY-YENC');
}

# The HTML report and the statfile must not publish posting hosts or IP
# literals from the Supersedes rate limiter.
{
    get_config();
    my $dir = tempdir(CLEANUP => 1);
    $config{html_statfile} = "$dir/cleanfeed.html";
    $config{statfile} = "$dir/cleanfeed.stat";
    $config{$_} = '' for qw(metrics_status_file metrics_csv_file debug_batch_directory emp_dump_file);
    local $main::Suphistory = Cleanfeed::RateLimit->new;
    $main::Suphistory->add('192.0.2.17');
    $main::Suphistory->add('2001:db8::5');
    writestats(1, 0, 1);
    for my $file ('cleanfeed.html', 'cleanfeed.stat') {
        open my $fh, '<', "$dir/$file" or die "$file: $!";
        my $text = do { local $/; <$fh> };
        close $fh;
        unlike($text, qr/192\.0\.2\.17|2001:db8::5/, "$file does not contain Supersedes keys");
    }
}

# Regex list files: one expression per line, spaces and a later # kept.
{
    my $dir = tempdir(CLEANUP => 1);
    open my $fh, '>', "$dir/trusted_from" or die $!;
    print $fh "# comment line\n\n  ^Trusted FAQ Bot\\s*<faq-bot\@example\\.invalid>\$  \n"
        . "^Exclusive campaign 2026 #[0-9]{4,8}\$\n";
    close $fh;
    local $main::config_dir = $dir;
    my $re = '';
    read_regex('trusted_from', \$re);
    is($re, '^Trusted FAQ Bot\s*<faq-bot@example\.invalid>$|^Exclusive campaign 2026 #[0-9]{4,8}$',
        'regex lines are kept whole');
    unlike('Some FAQ poster <x@example.invalid>', qr/(?:$re)/i,
        'a From containing FAQ is not matched by the multi-word rule');
    like('Exclusive campaign 2026 #12345', qr/(?:$re)/i, 'a later # is part of the regex');
}

# A rule may end in a literal \|.  An unescaped | at either end of a line is a
# legacy separator and must not leave an empty alternative behind.
{
    my $dir = tempdir(CLEANUP => 1);
    local $main::config_dir = $dir;
    my $load = sub {
        open my $fh, '>', "$dir/bad_subject" or die $!;
        print $fh $_[0];
        close $fh;
        my $re = '';
        read_regex('bad_subject', \$re);
        return $re;
    };
    my $re = $load->("^Newsletter\\|\n^Promotion\$\n");
    like('Newsletter| weekly', qr/(?:$re)/, 'rule ending in a literal pipe matches');
    like('Promotion', qr/(?:$re)/, 'rule after a literal pipe still matches');
    $re = $load->("foo|\nbar\n");
    unlike('Unrelated subject', qr/(?:$re)/, 'legacy trailing | leaves no empty alternative');
    like('bar', qr/(?:$re)/, 'rule after a legacy trailing | matches');
    $re = $load->("|foo\nbar|\n");
    unlike('Unrelated subject', qr/(?:$re)/, 'leading and last-line | leave no empty alternative');
    $re = $load->("^a\\\\|\n^b\$\n");
    like('a\\', qr/(?:$re)/, 'escaped backslash before a separator |');
    unlike('Unrelated subject', qr/(?:$re)/, 'escaped backslash and | leave no empty alternative');
}

# A list that cannot be read loads empty and is read again at the next mtime
# poll, even when only its permissions were repaired.  Tests run as root on the
# test hosts, where a mode 000 file stays readable: drop the effective uid.
{
    my $dir = tempdir(CLEANUP => 1);
    chmod 0755, $dir or die $!;
    local ($main::Bad_Subject, $main::Bad_Subject_RE, %Bad_Hosts, %Bad_File_Mtime);
    local $main::config_dir = $dir;
    local $config{bad_reload_mode} = 'mtime';
    local $config{bad_reload_interval} = 60;
    my %lists = (bad_subject => "^Unreadable list rule\$\n",
                 bad_hosts => "unreadable.example.invalid\n");
    for my $name (keys %lists) {
        open my $fh, '>', "$dir/$name" or die $!;
        print $fh $lists{$name};
        close $fh;
        chmod 0000, "$dir/$name" or die $!;
    }
    my $mtime = (stat("$dir/bad_subject"))[9];
    {
        local $> = $> == 0 ? 65534 : $>;
        ok(-e "$dir/bad_subject" && !open(my $probe, '<', "$dir/bad_subject"),
            'list exists but cannot be opened');
        read_hashes();
    }
    is($main::Bad_Subject, '', 'unreadable regex list loads empty');
    ok(!$Bad_Hosts{'unreadable.example.invalid'}, 'unreadable token list loads empty');
    chmod 0644, "$dir/$_" or die $! for keys %lists;
    is((stat("$dir/bad_subject"))[9], $mtime, 'repairing permissions keeps the mtime');
    $now = time;
    $Last_Bad_Mtime_Check = $now - 61;
    maybe_reload_bad_files();
    is($main::Bad_Subject, '^Unreadable list rule$', 'repaired regex list loads at the next poll');
    ok($Bad_Hosts{'unreadable.example.invalid'}, 'repaired token list loads at the next poll');
    ok(!bad_files_changed(), 'readable lists are not reloaded again');
    chmod 0000, "$dir/$_" or die $! for keys %lists;
    {
        local $> = $> == 0 ? 65534 : $>;
        read_hashes();
    }
    is($main::Bad_Subject, '^Unreadable list rule$', 'transient open failure keeps live regex list');
    ok(defined $main::Bad_Subject_RE && 'Unreadable list rule' =~ $main::Bad_Subject_RE,
        'compiled regex remains active');
    ok($Bad_Hosts{'unreadable.example.invalid'}, 'transient open failure keeps live hash list');
    ok(bad_files_changed(), 'unreadable live list still retries at the next poll');
    chmod 0644, "$dir/$_" or die $! for keys %lists;
    # A dangling symlink or a directory in place of a list also keeps the
    # live rules; a list that is really gone loads empty.
    for my $case (['dangling symlink', sub { symlink("$dir/missing", $_[0]) or die $! }],
                  ['directory', sub { mkdir $_[0] or die $! }]) {
        my ($what, $make) = @$case;
        for my $name (keys %lists) {
            rename "$dir/$name", "$dir/$name.keep" or die $!;
            $make->("$dir/$name");
        }
        read_hashes();
        is($main::Bad_Subject, '^Unreadable list rule$', "$what keeps live regex list");
        ok($Bad_Hosts{'unreadable.example.invalid'}, "$what keeps live hash list");
        for my $name (keys %lists) {
            -d "$dir/$name" ? rmdir "$dir/$name" : unlink "$dir/$name";
            rename "$dir/$name.keep", "$dir/$name" or die $!;
        }
        read_hashes();
    }
    unlink "$dir/$_" for keys %lists;
    read_hashes();
    is($main::Bad_Subject, '', 'a removed regex list loads empty');
    ok(!$Bad_Hosts{'unreadable.example.invalid'}, 'a removed hash list loads empty');
}

# The injecting host is read from Injection-Info/X-Trace for every TLD.
{
    local %hdr = (Path => 'peer.example.net!news.individual.de!not-for-mail',
        'Injection-Info' => 'news.individual.de; posting-host="192.0.2.1"', 'X-Trace' => '');
    is(injection_source_host(), 'news.individual.de', 'two-letter TLD in Injection-Info');
    $hdr{'Injection-Info'} = "  n1.example.fr;\r\n\tposting-account=\"x\"";
    is(injection_source_host(), 'n1.example.fr', 'leading space and two-letter labels');
    $hdr{'Injection-Info'} = 'news.example.uk';
    is(injection_source_host(), 'news.example.uk', 'Injection-Info with only a host');
    $hdr{'Injection-Info'} = '';
    $hdr{'X-Trace'} = 'news.example.it';
    is(injection_source_host(), 'news.example.it', 'X-Trace with only a host');
}

# badurl.py output must load with the one-regex-per-line reader: a note after
# the expression would become part of it.
SKIP: {
    my ($python) = grep { -x } map { "$_/python3" } split /:/, ($ENV{PATH} // '');
    skip 'python3 not found; badurls_tool output not checked', 4 if not $python;
    my $dir = tempdir(CLEANUP => 1);
    open my $in, '<', "$FindBin::Bin/../badurls_tool/badurl.py" or die $!;
    my $tool = do { local $/; <$in> };
    close $in;
    my %files = (
        'badurl.py' => $tool,
        'config.py' => "dbfile = '$dir/test.db'\nlook_in_headers = False\n"
            . "regex = 'http://(x+)'\nthreshold = 500\nminimum_hits = 5\n"
            . "expire_hours = 672\nfilelist = '$dir/logfile_list'\n"
            . "exclude = '$dir/exclude_list'\ninclude = '$dir/include_list'\n"
            . "hashlength = 1000\nelement_boundary = ''\n"
            . "textfile = '$dir/bad_url_central'\nregex_safe = True\n"
            . "text_header = '# test output'\n",
        logfile_list => '', exclude_list => '',
        include_list => "manual-tool.example\nhttps://full-url.example/offer\n"
            . "www.www-only.example\nhttp://www.\n"
            . "https://query.example/offer?id=1&x=(a)+[b]\n",
    );
    for my $name (keys %files) {
        open my $fh, '>', "$dir/$name" or die "$name: $!";
        print $fh $files{$name};
        close $fh;
    }
    my $ran = 1;
    for my $args (['--insert', 'spam-tool.example'], []) {
        open my $ph, '-|', $python, "$dir/badurl.py", @$args or die $!;
        my $out = do { local $/; <$ph> };
        close $ph;
        if ($?) { $ran = 0; diag("badurl.py @$args: exit $?\n$out"); }
    }
    ok($ran, 'badurl.py inserted a hit and wrote bad_url_central');
    local $main::config_dir = $dir;
    my $re = '';
    read_regex('bad_url_central', \$re);
    # Host rules end where the host ends (review-3 F19); rules with a path
    # stay as written.
    my $e = '(?![\w\-]|\.[\w\-])';
    is($re, "manual\\-tool\\.example$e|full\\-url\\.example/offer|www\\-only\\.example$e|"
        . 'query\.example/offer\?id=1&x=\(a\)\+\[b\]|' . "spam\\-tool\\.example$e",
        'badurl.py writes each expression alone on its line');
    like('see http://spam-tool.example/offer', qr/$HTTP\S*($re)/i,
        'generated bad_url_central matches the counted URL');
    # cleanfeed matches the scheme itself before the listed expression.
    like('see https://full-url.example/offer', qr/$HTTP\S*($re)/i,
        'a full URL in include_list matches that URL');
    like('see www.www-only.example/x', qr/$HTTP\S*($re)/i,
        'a www. entry in include_list matches a bare www. URL');
    like('see https://query.example/offer?id=1&x=(a)+[b]', qr/$HTTP\S*($re)/i,
        'a full URL with regex characters in include_list matches that URL');
}

# The local hook example returns a reason; filter_art() rejects it once.
{
    my $dir = tempdir(CLEANUP => 1);
    open my $in, '<', "$FindBin::Bin/../examples/cleanfeed-local-hooks/cleanfeed.local.example" or die $!;
    my $code = do { local $/; <$in> };
    close $in;
    $code =~ s/^my \$CFNG_LOCAL_AUDIT_ONLY = 1;$/my \$CFNG_LOCAL_AUDIT_ONLY = 0;/m
        or die 'audit switch not found';
    open my $out, '>', "$dir/cleanfeed.local" or die $!;
    print $out $code;
    close $out;

    no warnings qw(once redefine);
    local (*local_filter_first, *local_filter_bot, *local_filter_last,
        *local_filter_reject, *cfng_local_match);
    local $main::config_dir = $dir;
    get_config();
    $config{$_} = '' for qw(statfile html_statfile metrics_status_file
        metrics_csv_file debug_batch_directory);
    $config{$_} = 0 for qw(policy_enabled malformed_encoding_check
        binary_byte_profile_enabled path_sanity_enabled anomaly_rate_enabled
        block_late_cancels do_md5 do_phl do_phn do_phr do_fsl
        do_scoring_filter timer_info);
    $config{long_line_mode} = 'off';
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $before = $status{rejected} || 0;
    %hdr = (
        From => 'poster@example.invalid',
        Subject => 'Local hook example test',
        Newsgroups => 'comp.misc',
        'Message-ID' => '<local-hook-1@example.invalid>',
        Path => 'peer.example!not-for-mail',
        'X-Newsreader' => 'AspNNTP 1.0 (Alan)',
        'Content-Type' => 'text/plain; charset=UTF-8',
        __BODY__ => "Ordinary body text.\r\n",
        __LINES__ => 1,
    );
    like(filter_art() // '', qr/^\[CF-[^\]\s]+\] Historical AspNNTP campaign: Alan\z/,
        'example hook match gives one reject code and the reason once');
    is(($status{rejected} || 0) - $before, 1, 'example hook match counts one reject');
}

# The example local_filter_reject saves each EMP reject in its own bucket.
# reject() passes the short EMP label as the second argument.
{
    my $dir = tempdir(CLEANUP => 1);
    open my $in, '<', "$FindBin::Bin/../examples/cleanfeed-local-hooks/cleanfeed.local.example" or die $!;
    my $code = do { local $/; <$in> };
    close $in;
    open my $out, '>', "$dir/cleanfeed.local" or die $!;
    print $out $code;
    close $out;

    no warnings qw(once redefine);
    local (*local_filter_first, *local_filter_bot, *local_filter_last,
        *local_filter_reject, *cfng_local_match);
    local $main::config_dir = $dir;
    get_config();
    $config{$_} = '' for qw(statfile html_statfile metrics_status_file metrics_csv_file);
    $config{metrics_enabled} = 0;
    $config{debug_batch_directory} = "$dir/batch";
    local %state = (cache_is_binary => 0);
    local %hdr = (Subject => 'EMP bucket test', __BODY__ => "Body.\n", __LINES__ => 1);
    for my $emp (['EMP duplicate detected by MD5 fingerprint', 'md5'],
                 ['EMP posting-host/line-count threshold exceeded', 'phl'],
                 ['EMP posting-identity/newsgroups threshold exceeded', 'phn'],
                 ['EMP posting-host/high-risk-group threshold exceeded', 'phr'],
                 ['EMP From/Subject/Lines threshold exceeded', 'fsl']) {
        my ($verbose, $label) = @$emp;
        like(reject($verbose, "EMP ($label)", "emp.$label") // '', qr/^\[CF-/,
            "EMP ($label) is rejected");
        ok(-s "$dir/batch/reject.emp-$label", "EMP ($label) is saved to reject.emp-$label");
    }
    $config{debug_batch_directory} = '';
}

# saveart() writes mbox articles that badurl.py reads: a blank line must
# separate the headers from the body, or the body is read as headers.
SKIP: {
    my ($python) = grep { -x } map { "$_/python3" } split /:/, ($ENV{PATH} // '');
    skip 'python3 not found; saveart output not scanned', 2 if not $python;
    my $dir = tempdir(CLEANUP => 1);
    local $config{debug_batch_directory} = $dir;
    local $config{debug_batch_size} = 0;
    local %state = (cache_is_binary => 0);
    local $score = 0;
    local %hdr = (
        From => 'poster@example.invalid',
        Subject => 'see http://header-only.example',
        __BODY__ => "Visit http://body-first.example today.\n",
        __LINES__ => 1,
    );
    saveart('cf.saved', 'cropped', 0);
    saveart('cf.saved', 'full', 1);
    my $scan = <<'PY';
import sys, sqlite3
sys.path.insert(0, sys.argv[1])
import badurl as b
b.con = sqlite3.connect(':memory:')
b.cursor = b.con.cursor()
b.CheckTables()
b.config.hashlength, b.config.minimum_hits = 8, 1
b.ScanFiles([sys.argv[2]], '2000-01-01 00:00:00')
for hit, count in b.DB_Read():
    print('HIT %s %d' % (hit, count))
PY
    local $ENV{PYTHONOPTIMIZE} = '';
    open my $run, '-|', $python, '-B', '-c', $scan,
        "$FindBin::Bin/../badurls_tool", "$dir/cf.saved" or die $!;
    my $output = do { local $/; <$run> };
    close $run;
    like($output, qr/^HIT body-first\.example 2$/m,
        'the first body paragraph of both saveart formats is scanned')
        or diag $output;
    unlike($output, qr/header-only/, 'a header URL is not counted as body');
}

# The test-group crosspost checks report CF-CROSSPOST-TEST, and
# trusted_bypass_crosspost still covers them as it did when they were
# reported as the general crosspost rule.
{
    get_config();
    $config{$_} = '' for qw(statfile html_statfile metrics_status_file
                            metrics_csv_file debug_batch_directory);
    $config{policy_enabled} = 0;
    $config{long_line_mode} = 'off';
    $config{malformed_encoding_check} = 0;
    $config{binary_byte_profile_enabled} = 0;
    $config{path_sanity_enabled} = 0;
    $config{anomaly_rate_enabled} = 0;
    $config{timer_info} = 0;
    local %Peer_Policies = ();
    local %Hierarchy_Policies = ();
    local $Trusted_From_RE = qr/\btrusted\@example\.invalid\b/i;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;
    clear_group_class_cache();

    my %test_xpost = (
        From => 'poster@example.invalid',
        Subject => 'test crosspost',
        Path => 'peer.example!not-for-mail',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => "Test crosspost body.\r\n",
        __LINES__ => 1,
    );
    %hdr = (%test_xpost, Newsgroups => 'alt.test,comp.test,misc.test',
        'Message-ID' => '<xpost-test-1@example.invalid>');
    like(filter_art(),
        qr/^\[CF-CROSSPOST-TEST\] Too many test groups in crosspost/,
        'three test groups are CF-CROSSPOST-TEST');
    %hdr = (%test_xpost, Newsgroups => 'alt.test,comp.a,comp.b,comp.c,comp.d',
        'Message-ID' => '<xpost-test-2@example.invalid>');
    like(filter_art(),
        qr/^\[CF-CROSSPOST-TEST\] Excessively crossposted test article/,
        'test group in a five-group crosspost is CF-CROSSPOST-TEST');

    $config{trusted_bypass_crosspost} = 1;
    %hdr = (%test_xpost, From => 'trusted@example.invalid',
        Newsgroups => 'alt.test,comp.test,misc.test',
        'Message-ID' => '<xpost-test-3@example.invalid>');
    is(filter_art(), '',
        'trusted_bypass_crosspost still bypasses the test-group crosspost checks');
}

done_testing();
