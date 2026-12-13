#!/usr/bin/perl
# End-to-end tests: cleanfeed runs inside a real innd in a scratch site, and
# articles are fed over IHAVE on loopback. See README.md.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use Time::HiRes qw(sleep);
use CFE2E;

plan skip_all => 'innd not found: set INN_PREFIX or install stock Debian inn2 (/usr/lib/news/bin/innd)'
    unless CFE2E::inn_bin();

# The whole suite has 10 minutes; a hang ends it and its innd processes.
$SIG{ALRM} = sub { CFE2E::kill_all(); BAIL_OUT('time limit of 10 minutes reached') };
alarm 600;
# Ctrl-C or a kill of the run ends the innd processes too.
$SIG{$_} = sub { CFE2E::kill_all(); BAIL_OUT("caught SIG$_[0]") } for qw(INT TERM HUP);

# Unrelated heuristics and EMP filters are off so that each test isolates its
# rule while the real cleanfeed runs inside innd.
my @quiet = (
    "policy_enabled => 0", "long_line_mode => 'off'", "malformed_encoding_check => 0",
    "binary_byte_profile_enabled => 0", "path_sanity_enabled => 0",
    "anomaly_rate_enabled => 0", "block_late_cancels => 0", "do_md5 => 0", "do_phl => 0",
    "do_phn => 0", "do_phr => 0", "do_fsl => 0", "do_scoring_filter => 0",
);
sub with_config { return [@quiet, @_] }

sub read_metrics {
    my ($s) = @_;
    open my $fh, '<', $s->metrics_status or die "read metrics status " . $s->metrics_status . ": $!\n";
    local $/;
    return scalar <$fh>;
}

# PGP/MIME and S/MIME signed text articles in a text group are accepted, not
# rejected as misplaced binaries.
t_run TestBaselinePGPAndSMIME => sub {
    my $s = new_site(local_config => with_config('block_binaries => 1', 'detect_mime_binaries => 1'));
    for my $name (qw(pgpmime_signed smime_signed)) {
        t_run $name => sub {
            my $id = msg_id();
            $s->assert_accepted($id, load_fixture("$name.art", $id));
        };
    }
    $s->assert_filter_healthy;
};

# A Trusted_From article that bypasses emp.md5 under trusted_bypass_scoring
# still runs Bad_Body with trusted_bypass_content => 0, and a clean bypassed
# article counts as accepted.
t_run TestTrustedBypass => sub {
    my $s = new_site(
        local_config => with_config(
            'do_md5 => 1', 'MD5RateCutoff => 0', 'MD5RateCeiling => 10',
            'MD5RateBaseInterval => 7200', 'trusted_bypass_scoring => 1',
            'trusted_bypass_content => 0', 'metrics_enabled => 1', 'stats_interval => 1',
        ),
        external_files => {
            trusted_from => '\btrusted@example\.invalid\b' . "\n",
            bad_body     => "forbidden-payload-token\n",
        },
    );
    t_run emp_bypass_still_enforces_bad_body => sub {
        my $id = msg_id();
        $s->assert_rejected($id, load_fixture('trusted_emp_badbody.art', $id), 'CF-BAD-BODY');
    };
    t_run emp_bypass_clean_increments_accepted => sub {
        my $id = msg_id();
        $s->assert_accepted($id, load_fixture('trusted_emp_clean.art', $id));
    };
    # Past stats_interval => 1 the sentinel feed in assert_filter_healthy
    # triggers writestats(), which writes accepted=1 before innd stops.
    sleep 2.1;
    $s->assert_filter_healthy;
    my $text = read_metrics($s);
    ok(has_metric_line($text, 'accepted=1'), 'metrics status has accepted=1 after clean trusted bypass')
        or diag($text);
};

# Distinct IPv4 posting hosts do not share a "..." bucket, and digit-only IPv6
# hosts are counted.
t_run TestSupersedesSource => sub {
    my $s = new_site(local_config => with_config(
        'do_supersedes_filter => 1', "supersedes_mode => 'reject'", 'supersedes_window => 900',
        'supersedes_ceiling => 20', 'supersedes_max_unmoderated => 2',
        'supersedes_max_unknown_active => 2',
    ));
    my $sup = sub {
        my ($host, $seq) = @_;
        my $id = msg_id();
        return ($id, build_article($id, 'comp.misc', "Supersedes $host #$seq",
            ['Supersedes: <superseded-target@example.invalid>', "NNTP-Posting-Host: $host"],
            "Replacement text $seq.\r\n"));
    };
    t_run distinct_ipv4_hosts_do_not_collide => sub {
        for my $host ('192.0.2.10', '192.0.2.11', '198.51.100.20') {
            $s->assert_accepted($sup->($host, $_)) for 1 .. 2;
        }
        $s->assert_rejected($sup->('192.0.2.10', 3), 'CF-SUPERSEDES');
    };
    t_run digit_only_ipv6_host_is_counted => sub {
        my $ipv6 = '2001:470:1:2::3';
        $s->assert_accepted($sup->($ipv6, $_)) for 1 .. 2;
        $s->assert_rejected($sup->($ipv6, 3), 'CF-SUPERSEDES');
    };
    $s->assert_filter_healthy;
};

# A 20 KiB header line is rejected; a 20 KiB body line is judged by the body
# limit only.
t_run TestHeaderLineBody => sub {
    t_run header_20k_and_body_20k => sub {
        my $s = new_site(local_config => with_config(
            "long_line_mode => 'reject'", 'max_header_line_bytes => 16384',
            'max_body_line_bytes => 1048576',
        ));
        # Keywords is a standard header that stock inn2 passes in %hdr.
        t_run header_20k_rejected => sub {
            my $id = msg_id();
            $s->assert_rejected($id, build_article($id, 'comp.misc', '20 KiB header line',
                ['Keywords: ' . ('k' x 20480)], "Short body.\r\n"), 'CF-HEADER-LINE-LONG');
        };
        t_run body_20k_accepted => sub {
            my $id = msg_id();
            $s->assert_accepted($id, build_article($id, 'comp.misc', '20 KiB body line', [],
                ('a' x 20480) . "\r\n"));
        };
        $s->assert_filter_healthy;
    };
    t_run body_exceeds_body_limit_rejected => sub {
        my $s = new_site(local_config => with_config(
            "long_line_mode => 'reject'", 'max_header_line_bytes => 16384',
            'max_body_line_bytes => 10000',
        ));
        my $id = msg_id();
        $s->assert_rejected($id, build_article($id, 'comp.misc', '20 KiB body over 10k body limit',
            [], ('b' x 20480) . "\r\n"), 'CF-BODY-LINE-LONG');
        $s->assert_filter_healthy;
    };
};

# With binary_byte_profile_scope => 'text-only' each article is judged on its
# own groups, with no %gr left over from the previous article.
t_run TestByteProfileTextOnly => sub {
    my $s = new_site(local_config => with_config(
        'binary_byte_profile_enabled => 1', "binary_byte_profile_scope => 'text-only'",
        "binary_byte_profile_mode => 'reject'", 'binary_ratio_min_bytes => 10',
        'binary_ratio_scan_bytes => 100', 'binary_nonprintable_ratio_percent => 10',
    ));
    # Control byte 0x01 (not NUL) passes innd's wire parser intact.
    my $opaque = ("\x01" x 30) . ('a' x 30) . "\r\n";
    my $feed = sub {
        my ($groups, $subject, $body, $want) = @_;
        my $id = msg_id();
        my $art = build_article($id, $groups, $subject, [], $body);
        $want ? $s->assert_rejected($id, $art, $want) : $s->assert_accepted($id, $art);
    };
    t_run binary_group_then_text_group => sub {
        $feed->('alt.binaries.misc', 'Binary group opaque', $opaque);
        $feed->('comp.misc', 'Text group opaque after binary', $opaque, 'CF-BINARY-BYTE-PROFILE');
    };
    t_run text_group_then_binary_group => sub {
        $feed->('comp.misc', 'Ordinary text', "Plain discussion text.\r\n");
        $feed->('alt.binaries.misc', 'Binary group opaque after text', $opaque);
    };
    t_run mixed_crosspost_and_bad_bin => sub {
        $feed->('alt.binaries.misc,comp.misc', 'Mixed crosspost', $opaque, 'CF-BINARY-BYTE-PROFILE');
        $feed->('alt.binaries.misc.d', 'bad_bin group', $opaque, 'CF-BINARY-BYTE-PROFILE');
    };
    $s->assert_filter_healthy;
};

# Benign base64 text attachments are accepted; an attachment without a
# Content-Type, also behind folded part headers or stray "--x" lines, is not.
t_run TestMimeAttachment => sub {
    my $s = new_site(local_config => with_config('block_binaries => 1', 'detect_mime_binaries => 1'));
    for my $tc (
        [b64_text_plus_7bit_patch => 'mime_b64_text_plus_7bit_patch.art', ''],
        [b64_text_attachment => 'mime_b64_text_attachment.art', ''],
        [omitted_ct_b64_attachment => 'mime_omitted_ct_b64.art', 'CF-BINARY-MIME'],
        [hostile_folded_content_disposition => 'mime_folded_cd_omitted_ct.art', 'CF-BINARY-MIME'],
        [hostile_folded_content_transfer_encoding => 'mime_folded_cte_omitted_ct.art', 'CF-BINARY-MIME'],
        [hostile_stray_dash_in_headers => 'mime_stray_dash_in_headers.art', 'CF-BINARY-MIME'],
    ) {
        my ($name, $file, $want) = @$tc;
        t_run $name => sub {
            my $id = msg_id();
            my $art = load_fixture($file, $id);
            $want ? $s->assert_rejected($id, $art, $want) : $s->assert_accepted($id, $art);
        };
    }
    $s->assert_filter_healthy;
};

# A banned URL past 16 KiB (inside external_regex_body_bytes => 65536)
# triggers bad_url and bad_url_central scoring.
t_run TestURLGate => sub {
    my $s = new_site(
        local_config => with_config(
            'do_scoring_filter => 1', 'bad_url_score => 8', 'body_preview_bytes => 16384',
            'external_regex_body_bytes => 65536',
        ),
        external_files => {
            bad_url         => 'spam-late\.invalid' . "\n",
            bad_url_central => 'central-late\.invalid' . "\n",
        },
    );
    # 460 * 44 = 20,240 bytes of clean padding (> 16,384, < 65,536).
    my $padding = "Ordinary discussion text line for padding.\r\n" x 460;
    for my $tc (
        [bad_url_at_20k => 'spam-late.invalid/offer', 'Late bad_url', 'CF-SCORING'],
        [bad_url_central_at_20k => 'central-late.invalid/offer', 'Late bad_url_central', 'CF-SCORING'],
        [clean_url_at_20k => 'benign.invalid/info', 'Late benign URL', ''],
    ) {
        my ($name, $url, $subject, $want) = @$tc;
        t_run $name => sub {
            my $id = msg_id();
            my $art = build_article($id, 'comp.misc', $subject, [], "${padding}Visit https://$url today.\r\n");
            $want ? $s->assert_rejected($id, $art, $want) : $s->assert_accepted($id, $art);
        };
    }
    $s->assert_filter_healthy;
};

# Once policy_max_peer_counters or policy_max_hierarchy_counters is reached,
# existing counters go on counting and no new keys are added.
t_run TestCounterCap => sub {
    my $s = new_site(local_config => with_config(
        'metrics_enabled => 1', 'metrics_by_peer => 1', 'metrics_by_hierarchy => 1',
        'policy_max_peer_counters => 2', 'policy_max_hierarchy_counters => 2', 'stats_interval => 1',
    ));
    for my $tc (
        ['peer1.example', 'comp.misc', 'peer1 first'],
        ['peer2.example', 'alt.misc', 'peer2 first'],
        ['peer1.example', 'comp.misc', 'peer1 second at cap'],
        ['peer3.example', 'misc.general', 'peer3 beyond cap'],
    ) {
        my ($peer, $group, $subject) = @$tc;
        my $id = msg_id();
        $s->assert_accepted($id, build_custom_article([
            "Path: $peer!not-for-mail", 'From: E2E Tester <tester@example.invalid>',
            "Newsgroups: $group", "Subject: $subject", "Message-ID: $id", 'Date: ' . now_date(),
        ], "Counter cap body.\r\n"));
    }
    # Past stats_interval => 1 the sentinel triggers writestats() with the
    # exact counters of the four articles before innd stops.
    sleep 2.1;
    $s->assert_filter_healthy;
    my $text = read_metrics($s);
    for my $want ('peer_peer1.example=2', 'peer_peer2.example=1', 'hierarchy_comp=2', 'hierarchy_alt=1') {
        ok(has_metric_line($text, $want), "metrics status has $want") or diag($text);
    }
    for my $forbid ('peer_peer3.example=', 'hierarchy_misc=') {
        ok(index($text, $forbid) < 0, "metrics status has no $forbid beyond cap") or diag($text);
    }
};

# Bad_Hosts gives CF-BAD-HOST, and misplaced yEnc, uuencode, raw Base64 and
# MIME binaries give their own CF-BINARY-* codes.
t_run TestReasonCodes => sub {
    # The raw Base64 cases send 25 lines of 72 characters, more than
    # max_base64_lines, without Content-Type or Content-Transfer-Encoding.
    my $s = new_site(
        local_config => with_config('block_binaries => 1', 'detect_mime_binaries => 1', 'max_base64_lines => 10'),
        external_files => { bad_hosts => "bad-host.example\n" },
    );
    t_run bad_host => sub {
        my $id = msg_id();
        $s->assert_rejected($id, build_article($id, 'comp.misc', 'Bad host test',
            ['NNTP-Posting-Host: bad-host.example'], "Body.\r\n"), 'CF-BAD-HOST');
    };
    t_run misplaced_yenc => sub {
        my $id = msg_id();
        $s->assert_rejected($id, load_fixture('binary_yenc.art', $id), 'CF-BINARY-YENC');
    };
    t_run misplaced_uuencode => sub {
        my $id = msg_id();
        $s->assert_rejected($id, load_fixture('binary_uuencode.art', $id), 'CF-BINARY-UUENCODE');
    };
    # 15 CRLF filler lines make innd's __LINES__ exceed max_base64_lines, then
    # 25 bare-LF Base64 lines are sent as they are: the CF-BINARY-BASE64
    # mapping without the CRLF heuristic of TestRawBase64CRLF.
    t_run misplaced_raw_base64_lf_control => sub {
        my $id = msg_id();
        my $b64 = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx';
        my $wire = "Path: peer.example!not-for-mail\r\n"
            . "From: Binary Poster <binposter\@example.invalid>\r\n"
            . "Newsgroups: comp.misc\r\n"
            . "Subject: Raw base64 LF-only control (25 lines > max_base64_lines=10)\r\n"
            . "Message-ID: $id\r\nDate: " . now_date() . "\r\n\r\n"
            . ("Plain filler line so __LINES__ exceeds max_base64_lines.\r\n" x 15)
            . ("$b64\n" x 25) . "end\r\n.\r\n";
        $s->assert_rejected_wire_exact($id, $wire, 'CF-BINARY-BASE64');
    };
    t_run misplaced_mime => sub {
        my $id = msg_id();
        $s->assert_rejected($id, load_fixture('binary_mime_zip.art', $id), 'CF-BINARY-MIME');
    };
    $s->assert_filter_healthy;
};

# Wire-format CRLF raw Base64 over max_base64_lines is rejected by
# is_binary(): CF-BINARY-BASE64 with the reason-code mapping, CF-BINARY-MIME
# without it.
t_run TestRawBase64CRLF => sub {
    my $s = new_site(local_config => with_config(
        'block_binaries => 1', 'detect_mime_binaries => 1', 'max_base64_lines => 10'));
    t_run misplaced_raw_base64_crlf => sub {
        my $id = msg_id();
        $s->assert_rejected_any($id, load_fixture('binary_raw_base64.art', $id),
            'CF-BINARY-BASE64', 'CF-BINARY-MIME');
    };
    $s->assert_filter_healthy;
};

# nizoral, sildenafil, torture and suduce each score on their own. Each word
# is repeated past the threshold of 7: 2-point words 4 times, 1-point words 8.
t_run TestWordlists => sub {
    my $s = new_site(local_config => with_config('do_scoring_filter => 1', 'aggressive => 1'));
    for my $tc ([nizoral => 4], [sildenafil => 4], [torture => 8], [suduce => 8]) {
        my ($word, $n) = @$tc;
        t_run $word => sub {
            my $id = msg_id();
            $s->assert_rejected($id, build_article($id, 'comp.misc', join(' ', ($word) x $n), [], "Body.\r\n"),
                'CF-SCORING');
        };
    }
    t_run benign_control => sub {
        my $id = msg_id();
        $s->assert_accepted($id, build_article($id, 'comp.misc', 'ordinary networking discussion', [], "Body.\r\n"));
    };
    $s->assert_filter_healthy;
};

# A literal "0" From or Subject is accepted; empty or missing From, Subject
# or Message-ID and Message-ID: 0 are rejected (by innd or by cleanfeed)
# without killing filter_art.
t_run TestHeaderZeroEmptyMissing => sub {
    my $s = new_site(local_config => with_config('do_scoring_filter => 1'));
    t_run subject_zero_accepted => sub {
        my $id = msg_id();
        $s->assert_accepted($id, build_article($id, 'comp.misc', '0', [], "Zero subject body.\r\n"));
    };
    t_run from_zero_accepted => sub {
        my $id = msg_id();
        $s->assert_accepted($id, build_custom_article([
            'Path: peer.example!not-for-mail', 'From: 0', 'Newsgroups: comp.misc',
            'Subject: Normal subject', "Message-ID: $id", 'Date: ' . now_date(),
        ], "Zero from body.\r\n"));
    };
    my $path = 'Path: peer.example!not-for-mail';
    my $from = 'From: E2E Tester <tester@example.invalid>';
    my $ng = 'Newsgroups: comp.misc';
    for my $tc (
        [subject_empty => sub { [$path, $from, $ng, 'Subject:', "Message-ID: $_[0]"] }],
        [subject_missing => sub { [$path, $from, $ng, "Message-ID: $_[0]"] }],
        [from_empty => sub { [$path, 'From:', $ng, 'Subject: Empty from', "Message-ID: $_[0]"] }],
        [from_missing => sub { [$path, $ng, 'Subject: Missing from', "Message-ID: $_[0]"] }],
        [msgid_empty => sub { [$path, $from, $ng, 'Subject: Empty msgid', 'Message-ID:'] }],
        [msgid_missing => sub { [$path, $from, $ng, 'Subject: Missing msgid'] }],
        [msgid_zero => sub { [$path, $from, $ng, 'Subject: Zero msgid', 'Message-ID: 0'] }],
    ) {
        my ($name, $headers) = @$tc;
        t_run $name => sub {
            my $id = msg_id();
            my $art = build_custom_article([@{ $headers->($id) }, 'Date: ' . now_date()],
                "Header validation body.\r\n");
            my ($code, $line) = $s->feed_raw($id, $art);
            is($code, 437, "$name rejected") or diag("$name: got '$line'");
        };
    }
    $s->assert_filter_healthy;
};

# innd delivers a dot-stuffed body with a terminating dot line. Neither
# transport detail belongs in article size, line length or URL scoring.
t_run TestWireBody => sub {
    my $s = new_site(local_config => with_config(
        'policy_enabled => 1', "policy_mode => 'reject'", 'policy_default_max_bytes => 40',
        'do_scoring_filter => 1'));
    for my $case (
        ["a" x 38 . "\r\n", ''],
        ["." . "a" x 37 . "\r\n", ''],
        ["a" x 39 . "\r\n", 'CF-POLICY-SIZE'],
        ["http://example.invalid/x\r\n", 'CF-SCORING'],
    ) {
        my ($body, $rule) = @$case;
        my $id = msg_id();
        my $art = build_article($id, 'comp.misc', 'CHECK THIS LINK', [], $body);
        if ($rule) { $s->assert_rejected($id, $art, $rule) }
        else       { $s->assert_accepted($id, $art) }
    }
    $s->assert_filter_healthy;
};

done_testing();
