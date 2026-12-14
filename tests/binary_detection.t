#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
use FindBin;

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
our (%hdr, %state, %config, $Runtime_Banner_Logged, $Last_Trim, $Last_Stats, $Last_Bad_Mtime_Check);
our $body;

do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: $@ $!";

sub classify {
    my (%a) = @_;
    %hdr = (
        Newsgroups => ($a{groups} || 'comp.test'),
        'Content-Type' => ($a{content_type} || ''),
        'Content-Disposition' => ($a{content_disposition} || ''),
        'Content-Transfer-Encoding' => ($a{cte} || ''),
        __BODY__ => ($a{body} || ''),
    );
    %state = (lines => (($hdr{__BODY__} =~ tr/\n//)));
    undef $body;
    return is_binary();
}

ok(classify(body => "=ybegin line=128 size=3 name=a.rar\nabc\n=yend size=3 crc32=00000000\n"),
   'short single-part yEnc detected');
ok(classify(body => "intro\n=ybegin part=1 line=128 size=100 name=a.bin\n=ypart begin=1 end=3\nabc\n=yend size=3 part=1 pcrc32=0\n"),
   'multipart yEnc detected');
ok(classify(body => ("ordinary text\n" x 500) . "=ybegin line=128 size=3 name=late.bin\nabc\n=yend size=3\n"),
   'yEnc marker beyond old 4 kB preview detected');
# A yEnc block between padding that fills the whole head and tail scan
# window (binary_scan_bytes 256 kB, binary_scan_tail_bytes 16 kB) is still
# decoded by readers, so it must still be found.
ok(classify(body => ("ordinary text line\n" x 20000)
                   . "=ybegin line=128 size=3 name=hidden.rar\nabc\n=yend size=3 crc32=00000000\n"
                   . ("trailing text\n" x 2000)),
   'yEnc block between head and tail padding detected');
is(classify(body => ("ordinary text line\n" x 20000) . "the marker =ybegin only in prose\n"
                   . ("trailing text\n" x 2000)),
   0, 'prose mention of =ybegin after padding is not a binary');
like(classify(content_type => 'application/octet-stream; name="x.zip"', cte => 'base64', body => "QUJDRA==\n"),
     qr/^MIME binary/, 'short top-level MIME binary detected');
like(classify(content_type => 'multipart/mixed; boundary=x', body => "--x\nContent-Type: application/zip; name=\"x.zip\"\nContent-Transfer-Encoding: base64\n\nQUJDRA==\n--x--\n"),
     qr/^MIME binary part/, 'short multipart MIME binary detected');
is(classify(content_type => 'text/plain', cte => 'base64', body => "SGVsbG8=\n"), 0,
   'base64 text/plain is not classified as binary');
like(classify(content_type => 'text/plain', cte => 'base64',
        body => "=ybegin line=128 size=3 name=a.rar\nabc\n=yend size=3\n"),
    qr/^yEnc/, 'text/plain and base64 headers do not hide a yEnc body');
ok(classify(content_type => 'text/plain', cte => 'base64',
        body => "begin 644 payload.exe\n" . ("M" . ("A" x 60) . "\n") x 4),
    'text/plain and base64 headers do not hide a uuencoded body');
is(classify(body => "This article discusses the literal marker =ybegin in prose.\n"), 0,
   'mere inline mention of ybegin is not a binary');
is(classify(body => "=ybegin is discussed here without attributes or terminator\n"), 0,
   'standalone discussion marker without evidence is not a binary');
ok(classify(body => "begin 644 payload.exe\n" . ("M" . ("A" x 60) . "\n") x 4),
   'uuencode detected');

# Detached signatures (RFC 1847 multipart/signed, RFC 3156 PGP/MIME,
# RFC 8551 S/MIME) are not payloads.  The signature is always the part whose
# Content-Type equals the multipart/signed "protocol" parameter.
my $pgp_sig = "-----BEGIN PGP SIGNATURE-----\n\niHUEARYKAB0WIQQx\n=AbCd\n-----END PGP SIGNATURE-----\n";
my $smime_sig = ("MIIGQAYJKoZIhvcNAQcCoIIGMTCCBi0CAQExDzANBglghkgBZQMEAgEFADALBgkq\n" x 40);

is(classify(content_type => 'multipart/signed; micalg=pgp-sha512; protocol="application/pgp-signature"; boundary="nextPart1"',
            body => "--nextPart1\nContent-Type: text/plain; charset=\"utf-8\"\n\nSigned mailing-list text.\n"
                  . "--nextPart1\nContent-Type: application/pgp-signature; name=\"signature.asc\"\n"
                  . "Content-Description: This is a digitally signed message part.\n"
                  . "Content-Disposition: attachment; filename=\"signature.asc\"\n\n$pgp_sig--nextPart1--\n"),
   0, 'PGP/MIME signed text is not a binary');

is(classify(content_type => 'multipart/signed; protocol="application/pgp-signature"; micalg=pgp-sha256; boundary="------------sig2"',
            body => "This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\n"
                  . "--------------sig2\nContent-Type: multipart/mixed; boundary=\"------------inner\"\n\n"
                  . "--------------inner\nContent-Type: text/plain; charset=UTF-8\n\nHello.\n--------------inner--\n\n"
                  . "--------------sig2\nContent-Description: OpenPGP digital signature\n"
                  . "Content-Type: application/pgp-signature; name=\"OpenPGP_signature.asc\"\n"
                  . "Content-Disposition: attachment; filename=\"OpenPGP_signature.asc\"\n\n$pgp_sig\n--------------sig2--\n"),
   0, 'PGP/MIME signature with Content-Description before Content-Type is not a binary');

is(classify(content_type => 'multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="smime"',
            body => "--smime\nContent-Type: text/plain; charset=us-ascii\n\nS/MIME signed text.\n"
                  . "--smime\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\n"
                  . "Content-Transfer-Encoding: base64\n"
                  . "Content-Disposition: attachment; filename=\"smime.p7s\"\n\n$smime_sig\n--smime--\n"),
   0, 'S/MIME signed text is not a binary');

is(classify(content_type => 'multipart/signed; protocol="application/x-pkcs7-signature"; micalg=sha1; boundary=old',
            body => "--old\nContent-Type: text/plain\n\nLegacy S/MIME.\n"
                  . "--old\nContent-Type: application/x-pkcs7-signature; name=smime.p7s\n"
                  . "Content-Transfer-Encoding: base64\n"
                  . "Content-Disposition: attachment; filename=smime.p7s\n\n$smime_sig\n--old--\n"),
   0, 'legacy x-pkcs7 S/MIME signed text is not a binary');

# Real-world KMail article from a mailing-list gateway: folded Content-Type
# header with the protocol on the continuation line, CRLF line endings.
(my $crlf_sig = $pgp_sig) =~ s/\n/\r\n/g;
is(classify(content_type => "multipart/signed; boundary=\"nextPart3136248.hHqAuc6tWs\";\r\n micalg=\"pgp-sha384\"; protocol=\"application/pgp-signature\"",
            groups => 'muc.lists.freebsd.hackers',
            body => "--nextPart3136248.hHqAuc6tWs\r\nContent-Type: text/plain; charset=\"utf-8\"; protected-headers=\"v1\"\r\n"
                  . "Content-Transfer-Encoding: 7Bit\r\n\r\nReply text.\r\n\r\n"
                  . "--nextPart3136248.hHqAuc6tWs\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n"
                  . "Content-Description: This is a digitally signed message part.\r\n"
                  . "Content-Transfer-Encoding: 7Bit\r\n\r\n$crlf_sig\r\n--nextPart3136248.hHqAuc6tWs--\r\n"),
   0, 'KMail PGP/MIME with folded Content-Type and CRLF is not a binary');

like(classify(content_type => 'multipart/signed; protocol="application/pgp-signature"; boundary="s"',
              body => "--s\nContent-Type: multipart/mixed; boundary=\"m\"\n\n"
                    . "--m\nContent-Type: text/plain\n\nsee attachment\n"
                    . "--m\nContent-Type: application/zip; name=\"x.zip\"\nContent-Transfer-Encoding: base64\n\nQUJDRA==\n--m--\n\n"
                    . "--s\nContent-Type: application/pgp-signature\n\n$pgp_sig--s--\n"),
     qr/^MIME binary part \(application\/zip\)/, 'binary attachment inside signed content is still detected');

# A decoy boundary (in an x- parameter or inside a quoted value) must not
# choose the "signature" part that the scan drops.
my $decoy_body = "--decoy\nContent-Type: text/plain\n\nhi\n"
    . "--decoy\nContent-Type: application/pgp-signature\n\n"
    . "--real\nContent-Type: application/octet-stream; name=\"x.exe\"\n"
    . "Content-Transfer-Encoding: base64\n\nQUJDRA==\n--real--\n--decoy--\n";
for my $ct ('multipart/signed; protocol="application/pgp-signature"; x-boundary="decoy"; boundary="real"',
            'multipart/signed; protocol="application/pgp-signature"; micalg="pgp-sha256; boundary=decoy"; boundary="real"',
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; boundary="real"',
            'multipart/signed; protocol="application/pgp-signature"; boundary=decoy; protocol="text/plain"; boundary=real',
            "multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"decoy\"; boundary*=us-ascii''real",
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; boundary*0="real"',
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; boundary="real" extra',
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; (c) boundary="real"',
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; x=1"; boundary="real"',
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; (c)boundary="real"',
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; boundary(c)="real"',
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; (c)boundary(c)="real"',
            'multipart/signed; protocol="application/pgp-signature"; boundary="decoy"; x="1; boundary=real') {
    like(classify(content_type => $ct, body => $decoy_body),
         qr/^MIME binary part/, "decoy boundary does not hide the attachment: $ct");
}

like(classify(content_type => 'multipart/mixed; boundary="x"',
              body => "--x\nContent-Type: text/plain\n\nhi\n"
                    . "--x\nContent-Type: application/pgp-signature; name=\"x.asc\"\nContent-Transfer-Encoding: base64\n\nQUJDRA==\n--x--\n"),
     qr/^MIME binary part/, 'pgp-signature label outside multipart/signed is not exempt');

like(classify(content_type => 'multipart/signed; protocol="application/pgp-signature"; boundary="s"',
              body => "--s\nContent-Type: text/plain\n\ntext\n"
                    . "--s\nContent-Type: application/octet-stream; name=\"x.bin\"\nContent-Transfer-Encoding: base64\n\nQUJDRA==\n--s--\n"),
     qr/^MIME binary part \(application\/octet-stream\)/, 'second part not matching the protocol is not exempt');

like(classify(content_type => 'multipart/signed; protocol="application/pgp-signature"; boundary="s"',
              body => "--s\nContent-Type: application/pgp-signature; name=\"x.zip\"\nContent-Transfer-Encoding: base64\n\nQUJDRA==\n"
                    . "--s\nContent-Type: application/pgp-signature\n\n$pgp_sig--s--\n"),
     qr/^MIME binary part \(application\/pgp-signature\)/, 'only the second (signature) part is exempt');

ok(classify(content_type => 'multipart/signed; protocol="application/pgp-signature"; boundary="s"',
            body => "--s\nContent-Type: text/plain\n\ntext\n"
                  . "--s\nContent-Type: application/pgp-signature\nContent-Transfer-Encoding: base64\n\n"
                  . (("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx\n") x 400)
                  . "--s--\n"),
   'large base64 payload disguised as a signature is still caught by the base64 line check');

# The omitted-Content-Type attachment fallback must only trigger when a single
# MIME part has Content-Disposition: attachment, no Content-Type, and a
# base64/binary Content-Transfer-Encoding in that same part's headers.
is(classify(content_type => 'multipart/mixed; boundary="m"',
            body => "--m\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\n\nSGVsbG8gd29ybGQ=\n"
                  . "--m\nContent-Type: text/x-patch; name=\"fix.patch\"\nContent-Disposition: attachment; filename=\"fix.patch\"\n"
                  . "Content-Transfer-Encoding: 7bit\n\n--- a/file\n+++ b/file\n--m--\n"),
   0, 'base64 text/plain body with 7bit text/x-patch attachment is not a binary');

is(classify(content_type => 'multipart/mixed; boundary="m"',
            body => "--m\nContent-Type: text/plain; charset=UTF-8\n\nSee attached text.\n"
                  . "--m\nContent-Type: text/plain; name=\"notes.txt\"\nContent-Disposition: attachment; filename=\"notes.txt\"\n"
                  . "Content-Transfer-Encoding: base64\n\nSGVsbG8gd29ybGQ=\n--m--\n"),
   0, 'base64 text/plain attachment is not a binary');

is(classify(content_type => 'multipart/mixed; boundary="m"',
            body => "--m\nContent-Type: text/plain\n\nSee attachment.\n"
                  . "--m\nContent-Disposition: attachment; filename=\"payload.bin\"\n"
                  . "Content-Transfer-Encoding: base64\n\nQUJDRA==\n--m--\n"),
   'MIME attachment', 'base64 attachment part without Content-Type is still detected as binary');
is($state{file_extension}, 'bin', 'filename extension is extracted for omitted-Content-Type attachment');

is(classify(content_type => 'multipart/mixed; boundary="m"',
            body => "--m\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\n\nSGVsbG8=\n"
                  . "--m\nContent-Disposition: attachment; filename=\"notes.txt\"\n"
                  . "Content-Transfer-Encoding: 7bit\n\nPlain text.\n--m--\n"),
   0, 'base64 transfer encoding in another part does not classify a 7bit attachment as binary');

# Folded headers and stray "--" lines inside part headers must not evade the
# omitted-Content-Type attachment check, and end-to-end filter_art() must emit
# [CF-BINARY-MIME] while keeping text/* attachments accepted.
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
    $config{do_md5} = 0;
    $config{do_phl} = 0;
    $config{do_phn} = 0;
    $config{do_phr} = 0;
    $config{do_fsl} = 0;
    $config{do_scoring_filter} = 0;
    $config{timer_info} = 0;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $filter_mime = sub {
        my (%a) = @_;
        my $art_body = defined $a{body} ? $a{body} : '';
        %hdr = (
            From => 'poster@example.invalid',
            Subject => 'MIME attachment check',
            Newsgroups => ($a{groups} || 'comp.misc'),
            'Message-ID' => ($a{mid} || '<mime-check@example.invalid>'),
            Path => 'peer.example!not-for-mail',
            'MIME-Version' => '1.0',
            'Content-Type' => (exists $a{content_type} ? $a{content_type} : 'text/plain'),
            __BODY__ => $art_body,
            __LINES__ => ($art_body =~ tr/\n//),
        );
        return filter_art();
    };

    my $folded_cd_body = "--mixFoldCD\r\nContent-Type: text/plain\r\n\r\nSee attached file.\r\n\r\n"
        . "--mixFoldCD\r\nContent-Disposition:\r\n attachment; filename=\"evil.bin\"\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n\r\n--mixFoldCD--\r\n";
    like($filter_mime->(
            mid => '<mime-folded-cd@example.invalid>',
            content_type => 'multipart/mixed; boundary="mixFoldCD"',
            body => $folded_cd_body,
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'folded Content-Disposition attachment without Content-Type is rejected as CF-BINARY-MIME');
    is($state{file_extension}, 'bin',
        'filename extension is extracted from folded Content-Disposition');

    my $folded_cte_body = "--mixFoldCTE\r\nContent-Type: text/plain\r\n\r\nSee attached file.\r\n\r\n"
        . "--mixFoldCTE\r\nContent-Disposition: attachment; filename=\"evil.bin\"\r\n"
        . "Content-Transfer-Encoding:\r\n base64\r\n\r\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n\r\n--mixFoldCTE--\r\n";
    like($filter_mime->(
            mid => '<mime-folded-cte@example.invalid>',
            content_type => 'multipart/mixed; boundary="mixFoldCTE"',
            body => $folded_cte_body,
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'folded Content-Transfer-Encoding base64 attachment without Content-Type is rejected as CF-BINARY-MIME');

    my $stray_dash_body = "--mixStrayDash\r\nContent-Type: text/plain\r\n\r\nSee attached file.\r\n\r\n"
        . "--mixStrayDash\r\nContent-Disposition: attachment; filename=\"evil.bin\"\r\n"
        . "--x\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n\r\n--mixStrayDash--\r\n";
    like($filter_mime->(
            mid => '<mime-stray-dash@example.invalid>',
            content_type => 'multipart/mixed; boundary="mixStrayDash"',
            body => $stray_dash_body,
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'stray --x line inside part headers does not split attachment from Content-Transfer-Encoding');
    is($state{file_extension}, 'bin',
        'filename extension is extracted when stray --x line is in part headers');

    # Boundary with regex metacharacters must be safely quoted.
    my $meta_boundary_body = "--a+b.c(d)[e]\r\nContent-Type: text/plain\r\n\r\nText.\r\n"
        . "--a+b.c(d)[e]\r\nContent-Disposition: attachment; filename=\"evil.bin\"\r\n"
        . "--x\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n--a+b.c(d)[e]--\r\n";
    like($filter_mime->(
            mid => '<mime-meta-boundary@example.invalid>',
            content_type => 'multipart/mixed; boundary="a+b.c(d)[e]"',
            body => $meta_boundary_body,
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'regex metacharacters in MIME boundary are safely quoted');

    # Fallback when top-level Content-Type has no usable boundary stays as
    # strict as whole-body matching.
    like($filter_mime->(
            mid => '<mime-no-boundary@example.invalid>',
            content_type => 'multipart/mixed',
            body => "Content-Disposition:\r\n attachment; filename=\"evil.bin\"\r\n--x\r\nContent-Transfer-Encoding:\r\n base64\r\n\r\nQUJDRA==\r\n",
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'missing multipart boundary falls back to whole-body attachment detection');

    # Nested multipart/mixed part uses whole-body fallback without recursive walk.
    my $nested_multipart_body = "--outer\r\nContent-Type: text/plain\r\n\r\nOuter text.\r\n\r\n"
        . "--outer\r\nContent-Type: multipart/mixed; boundary=\"inner\"\r\n\r\n"
        . "--inner\r\nContent-Type: text/plain\r\n\r\nInner text.\r\n\r\n"
        . "--inner\r\nContent-Disposition: attachment; filename=x.exe\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n\r\n"
        . "--inner--\r\n\r\n--outer--\r\n";
    like($filter_mime->(
            mid => '<mime-nested-multipart@example.invalid>',
            content_type => 'multipart/mixed; boundary="outer"',
            body => $nested_multipart_body,
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'nested multipart/mixed attachment without Content-Type is rejected as CF-BINARY-MIME');
    is($state{file_extension}, 'exe',
        'filename extension is extracted for nested multipart/mixed attachment');

    # Folded Content-Type: text/plain and existing text attachment / patch cases stay accepted.
    is($filter_mime->(
            mid => '<mime-folded-ct-text@example.invalid>',
            content_type => 'multipart/mixed; boundary="m"',
            body => "--m\r\nContent-Type:\r\n text/plain; charset=UTF-8\r\n"
                  . "Content-Disposition: attachment; filename=\"notes.txt\"\r\n"
                  . "Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8gd29ybGQ=\r\n--m--\r\n",
        ),
        '', 'base64 attachment with folded text/plain Content-Type stays accepted');

    is($filter_mime->(
            mid => '<mime-text-att@example.invalid>',
            content_type => 'multipart/mixed; boundary="m"',
            body => "--m\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nSee attached text.\r\n"
                  . "--m\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\n"
                  . "Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8gd29ybGQ=\r\n--m--\r\n",
        ),
        '', 'base64 text/plain attachment stays accepted by filter_art');

    is($filter_mime->(
            mid => '<mime-text-patch@example.invalid>',
            content_type => 'multipart/mixed; boundary="m"',
            body => "--m\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8gd29ybGQ=\r\n"
                  . "--m\r\nContent-Type: text/x-patch; name=\"fix.patch\"\r\nContent-Disposition: attachment; filename=\"fix.patch\"\r\n"
                  . "Content-Transfer-Encoding: 7bit\r\n\r\n--- a/file\r\n+++ b/file\r\n--m--\r\n",
        ),
        '', 'base64 text/plain body with 7bit text/x-patch attachment stays accepted by filter_art');

    # non-standard Content-Type (outside text/*, message/*, multipart/*)
    # with attachment disposition and base64 encoding must still be rejected.
    like($filter_mime->(
            mid => '<mime-nonstd-ct@example.invalid>',
            content_type => 'multipart/mixed; boundary="m"',
            body => "--m\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nSee attachment.\r\n"
                  . "--m\r\nContent-Type: binary/octet-stream; name=\"x.bin\"\r\n"
                  . "Content-Disposition: attachment; filename=\"x.bin\"\r\n"
                  . "Content-Transfer-Encoding: base64\r\n\r\n"
                  . ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n" x 3)
                  . "--m--\r\n",
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'base64 attachment with non-standard Content-Type (binary/octet-stream) is rejected as CF-BINARY-MIME');

    # attachment whose delimiter falls in the binary_scan_body() gap while
    # its omitted-Content-Type headers lie in the tail must still be detected.
    {
        local $config{binary_scan_bytes} = 2048;
        local $config{binary_scan_tail_bytes} = 1024;
        my $pad_line = ('A' x 70) . "\r\n";
        my $pad_text = "--m\r\nContent-Type: text/plain\r\n\r\n" . ($pad_line x 35);
        my $att_part = "Content-Disposition: attachment; filename=\"x.exe\"\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n"
            . ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n" x 3)
            . "--m--\r\n";
        my $epilogue = ('B' x (1024 - length($att_part) - 2)) . "\r\n";
        like($filter_mime->(
                mid => '<mime-scan-gap@example.invalid>',
                content_type => 'multipart/mixed; boundary="m"',
                body => $pad_text . "\r\n--m\r\n" . $att_part . $epilogue,
            ),
            qr/^\[CF-BINARY-MIME\]/,
            'omitted-Content-Type attachment in scan tail after gap-omitted delimiter is rejected as CF-BINARY-MIME');
        is($state{file_extension}, 'exe',
            'filename extension is extracted for scan-tail attachment');

        my $ctrl_line = ('B' x 70) . "\r\n";
        is($filter_mime->(
                mid => '<mime-scan-gap-ctrl@example.invalid>',
                content_type => 'multipart/mixed; boundary="m"',
                body => $pad_text . "\r\n--m--\r\n" . ($ctrl_line x 16),
            ),
            '', 'large multipart text article without tail attachment headers is accepted');

        # scan-gap tail path must also reject non-standard Content-Type attachments.
        my $nonstd_att = "Content-Type: binary/octet-stream; name=\"x.bin\"\r\n"
            . "Content-Disposition: attachment; filename=\"x.bin\"\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n"
            . ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n" x 3)
            . "--m--\r\n";
        my $nonstd_epilogue = ('B' x (1024 - length($nonstd_att) - 2)) . "\r\n";
        like($filter_mime->(
                mid => '<mime-scan-gap-nonstd@example.invalid>',
                content_type => 'multipart/mixed; boundary="m"',
                body => $pad_text . "\r\n--m\r\n" . $nonstd_att . $nonstd_epilogue,
            ),
            qr/^\[CF-BINARY-MIME\]/,
            'non-standard Content-Type attachment in scan tail after gap-omitted delimiter is rejected as CF-BINARY-MIME');
    }

    # x-boundary parameter must not shadow the real boundary parameter.
    is($filter_mime->(
            mid => '<mime-xboundary-decoy@example.invalid>',
            content_type => 'multipart/mixed; x-boundary="decoy"; boundary="real"',
            body => "--real\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8gd29ybGQ=\r\n"
                  . "--real\r\nContent-Type: text/x-patch; name=\"fix.patch\"\r\nContent-Disposition: attachment; filename=\"fix.patch\"\r\n"
                  . "Content-Transfer-Encoding: 7bit\r\n\r\n--- a/file\r\n+++ b/file\r\n--real--\r\n",
        ),
        '', 'x-boundary parameter decoy does not shadow real boundary parameter');

    # quoted-pair in quoted boundary parameter is unescaped before splitting.
    is($filter_mime->(
            mid => '<mime-quoted-pair-boundary@example.invalid>',
            content_type => 'multipart/mixed; boundary="a\\+b"',
            body => "--a+b\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8gd29ybGQ=\r\n"
                  . "--a+b\r\nContent-Type: text/x-patch; name=\"fix.patch\"\r\nContent-Disposition: attachment; filename=\"fix.patch\"\r\n"
                  . "Content-Transfer-Encoding: 7bit\r\n\r\n--- a/file\r\n+++ b/file\r\n--a+b--\r\n",
        ),
        '', 'quoted-pair in MIME boundary parameter is unescaped before splitting');

    # boundary= inside an earlier parameter's quoted value must not be selected.
    like($filter_mime->(
            mid => '<mime-quoted-decoy-boundary@example.invalid>',
            content_type => 'multipart/mixed; name="note; boundary=decoy"; boundary=real',
            body => "--real\r\nContent-Type: text/plain\r\n\r\nIntro.\r\n--decoy\r\nContent-Type: text/plain\r\n\r\nDecoy body.\r\n"
                  . "--real\r\nContent-Type: binary/octet-stream; name=\"x.bin\"\r\n"
                  . "Content-Disposition: attachment; filename=\"x.bin\"\r\n"
                  . "Content-Transfer-Encoding: base64\r\n\r\n"
                  . ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n" x 3)
                  . "--real--\r\n",
        ),
        qr/^\[CF-BINARY-MIME\]/,
        'quoted boundary= decoy inside earlier parameter does not hide real attachment');

    is($filter_mime->(
            mid => '<mime-quoted-decoy-ctrl@example.invalid>',
            content_type => 'multipart/mixed; name="note; boundary=decoy"; boundary=real',
            body => "--real\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8gd29ybGQ=\r\n"
                  . "--real\r\nContent-Type: text/x-patch; name=\"fix.patch\"\r\nContent-Disposition: attachment; filename=\"fix.patch\"\r\n"
                  . "Content-Transfer-Encoding: 7bit\r\n\r\n--- a/file\r\n+++ b/file\r\n--real--\r\n",
        ),
        '', 'quoted boundary= decoy inside earlier parameter still allows text attachment control');
}

# Raw Base64 detection must count lines in wire-format (CRLF) bodies as well as
# LF bodies.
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

    my $b64_line = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx';
    my $b64_crlf = "$b64_line\r\n" x 25;
    my $b64_lf   = "$b64_line\n" x 25;

    like(classify(body => $b64_crlf), qr/^Base64 \(25 lines\)$/,
        'raw Base64 with CRLF line endings is classified as Base64');
    like(classify(body => $b64_lf), qr/^Base64 \(25 lines\)$/,
        'raw Base64 with LF line endings is classified as Base64');

    my $filter_raw_b64 = sub {
        my ($mid, $art_body, %extra) = @_;
        %hdr = (
            From => 'poster@example.invalid',
            Subject => 'Raw Base64 line ending check',
            Newsgroups => 'comp.misc',
            'Message-ID' => $mid,
            Path => 'peer.example!not-for-mail',
            __BODY__ => $art_body,
            __LINES__ => ($art_body =~ tr/\n//),
            %extra,
        );
        return filter_art();
    };

    # On 282bf3d without fix/cf-reason-codes, reject("Binary: misplaced binary")
    # emits [CF-BINARY-MIME]; with fix/cf-reason-codes it emits [CF-BINARY-BASE64].
    like($filter_raw_b64->('<raw-b64-crlf@example.invalid>', $b64_crlf),
        qr/^\[CF-BINARY-(?:BASE64|MIME)\]/,
        'raw Base64 CRLF body is rejected as a misplaced binary');
    like($filter_raw_b64->('<raw-b64-lf@example.invalid>', $b64_lf),
        qr/^\[CF-BINARY-(?:BASE64|MIME)\]/,
        'raw Base64 LF body is rejected as a misplaced binary');

    # Short uuencoded html/text/exe/url check must match both CRLF and LF bodies.
    # policy_reason_key("UUencoded html") maps to html.article -> [CF-HTML-ARTICLE].
    my $uu_line = 'M' . ('A' x 60);
    my $uu_crlf = "begin 644 x.html\r\n" . ("$uu_line\r\n" x 3) . '`' . "\r\nend\r\n";
    my $uu_lf   = "begin 644 x.html\n"   . ("$uu_line\n"   x 3) . '`' . "\nend\n";
    like($filter_raw_b64->('<short-uu-crlf@example.invalid>', $uu_crlf),
        qr/^\[CF-HTML-ARTICLE\]/,
        'short uuencoded html with CRLF is rejected as CF-HTML-ARTICLE');
    like($filter_raw_b64->('<short-uu-lf@example.invalid>', $uu_lf),
        qr/^\[CF-HTML-ARTICLE\]/,
        'short uuencoded html with LF is rejected as CF-HTML-ARTICLE');
    is($filter_raw_b64->('<short-uu-ctrl@example.invalid>',
            "This article mentions begin 644 notes.txt in a sentence.\r\nSecond line.\r\nThird line.\r\nFourth line.\r\n"),
        '', 'sentence mentioning begin 644 notes.txt without uuencoded lines is accepted');

    # OnlyURL scoring must apply to wire-format CRLF bodies as well as LF bodies.
    $config{do_scoring_filter} = 1;
    like($filter_raw_b64->('<onlyurl-crlf@example.invalid>',
            "http://example.invalid/x\r\n", Subject => 'CHECK THIS LINK'),
        qr/^\[CF-SCORING\]/,
        'URL-only CRLF body applies OnlyURL score and rejects as CF-SCORING');
    is($state{scoreval}, 8,
        'URL-only CRLF body receives OnlyURL (+6) plus SubNoLC (+2)');
    like($filter_raw_b64->('<onlyurl-lf@example.invalid>',
            "http://example.invalid/x\n", Subject => 'CHECK THIS LINK'),
        qr/^\[CF-SCORING\]/,
        'URL-only LF body applies OnlyURL score and rejects as CF-SCORING');
    is($state{scoreval}, 10,
        'URL-only LF body receives OnlyURL (+6) plus SubNoLC (+2) plus MalfLines (+2)');
    is($filter_raw_b64->('<onlyurl-ctrl@example.invalid>',
            "See http://example.invalid/x for details.\r\n", Subject => 'CHECK THIS LINK'),
        '', 'non-URL-only CRLF body does not receive OnlyURL score');

    # The resurrector REPOST check was removed: such an article is accepted.
    $config{do_scoring_filter} = 0;
    my $repost_crlf = "Repost notice.\r\n========= WAS CANCELLED BY =======:\r\n"
        . "Message-ID: <cancel.0123456789AB.abcdefgh\@abcdefgh.com>\r\n";
    is($filter_raw_b64->('<repost-crlf@example.invalid>', $repost_crlf,
            Subject => 'REPOST: x', Path => 'peer.example!resurrector!not-for-mail'),
        '', 'resurrector REPOST is no longer rejected');
}

# A parameter that does not parse must not hide a later protocol/boundary.
for my $ct ('multipart/signed; x-odd=; protocol="application/pgp-signature"; boundary="s"',
            'multipart/signed; protocol="application/pgp-signature" (detached); boundary="s"',
            'multipart/signed; micalg=pgp-sha256 extra; protocol="application/pgp-signature"; boundary="s"') {
    is(classify(content_type => $ct,
                body => "--s\nContent-Type: text/plain\n\nSigned.\n"
                      . "--s\nContent-Type: application/pgp-signature\n\n$pgp_sig--s--\n"),
       0, "signed text with an odd parameter is not a binary: $ct");
}

# A single-part attachment declared only in the top-level headers.
is(classify(content_disposition => 'attachment; filename="x.exe"', cte => 'base64',
            body => "TVqQAAMAAAAEAAAA\n"),
   'MIME attachment', 'top-level attachment without Content-Type is detected');
is(classify(content_type => 'x-unknown/thing', content_disposition => 'attachment', cte => 'binary',
            body => "abc\n"),
   'MIME attachment', 'top-level attachment with a non-media Content-Type is detected');
is(classify(content_type => 'text/plain', content_disposition => 'attachment; filename="notes.txt"',
            cte => 'base64', body => "aGVsbG8K\n"),
   0, 'top-level text attachment is not a binary');

# MIME part headers count only inside a multipart/* or message/* article,
# and the image exception needs every binary part to be an image.
{
    get_config();
    $config{$_} = '' for qw(statfile html_statfile metrics_status_file
                            metrics_csv_file debug_batch_directory);
    $config{$_} = 0 for qw(policy_enabled malformed_encoding_check
                           binary_byte_profile_enabled path_sanity_enabled
                           anomaly_rate_enabled block_late_cancels
                           block_all_binaries do_md5 do_phl do_phn do_phr
                           do_fsl do_scoring_filter timer_info);
    $config{long_line_mode} = 'off';
    $config{block_binaries} = 1;
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $n = 0;
    my $filter = sub {
        my ($groups, $ct, $art_body) = @_;
        $n++;
        %hdr = (
            From => 'poster@example.invalid',
            Subject => 'MIME part scope check',
            Newsgroups => $groups,
            'Message-ID' => "<mime-scope-$n\@example.invalid>",
            Path => 'peer.example!not-for-mail',
            (defined $ct ? ('MIME-Version' => '1.0', 'Content-Type' => $ct) : ()),
            __BODY__ => $art_body,
            __LINES__ => ($art_body =~ tr/\n//),
        );
        return filter_art();
    };

    my $http = "The server answered:\n\nHTTP/1.1 200 OK\nContent-Type: application/json\n"
        . "Content-Length: 16\n\n{\"status\":\"ok\"}\n\nWhy does the client fail?\n";
    is($filter->('comp.misc', 'text/plain; charset=UTF-8', $http), '',
        'text/plain post with a pasted HTTP response is accepted');
    is($filter->('comp.misc', undef, $http), '',
        'post without Content-Type with a pasted HTTP response is accepted');
    is($filter->('comp.misc', 'text/plain',
            "Quoted part headers:\n\nContent-Disposition: attachment; filename=\"x.bin\"\n"
            . "Content-Transfer-Encoding: base64\n\nQUJDRA==\n"), '',
        'text/plain post with pasted attachment headers is accepted');
    like($filter->('comp.misc', 'multipart/mixed; boundary="m"',
            "--m\nContent-Type: text/plain\n\nsee attachment\n"
            . "--m\nContent-Type: application/zip; name=\"x.zip\"\nContent-Transfer-Encoding: base64\n\nQUJDRA==\n--m--\n"),
        qr/^\[CF-BINARY-MIME\]/, 'real multipart attachment is still rejected');

    my $text = "--m\nContent-Type: text/plain\n\nholiday pictures\n";
    my $jpg = "--m\nContent-Type: image/jpeg; name=\"a.jpg\"\nContent-Transfer-Encoding: base64\n\n/9j/4AAQ\n";
    my $png = "--m\nContent-Type: image/png; name=\"b.png\"\nContent-Transfer-Encoding: base64\n\niVBORw0K\n";
    my $zip = "--m\nContent-Type: application/zip; name=\"x.zip\"\nContent-Transfer-Encoding: base64\n\nUEsDBBQA\n";
    my $noname = "--m\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\nUEsDBBQA\n";
    my $mixed = 'multipart/mixed; boundary="m"';
    is($filter->('rec.photo.pictures', $mixed, "$text$jpg$png--m--\n"), '',
        'two photos are accepted in an image group');
    like($filter->('rec.photo.pictures', $mixed, "$text$jpg$zip--m--\n"),
        qr/^\[CF-BINARY-MIME\] Binary: misplaced binary/, 'photo then zip is rejected in an image group');
    like($filter->('rec.photo.pictures', $mixed, "$text$zip$jpg--m--\n"),
        qr/^\[CF-BINARY-MIME\] Binary: misplaced binary/, 'zip then photo is rejected in an image group');
    like($filter->('rec.photo.pictures', $mixed, "$text$jpg$noname--m--\n"),
        qr/^\[CF-BINARY-MIME\] Binary: misplaced binary/,
        'photo then an attachment without a filename is rejected in an image group');

    # Attachment parts without a Content-Type count too.
    my $typeless_zip = "--m\nContent-Disposition: attachment; filename=\"x.zip\"\n"
        . "Content-Transfer-Encoding: base64\n\nUEsDBBQA\n";
    my $typeless_noname = "--m\nContent-Disposition: attachment\n"
        . "Content-Transfer-Encoding: base64\n\nUEsDBBQA\n";
    my $typeless_jpg = "--m\nContent-Disposition: attachment; filename=\"c.jpg\"\n"
        . "Content-Transfer-Encoding: base64\n\n/9j/4AAQ\n";
    my $jpg_att = "--m\nContent-Type: image/jpeg; name=\"d.jpg\"\n"
        . "Content-Disposition: attachment\nContent-Transfer-Encoding: base64\n\n/9j/4AAQ\n";
    for my $case (["$text$jpg$typeless_zip", 'photo then a zip without Content-Type'],
                  ["$text$typeless_zip$jpg", 'a zip without Content-Type then photo'],
                  ["$text$jpg$typeless_noname", 'photo then a nameless attachment without Content-Type'],
                  ["$text$typeless_jpg$typeless_zip", 'two attachments without Content-Type, jpg then zip'],
                  ["$text$typeless_zip$typeless_jpg", 'two attachments without Content-Type, zip then jpg']) {
        like($filter->('rec.photo.pictures', $mixed, "$case->[0]--m--\n"),
            qr/^\[CF-BINARY-/, "$case->[1] is rejected in an image group");
    }
    is($filter->('rec.photo.pictures', $mixed, "$text$jpg$typeless_jpg--m--\n"), '',
        'photo and a jpg attachment without Content-Type are accepted in an image group');
    is($filter->('rec.photo.pictures', $mixed, "$text$jpg_att$jpg--m--\n"), '',
        'photos named only in Content-Type with a bare attachment disposition are accepted');
}

done_testing();
