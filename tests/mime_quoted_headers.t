#!/usr/bin/perl
# A Content-Type line quoted inside the text of a real multipart article is
# text; part headers after a boundary delimiter still classify binaries.
use strict;
use warnings;
use Test::More;
use FindBin;

BEGIN {
    $ENV{CLEANFEED_CONFIG_DIR} = '';
    package INN;
    sub syslog { return 1 }
    sub newsgroup { return '' }
    sub addhist   { return 1 }
    sub cancel    { return 1 }
    sub filesfor  { return '' }
    sub head      { return '' }
}

package main;
our (%hdr, %state, %config, $body);
do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: " . ($@ || $!);

sub classify {
    my ($ct, $text) = @_;
    %hdr = (Newsgroups => 'comp.misc', 'Content-Type' => $ct, __BODY__ => $text);
    %state = (lines => 20);
    undef $body;
    return is_binary();
}

my $snippet = "The server answered:\r\n\r\nHTTP/1.1 200 OK\r\n"
    . "Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}\r\n";

is(classify('text/plain; charset=utf-8', $snippet), 0, 'plain article with the snippet');
is(classify('multipart/mixed; boundary="b"',
        "--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n$snippet--b--\r\n"),
    0, 'multipart text part with the snippet');
is(classify('multipart/signed; boundary="s"; protocol="application/pgp-signature"',
        "--s\r\nContent-Type: text/plain\r\n\r\n$snippet--s\r\n"
        . "Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n"
        . "-----BEGIN PGP SIGNATURE-----\r\nx\r\n-----END PGP SIGNATURE-----\r\n--s--\r\n"),
    0, 'signed text with the snippet');
is(classify('multipart/mixed; boundary="b"',
        "--b\r\nContent-Type: text/plain\r\n\r\nquoted part header follows\r\n"
        . "Content-Type: application/zip; name=\"x.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n--b--\r\n"),
    0, 'a quoted part header after other text');

like(classify('multipart/mixed; boundary="b"',
        "--b\r\nContent-Type: text/plain\r\n\r\nsee attachment\r\n"
        . "--b\r\nContent-Type: application/octet-stream; name=\"x.bin\"\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n--b--\r\n"),
    qr/MIME binary part/, 'a real binary part');
like(classify('multipart/mixed; boundary="b"',
        "--b\r\nContent-Disposition: attachment; filename=\"x.bin\"\r\n"
        . "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n--b--\r\n"),
    qr/MIME binary part/, 'a real binary part with a field before Content-Type');
like(classify('multipart/mixed; boundary=outer',
        "--outer\r\nContent-Type: multipart/mixed; boundary=\"inner\"\r\n\r\n"
        . "--inner\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        . "--inner\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\r\nUEsDBA==\r\n--inner--\r\n--outer--\r\n"),
    qr/MIME binary part/, 'a binary part in a nested multipart');
like(classify('message/rfc822',
        "Content-Type: application/pdf; name=\"a.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n"),
    qr/MIME binary part/, 'a message/rfc822 body that starts with a binary header');
like(classify('multipart/mixed; boundary="missing"',
        "Content-Type: application/octet-stream; name=\"x.bin\"\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n"),
    qr/MIME binary part/, 'without any delimiter every Content-Type still counts');
like(classify('multipart/mixed; boundary="b"',
        "--b\nContent-Type: image/jpeg; name=\"a.jpg\"\n\n/9j/\n--b\nContent-Type: application/x-msdownload; name=\"b.exe\"\n\nTVo=\n--b--\n"),
    qr/MIME binary part/, 'LF line ends');

# Review round 1: blocks that do not follow a text line still count.
like(classify('multipart/mixed; boundary="b"',
        "--b\r\n" . ("X-Pad: x\r\n" x 31) . "Content-Type: application/zip; name=\"a.zip\"\r\n\r\nUEsDBA==\r\n--b--\r\n"),
    qr/MIME binary part/, 'a part header with 31 fields before Content-Type');
like(classify('multipart/mixed; boundary="b"',
        "--b\r\nContent-Type: text/plain\r\n\r\nforwarded\r\n"
        . "--b\r\nContent-Type: message/rfc822\r\n\r\nFrom: a\@example\r\nSubject: s\r\n"
        . "Content-Type: application/pdf; name=\"a.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b--\r\n"),
    qr/MIME binary part/, 'a binary message/rfc822 part inside a multipart');
like(classify('multipart/mixed; boundary=outer',
        "--outer\r\nContent-Type: multipart/mixed; boundary*=us-ascii''inner\r\n\r\n"
        . "--inner\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\r\nUEsDBA==\r\n--inner--\r\n--outer--\r\n"),
    qr/MIME binary part/, 'a nested boundary declared as boundary*=');
{
    my $suffix = "--b\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\r\nUEsDBA==\r\n--b--\r\n";
    local $config{binary_scan_bytes} = 1000;
    local $config{binary_scan_tail_bytes} = length($suffix) - 1;    # the tail starts inside "--b"
    my $text = "--b\r\nContent-Type: text/plain\r\n\r\n" . ("padding line\r\n" x 200) . $suffix;
    like(classify('multipart/mixed; boundary="b"', $text),
        qr/MIME binary part/, 'a part right after a delimiter cut by the scan window');
}
# Review round 2: a cut inside a field line, a signed wrapper over a cut
# window, and malformed field lines before Content-Type.
{
    my $part = "--b\r\nContent-Disposition: attachment; filename=\"a.zip\"\r\n"
        . "Content-Type: application/zip; name=\"a.zip\"\r\n\r\nUEsDBA==\r\n--b--\r\n";
    local $config{binary_scan_bytes} = 1000;
    local $config{binary_scan_tail_bytes} = length($part) - 10;    # the tail starts inside a field name
    my $text = "--b\r\nContent-Type: text/plain\r\n\r\n" . ("padding line\r\n" x 200) . $part;
    like(classify('multipart/mixed; boundary="b"', $text),
        qr/MIME binary part/, 'a part whose field line is cut by the scan window');
    my $signed = "--s\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n"
        . "--b\r\nContent-Type: text/plain\r\n\r\n" . ("padding line\r\n" x 200) . $part
        . "--s\r\nContent-Type: application/pgp-signature\r\n\r\nsig\r\n--s--\r\n";
    local $config{binary_scan_tail_bytes} = length($part) + 60;
    like(classify('multipart/signed; boundary="s"; protocol="application/pgp-signature"', $signed),
        qr/MIME binary part/, 'a signed article over a cut scan window');
}
like(classify('multipart/mixed; boundary="b"',
        "--b\r\nX Bad: v\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\r\nUEsDBA==\r\n--b--\r\n"),
    qr/MIME binary part/, 'a malformed field with a colon before Content-Type');

# A quoted boundary may start with a space (RFC 2046): "-- part" is a
# delimiter, not a text line, for the binary and the HTML checks.
like(classify('multipart/mixed; boundary=" part"',
        "-- part\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        . "-- part\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\r\nUEsDBA==\r\n-- part--\r\n"),
    qr/MIME binary part/, 'a binary part after a boundary starting with a space');
{
    local $hdr{__BODY__} = "-- part\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        . "-- part\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n-- part--\r\n";
    ok(mime_header_matches(qr#^Content-Type:[\t ]*text/html#im),
        'an HTML part after a boundary starting with a space');
}

# A message/rfc822 part inside a multipart is unwrapped: an attachment
# without Content-Type in the forwarded message is a binary.
my $forward = "--b\r\nContent-Type: text/plain\r\n\r\nsee below\r\n"
    . "--b\r\nContent-Type: message/rfc822\r\n\r\nFrom: a\@example\r\nSubject: s\r\n";
like(classify('multipart/mixed; boundary="b"', $forward
        . "Content-Disposition: attachment; filename=\"a.exe\"\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--b--\r\n"),
    qr/MIME attachment/, 'an attachment without Content-Type in a forwarded part');
like(classify('multipart/mixed; boundary="b"', $forward
        . "Content-Type: multipart/mixed; boundary=\"c\"\r\n\r\n"
        . "--c\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        . "--c\r\nContent-Disposition: attachment; filename=\"a.exe\"\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--c--\r\n--b--\r\n"),
    qr/MIME attachment/, 'an attachment in a forwarded multipart message');
is(classify('multipart/mixed; boundary="b"', $forward
        . "Content-Type: text/plain\r\n\r\nforwarded text\r\n--b--\r\n"),
    0, 'a forwarded text message is no binary');

# Review round 2 of the forwarded-part change.
is(classify('multipart/mixed; boundary="b"',
        "--b\r\nContent-Type: text/plain\r\n\r\nThanks\r\n-- \r\n"
        . "Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}\r\n--b--\r\n"),
    0, 'a pasted block after a "-- " signature separator stays text');
is(classify('multipart/signed; boundary="s"; protocol="application/pgp-signature"',
        "--s\r\nContent-Type: multipart/mixed; boundary=\"m\"\r\n\r\n"
        . "--m\r\nContent-Type: text/plain\r\n\r\nforwarded\r\n"
        . "--m\r\nContent-Type: message/rfc822\r\n\r\nFrom: a\@example\r\n"
        . "Content-Type: multipart/mixed; boundary=\"f\"\r\n\r\n"
        . "--f\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n"
        . "--f\r\nContent-Type: text/x-diff\r\nContent-Disposition: attachment; filename=\"fix.patch\"\r\n"
        . "Content-Transfer-Encoding: 7bit\r\n\r\n--- a\r\n+++ b\r\n--f--\r\n--m--\r\n"
        . "--s\r\nContent-Type: application/pgp-signature\r\n\r\nsig\r\n--s--\r\n"),
    0, 'a signed forward of a multipart message is split, not scanned whole');
is(classify('multipart/report; report-type=delivery-status; boundary="r"',
        "--r\r\nContent-Type: text/plain\r\n\r\nundeliverable\r\n"
        . "--r\r\nContent-Type: message/rfc822-headers\r\n\r\nFrom: a\@example\r\n"
        . "Content-Disposition: attachment; filename=\"a.bin\"\r\n"
        . "Content-Transfer-Encoding: base64\r\n--r--\r\n"),
    0, 'message/rfc822-headers is not unwrapped as a forwarded message');
{
    my ($open, $close) = ('', '');
    for my $i (1 .. 3) {
        $open .= "--n$i\r\nContent-Type: multipart/mixed; boundary=\"n" . ($i + 1) . "\"\r\n\r\n";
        $close = "--n$i--\r\n" . $close;
    }
    like(classify('multipart/mixed; boundary="n1"', $open
            . "--n4\r\nContent-Type: message/rfc822\r\n\r\nFrom: a\@example\r\n"
            . "Content-Type: multipart/mixed; boundary=\"x\"\r\n\r\n"
            . "--x\r\nContent-Disposition: attachment; filename=\"a.exe\"\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--x--\r\n--n4--\r\n" . $close),
        qr/MIME attachment/, 'a forwarded multipart past the nesting limit is scanned whole');
}

# A signature or key in a forwarded signed mail, or a key attachment, is
# text; a real attachment next to them still counts.
my $fwd_signed = "--b\r\nContent-Type: text/plain\r\n\r\nforwarded below\r\n"
    . "--b\r\nContent-Type: message/rfc822\r\n\r\nFrom: a\@example\r\n"
    . "Content-Type: multipart/signed; boundary=\"s\"; protocol=\"application/pgp-signature\"\r\n\r\n"
    . "--s\r\nContent-Type: text/plain\r\n\r\nsigned text\r\n"
    . "--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n"
    . "-----BEGIN PGP SIGNATURE-----\r\nx\r\n-----END PGP SIGNATURE-----\r\n--s--\r\n";
is(classify('multipart/mixed; boundary="b"', $fwd_signed . "--b--\r\n"), 0,
    'a forwarded signed mail is no binary');
is(classify('multipart/mixed; boundary="b"',
        "--b\r\nContent-Type: text/plain\r\n\r\nmy key\r\n"
        . "--b\r\nContent-Type: application/pgp-keys; name=\"key.asc\"\r\n"
        . "Content-Disposition: attachment; filename=\"key.asc\"\r\n\r\n"
        . "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\nx\r\n-----END PGP PUBLIC KEY BLOCK-----\r\n--b--\r\n"),
    0, 'a PGP key attachment is no binary');
for my $cte ("Content-Transfer-Encoding:\r\n base64\r\n", "Content-Transfer-Encoding: binary\r\n") {
    like(classify('multipart/mixed; boundary="b"',
            "--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
            . "--b\r\nContent-Type: application/pgp-keys; name=\"a.zip\"\r\n$cte\r\n"
            . "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\nUEsDBA==\r\n--b--\r\n"),
        qr/MIME binary part/, 'a "key" with armor first but a Base64 or binary encoding counts');
}
like(classify('multipart/mixed; boundary="b"', $fwd_signed
        . "--b\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\r\nUEsDBA==\r\n--b--\r\n"),
    qr/MIME binary part \(application\/zip\)/, 'a zip next to a forwarded signed mail is a binary');

done_testing();
