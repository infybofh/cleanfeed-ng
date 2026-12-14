#!/usr/bin/perl
# Regression tests for the linear body scans of fix/cf-binary-scan-speed:
# line_exceeds_limit() with the default 1 MB limit (Perl before 5.38 refuses
# regex quantifiers above 32766 or 65534) and its rules against the previous
# line-by-line loop, and yenc_marker_lines() keeping one entry per line.
use strict;
use warnings;
use Test::More;
use Time::HiRes ();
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
our (%hdr, %state, %config);

do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: $@ $!";

# The rules of the previous implementation, one line at a time.
sub reference_exceeds {
    my ($text, $limit, $prefix) = @_;
    return 0 if !$limit || !defined($text);
    $prefix ||= 0;
    return 0 if length($text) + $prefix <= $limit;
    my $line_start = 0;
    while (1) {
        my $newline = index($text, "\n", $line_start);
        if ($newline < 0) {
            return $prefix + length($text) - $line_start > $limit ? 1 : 0;
        }
        my $bytes = $prefix + $newline - $line_start;
        $bytes-- if $newline > $line_start and substr($text, $newline - 1, 1) eq "\r";
        return 1 if $bytes > $limit;
        $prefix = 0;
        $line_start = $newline + 1;
    }
}

# Default limit, multi-line body over 1 MB.
my $limit = 1048576;
my $big = ("x" x 126 . "\r\n") x 8400;    # 1075200 bytes of short lines
my $r = eval { line_exceeds_limit($big, $limit, 0) };
is($@, '', 'default limit on a body over 1 MB does not die');
is($r, 0, 'short lines over 1 MB are within the default limit');
is(line_exceeds_limit("a\r\n" . ("y" x ($limit + 1)) . "\r\n", $limit, 0), 1,
   'one line of limit + 1 bytes is too long');
is(line_exceeds_limit("a\r\n" . ("y" x $limit) . "\r\n" . ("z" x 10), $limit, 0), 0,
   'a line of exactly the limit before CR LF is not too long');
is(line_exceeds_limit("a\n" . ("y" x $limit) . "\r", $limit, 0), 1,
   'a CR at the very end of unterminated text counts');

# The same answers as the previous loop on random bodies.
srand(20261214);
my @alpha = ("a", "a", "a", "\r", "\n", "\r\n");
my $diff = 0;
for my $case (1 .. 3000) {
    my $text = join '', map { $alpha[int rand @alpha] } 1 .. (1 + int rand 60);
    my $l = 1 + int rand 12;
    my $p = int rand 4;
    my ($got, $want) = (line_exceeds_limit($text, $l, $p), reference_exceeds($text, $l, $p));
    if (($got ? 1 : 0) != $want) {
        $diff++;
        diag(sprintf 'limit=%d prefix=%d text=%s got=%d want=%d', $l, $p, unpack('H*', $text), $got, $want)
            if $diff <= 5;
    }
}
is($diff, 0, 'same verdict as the line-by-line loop on 3000 random bodies');

# yenc_marker_lines(): at most one entry per line, only after blank text.
sub markers {
    my ($body) = @_;
    %state = ();
    $hdr{__BODY__} = $body;
    return yenc_marker_lines();
}
is(scalar @{markers("=ybegin =ybegin =ybegin\n")->{begin}}, 1,
   'one entry for a line with three markers');
is(scalar @{markers("x =ybegin line=128 size=3 name=a\n")->{begin}}, 0,
   'no entry when text comes before the marker');
my $m = markers(" \t=ybegin line=128 size=3 name=a\r\n=ypart begin=1 end=3\r\nabc\r\n=yend size=3\r\n");
is_deeply([map { scalar @{$m->{$_}} } qw(begin part end)], [1, 1, 1], 'one entry per marker line');
is($m->{begin}[0][2], '=ybegin line=128 size=3 name=a', 'the line ends before its CR');
is($m->{begin}[0][1], " \t", 'the blank text before the marker is kept');
# Before the fix every token stored a copy of the whole line (here 5000
# copies of 40 kB); keep it small enough to fail, not to exhaust memory.
is(scalar @{markers(("=ybegin " x 5000) . "\r\n")->{begin}}, 1,
   'a 40 kB line of =ybegin tokens gives one entry');

# The scan ends at a second "=ybegin" line; before the fix it stored all
# 1000 lines of such a body.
$m = markers("=ybegin\r\n" x 1000);
is(scalar @{$m->{begin}}, 2, '1000 =ybegin lines: the scan ends at the second');
$m = markers(("=yend size=1\r\n" x 50) . "=ybegin line=128 size=3 name=a\r\n=yend size=3\r\n");
is($m->{begin}[0][2], '=ybegin line=128 size=3 name=a', 'repeated =yend lines do not hide a later =ybegin');
is_deeply([map { $_->[2] } @{$m->{end}}], ['=yend size=1', '=yend size=3'],
    'of 51 =yend lines the first and the last are kept');

# Any =ybegin line is a yEnc binary; a second one drops the file name, so a
# decoy image name cannot carry the real file into an image group.
sub classify {
    my ($body) = @_;
    %state = (lines => 20);
    %hdr = (Newsgroups => 'comp.misc', 'Content-Type' => 'text/plain', __BODY__ => $body);
    return is_binary();
}
is(classify("=ybegin line=128 size=3 name=photo.jpg\r\nabc\r\n=yend size=3\r\n"),
    'yEnc encoded', 'one yEnc block');
is($state{file_extension}, 'jpg', 'its name gives the file type');
is(classify("=ybegin line=128 size=3 name=photo.jpg\r\nabc\r\n=yend size=3\r\n"
        . "=ybegin line=128 size=3 name=payload.exe\r\nabc\r\n=yend size=3\r\n"),
    'yEnc with repeated =ybegin', 'a decoy block before the real file');
ok(!defined $state{file_extension}, 'no file type after a second =ybegin');
is(classify("=YBEGIN line=128 size=3 name=a.jpg\r\n=ybegin line=128 size=3 name=b.exe\r\n"),
    'yEnc with repeated =ybegin', 'a second =ybegin in the other case');
is(classify("=ybegin\r\ndata\r\n"), 'yEnc encoded', 'a bare =ybegin line is a yEnc binary');
is(classify("\r=ybegin\r\n\r=ybegin\r\n=ybegin line=128 size=3 name=a.bin\r\nabc\r\n=yend size=3\r\n"),
    'yEnc encoded', 'lines with a CR before =ybegin do not end the scan');
is(classify("=ybegin line=128 size=3 name=photo.jpg\r\n\r=ybegin\r\n"
        . "=ybegin line=128 size=3 name=payload.exe\r\n"),
    'yEnc with repeated =ybegin', 'a CR line between a decoy and the real file');
is(classify("> =ybegin line=128 size=3 name=a.bin\r\n"), 0, 'a quoted =ybegin line is text');

# $spacecom ("www example com"): the separators and the name share no
# character, so a run of digits after "www" fails at once.  Before the fix
# 3000 digits before a "com" the pattern cannot reach (a letter between)
# took far longer than the limit here.
{
    our $spacecom;
    like('visit www example com today', qr/$spacecom/, 'spaced www name com');
    like('see www_example_com', qr/$spacecom/, 'underscores as separators');
    unlike('www.example.com', qr/$spacecom/, 'a plain host name is not spaced');
    my $text = 'www' . ('1' x 3000) . '!xcom';
    my $t0 = Time::HiRes::time();
    my $matched = $text =~ /$spacecom/ ? 1 : 0;
    my $took = Time::HiRes::time() - $t0;
    is($matched, 0, 'www and 3000 digits: no match');
    cmp_ok($took, '<', 2, 'www and 3000 digits: under 2 seconds');
}

done_testing();
