#!/usr/bin/perl
# cleanfeed-admin.pl --check-config must check each list the way cleanfeed
# reads it.
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

my $admin = "$FindBin::Bin/../cleanfeed-admin.pl";

sub write_file {
    my ($path, $text) = @_;
    open my $fh, '>', $path or die "$path: $!";
    print $fh $text;
    close $fh;
}

sub check_config {
    my ($dir) = @_;
    open my $fh, '-|', $^X, $admin, '--config-dir', $dir, '--check-config'
        or die "cannot run $admin: $!";
    my $out = do { local $/; <$fh> };
    close $fh;
    return wantarray ? ($out, $? >> 8) : $out;
}

# A list that exists but cannot be opened is an error, as for cleanfeed,
# which then loads nothing from it.  A Unix socket stands in for an
# unreadable file: open() fails on it even for root.
{
    require IO::Socket::UNIX;
    my $dir = tempdir(CLEANUP => 1);
    my $sock = IO::Socket::UNIX->new(Local => "$dir/bad_from", Listen => 1)
        or die "socket: $!";
    write_file("$dir/bad_subject", "^Plain\$\n");
    my ($out, $exit) = check_config($dir);
    like($out, qr/^Result: ERROR$/m, 'an unopenable list makes the result an error');
    like($out, qr/^  cannot read \Q$dir\E\/bad_from: /m, 'the unopenable list is named');
    is($exit, 1, 'an unopenable list makes the check fail');
}

# cleanfeed ignores a regex list of more than external_regex_max_count
# (default 5000) alternatives; the checker warns about it.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/bad_subject", join('', map { "^s$_\$\n" } 1 .. 5000));
    write_file("$dir/bad_from", join('', map { "^f$_\$\n" } 1 .. 5001));
    my $out = check_config($dir);
    like($out, qr/^  bad_from has 5001 alternatives; cleanfeed ignores it above external_regex_max_count \(default 5000\)$/m,
        '5001 alternatives are reported');
    unlike($out, qr/bad_subject has \d+ alternatives/, '5000 alternatives are not reported');
}

# The checker counts alternatives as cleanfeed's loader does: a rule ending
# in a literal \| keeps its separator, and legacy pipes at a line's ends are
# not rules.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/bad_subject", "^Newsletter\\|\n" . join('', map { "^s$_\$\n" } 1 .. 4999));
    write_file("$dir/bad_from", join('', map { "|^f$_\$|\n" } 1 .. 5000));
    my $out = check_config($dir);
    like($out, qr/^  bad_subject has 5001 alternatives;/m,
        'a rule ending in a literal pipe is counted with its separator');
    unlike($out, qr/bad_from has \d+ alternatives/,
        'pipes at the ends of lines are not counted as alternatives');
}

{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/bad_hosts", "reader1.example.net\n^reader[0-9]+\\.example\\.net\$\n");
    my $out = check_config($dir);
    like($out, qr/bad_hosts entry '\^reader\[0-9\]\+\\\.example\\\.net\$' looks like a regex/,
        'regex syntax in an exact-token list is reported');
    unlike($out, qr/reader1\.example\.net' looks like a regex/,
        'a plain host name is not reported');
}

# A " #" in a regex list line is part of the regex now: warn about it.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/bad_subject", "^Offer [0-9]+\$  # old trailing comment\n^Plain\$\n");
    my $out = check_config($dir);
    like($out, qr/bad_subject rule '\^Offer \[0-9\]\+\$  # old trailing comment' contains ' #'/,
        'a trailing comment in a regex file is reported');
    unlike($out, qr/'\^Plain\$' contains/, 'a rule without " #" is not reported');
}

# --test-article reports the reason codes cleanfeed itself uses.
{
    my $dir = tempdir(CLEANUP => 1);
    my $path = join('!', map { "h$_.example" } 1 .. 101) . '!x!';
    write_file("$dir/art", "Path: $path\nContent-Type: multipart/mixed\n\n"
        . "  begin 0644 a.bin\nM\nend\n");
    open my $fh, '-|', $^X, $admin, '--config-dir', $dir, '--test-article', "$dir/art"
        or die "cannot run $admin: $!";
    my $out = do { local $/; <$fh> };
    close $fh;
    like($out, qr/^  CF-BINARY-UUENCODE$/m, 'indented uuencode with a 4-digit mode');
    like($out, qr/^  CF-MIME-BOUNDARY-MISSING$/m, 'multipart without boundary');
    like($out, qr/^  CF-PATH-HOP-COUNT$/m, 'too many Path hops');
    like($out, qr/^  CF-PATH-EMPTY-TOKEN$/m, 'empty Path token');
    unlike($out, qr/CF-(?:MALFORMED-ENCODING|LONG-LINE|PATH-SANITY)\b/, 'no codes cleanfeed does not use');
}

done_testing();
