#!/usr/bin/perl
# A structured reason cut at its limit never ends inside an escape, and the
# audit analyzer reads it back.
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
    sub addhist   { return 1 }
    sub cancel    { return 1 }
    sub filesfor  { return '' }
    sub head      { return '' }
}

package main;
do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: " . ($@ || $!);

my $quoted = qr/\A"((?:[^"\\]|\\.)*)"\z/s;
my @reasons;
for my $ch ('\\', '"') {
    for my $at (236 .. 241) {
        my $reason = ('r' x $at) . $ch . ('x' x 20);
        my $q = policy_quoted_value($reason, 240);
        like($q, $quoted, "escape \\$ch at $at: a complete quoted value");
        ok(length($q) <= 242, "escape \\$ch at $at: within the bound");
        my ($inner) = $q =~ $quoted;
        (my $plain = defined $inner ? $inner : '') =~ s/\\(["\\])/$1/g;
        is($plain, substr($reason, 0, length $plain), "escape \\$ch at $at: a prefix of the reason");
        push @reasons, [$q, $plain];
    }
}
is(policy_quoted_value('a\\b"c', 0), '"a\\\\b\\"c"', 'no limit: everything escaped');
is(policy_quoted_value('r' x 300, 240), '"' . ('r' x 240) . '"', 'no escape: cut at the limit');

my ($python) = grep { -x } map { "$_/python3" } split /:/, $ENV{PATH};
SKIP: {
    skip 'python3 unavailable', 1 unless $python;
    my $dir = tempdir(CLEANUP => 1);
    open my $log, '>', "$dir/events" or die $!;
    print {$log} "cleanfeed_event action=reject rule=t$_ reason=$reasons[$_][0] peer_note=after\n"
        for 0 .. $#reasons;
    close $log or die $!;
    open my $pipe, '-|', $python, "$FindBin::Bin/../tools/cleanfeed-audit-analyzer.py",
        '--top', 100, "$dir/events" or die $!;
    my $summary = do { local $/; <$pipe> };
    close $pipe or die 'analyzer failed';
    my ($block) = $summary =~ /\[reasons\]\n(.*?)(?:\n\n|\z)/s;
    my %seen = map { /^\s*\d+  (.*)$/ ? ($1 => 1) : () } split /\n/, $block || '';
    my @missing = grep { !$seen{$_->[1]} } @reasons;
    is(scalar @missing, 0, 'the analyzer reads every cut reason back')
        or diag(join "\n", map { $_->[0] } @missing);
}

done_testing();
