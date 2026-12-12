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
}
package main;
our (%config, %Restricted_Groups);
do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: $@ $!";

get_config();
ok(validate_configuration(), 'shipped configuration validates');

local $config{maxgroups} = -1;
ok(!validate_configuration(), 'negative integer is rejected');

get_config();
local $config{bin_allowed} = '(';
ok(!validate_configuration(), 'invalid regular expression is rejected');

get_config();
local $config{MD5RateCutoff} = 10;
local $config{MD5RateCeiling} = 5;
ok(!validate_configuration(), 'cutoff above ceiling is rejected');

# Counts are clamped at the ceiling, so a cutoff equal to it never fires.
for my $case ([4, 1, 'below'], [5, 0, 'equal to'], [6, 0, 'above']) {
    my ($cut, $ok, $what) = @$case;
    for my $prefix (qw(MD5 PHL PHN PHR FSL)) {
        get_config();
        $config{"${prefix}RateCutoff"} = $cut;
        $config{"${prefix}RateCeiling"} = 5;
        is(validate_configuration() ? 1 : 0, $ok,
            "${prefix}RateCutoff $what ${prefix}RateCeiling");
    }
    for my $key (qw(supersedes_max_faq supersedes_max_unmoderated
            supersedes_max_moderated supersedes_max_all_moderated
            supersedes_max_unknown_active)) {
        get_config();
        $config{supersedes_ceiling} = 5;
        $config{$_} = 1 for qw(supersedes_max_faq
            supersedes_max_unmoderated supersedes_max_moderated
            supersedes_max_all_moderated supersedes_max_unknown_active);
        $config{$key} = $cut;
        my @logged;
        no warnings 'redefine';
        local *INN::syslog = sub { push @logged, "@_"; return 1 };
        ok(validate_configuration(), "$key $what supersedes_ceiling still validates");
        is((grep { /^W .*\Q$key\E.*never/ } @logged) ? 0 : 1, $ok,
            "$key $what supersedes_ceiling: warning only when it cannot fire");
    }
}

get_config();
local $config{group_class_cache_entries} = 65537;
ok(!validate_configuration(), 'group classification cache is bounded');

get_config();
local $config{group_class_cache_enabled} = 2;
ok(!validate_configuration(), 'group classification cache switch is boolean');

get_config();
local $config{anomaly_window} = 0;
ok(!validate_configuration(), 'anomaly_window 0 is rejected while rate anomalies are on');
ok(eval { my @f = rate_anomaly_findings(); 1 }, 'rate_anomaly_findings does not die on anomaly_window 0')
    or diag $@;

get_config();
local $config{anomaly_rate_enabled} = 0;
local $config{anomaly_window} = 0;
ok(validate_configuration(), 'anomaly_window 0 is allowed while rate anomalies are off');

done_testing();
