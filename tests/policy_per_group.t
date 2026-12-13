#!/usr/bin/perl
# Each destination group of a crosspost is checked against its own merged
# policy and mode; the strictest outcome wins.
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
our (%hdr, %state, %config, %Peer_Policies, %Hierarchy_Policies, @groups, %status);

do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: $@ $!";

$config{policy_enabled} = 1;
$config{policy_mode} = 'audit';
$config{policy_default_max_bytes} = 0;
$config{policy_default_allow_binary} = 1;
$config{policy_log_matches} = 0;
$config{metrics_enabled} = 0;

sub run_policy {
    my (@g) = @_;
    @groups = @g;
    %state = (peer => 'peer.example', article_bytes => 200, lines => 3);
    %hdr = (Newsgroups => join(',', @g), 'Message-ID' => '<p@example>', __BODY__ => 'x' x 200);
    %status = (audited => 0, quarantined => 0);
    my $r = apply_policy_engine();
    return (defined $r ? $r : '', $status{audited}, $status{quarantined});
}

%Peer_Policies = ();
%Hierarchy_Policies = (
    '^example\.' => { mode => 'off', max_bytes => 0 },
    '^example\.alpha$' => { mode => 'reject', max_bytes => 10 },
);
my ($r) = run_policy('example.alpha', 'example.zulu');
like($r, qr/CF-POLICY-SIZE/, 'a size limit on one group survives a later general group');
($r) = run_policy('example.zulu', 'example.alpha');
like($r, qr/CF-POLICY-SIZE/, 'in either order');
($r) = run_policy('example.zulu');
is($r, '', 'the general group alone has no limit');
($r) = run_policy('example.alpha');
like($r, qr/CF-POLICY-SIZE/, 'the limited group alone');

# A group's mode applies only to its own limit.
%Hierarchy_Policies = (
    '^audit\.' => { mode => 'audit', max_bytes => 10 },
    '^strict\.' => { mode => 'reject', max_bytes => 1000 },
);
my ($r2, $audited) = run_policy('audit.one', 'strict.one');
is($r2, '', 'a reject group within its limit does not reject an audit-only violation');
is($audited, 1, 'the audit group still audits');

%Hierarchy_Policies = (
    '^quiet\.' => { mode => 'quarantine', max_bytes => 10 },
    '^loud\.' => { mode => 'audit', max_bytes => 10 },
);
my ($r3, $a3, $q3) = run_policy('loud.one', 'quiet.one');
is($r3, '', 'quarantine and audit accept');
is($q3, 1, 'the stricter quarantine wins');
is($a3, 0, 'and is counted once');

# Review round 1: a suppressed rejection leaves the other groups' matches,
# and a rule counts once per article.
{
    our %policy_rule_count;
    $config{metrics_enabled} = 1;
    $config{metrics_by_rule} = 1;
    no warnings 'redefine';
    local *main::local_filter_reject = sub { return 0 };
    %Hierarchy_Policies = (
        '^strict\.' => { mode => 'reject', max_bytes => 10 },
        '^quiet\.' => { mode => 'quarantine', max_bytes => 10 },
        '^loud\.' => { mode => 'audit', max_bytes => 10 },
    );
    %policy_rule_count = ();
    my ($rr, $ra, $rq) = run_policy('strict.one', 'quiet.one');
    is($rr, '', 'a suppressed rejection accepts');
    is($rq, 1, 'the quarantine group still counts');
    %policy_rule_count = ();
    run_policy('loud.one', 'quiet.one');
    is($policy_rule_count{'policy.size'}, 1, 'policy.size counts once for two groups');
    $config{metrics_enabled} = 0;
}

# Peer policies still apply to every group; without groups the peer policy.
%Peer_Policies = ('^peer\.example$' => { mode => 'reject', max_bytes => 10 });
%Hierarchy_Policies = ('^big\.' => { max_bytes => 0 });
($r) = run_policy('big.one', 'misc.one');
like($r, qr/CF-POLICY-SIZE/, 'a group without its own limit keeps the peer limit');
($r) = run_policy('big.one');
is($r, '', 'a group that lifts the peer limit');
($r) = run_policy();
like($r, qr/CF-POLICY-SIZE/, 'no groups: the peer policy');

# The byte-profile scope "policy" looks at every destination.
%Peer_Policies = ();
%Hierarchy_Policies = (
    '^text\.' => { mode => 'audit', allow_binary => 0 },
    '^bin\.' => { mode => 'audit', allow_binary => 1 },
    '^off\.' => { mode => 'off', allow_binary => 0 },
);
$config{binary_byte_profile_scope} = 'policy';
@groups = ('bin.one', 'text.one');
ok(binary_byte_profile_in_scope(), 'byte profile: a text destination forbids binary data');
@groups = ('text.one', 'bin.one');
ok(binary_byte_profile_in_scope(), 'in either order');
@groups = ('bin.one', 'off.one');
ok(!binary_byte_profile_in_scope(), 'byte profile: a policy that is off does not count');

done_testing();
