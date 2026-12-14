#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
use FindBin;

BEGIN {
    $ENV{CLEANFEED_CONFIG_DIR} = '';
    package INN;
    sub syslog    { return 1 }
    sub newsgroup { return '' }
    sub addhist   { return 1 }
    sub cancel    { return 1 }
    sub filesfor  { return '' }
    sub head      { return '' }
}

package main;
our (%hdr, %state, %config, %Peer_Policies, %Hierarchy_Policies,
     %Bad_Cancel_Path, @groups, @followups, %status, %timer, $MIDhistory,
     $Runtime_Banner_Logged, $Last_Trim, $Last_Stats, $Last_Bad_Mtime_Check,
     $now, $Cleanfeed_Bootstrap_OK);

do "$FindBin::Bin/../cleanfeed"
    or die "Cannot load cleanfeed: " . ($@ || $!);

$config{$_} = '' for qw(statfile html_statfile metrics_status_file
                        metrics_csv_file debug_batch_directory);
$config{policy_enabled} = 0;
$config{long_line_mode} = 'off';
$config{malformed_encoding_check} = 0;
$config{binary_byte_profile_enabled} = 0;
$config{path_sanity_enabled} = 0;
$config{anomaly_rate_enabled} = 0;
$config{bad_rate_reload} = 0;
$config{timer_info} = 0;
%Peer_Policies = ();
%Hierarchy_Policies = ();
$Cleanfeed_Bootstrap_OK = 1;
$Runtime_Banner_Logged = 1;
$Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = $now = time;
ensure_mid_history();

my $serial = 0;
sub control_article {
    my ($control, %extra) = @_;
    $serial++;
    return (
        __BODY__ => "control message body\r\n",
        __LINES__ => 1,
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        'Injection-Info' => '',
        'X-Trace' => '',
        'NNTP-Posting-Host' => '',
        Path => 'peer.example!not-for-mail',
        Newsgroups => 'comp.misc',
        'Followup-To' => '',
        'Message-ID' => "<ctl-$serial\@example.invalid>",
        From => 'admin@example.invalid',
        Subject => "cmsg $control",
        Control => $control,
        %extra,
    );
}

sub filter_control {
    %hdr = control_article(@_);
    return filter_art();
}

# innd recognises control verbs regardless of case (strncasecmp for cancel,
# controlchan lowercases the verb), so a mixed-case verb must meet the same
# checks as the lowercase one.
my @cases = (
    { name => 'bad cancel path', control => 'cancel <t1@example.invalid>',
      expect => qr/Cancel with rogue\.example in path/,
      extra => { Path => 'peer.example!rogue.example!not-for-mail' },
      variants => [ 'Cancel <t1@example.invalid>', 'CANCEL <t1@example.invalid>' ] },
    { name => 'user cancel', control => 'cancel <t2@example.invalid>',
      expect => qr/User-issued cancel/, flag => 'block_user_cancels',
      variants => [ 'Cancel <t2@example.invalid>', 'CaNcEl <t2@example.invalid>' ] },
    { name => 'late cancel', control => 'cancel <t3@example.invalid>',
      expect => qr/Cancel for rejected article/, flag => 'block_late_cancels',
      variants => [ 'Cancel <t3@example.invalid>', 'CANCEL <t3@example.invalid>' ] },
    { name => 'cancel with Supersedes', control => 'cancel <t4@example.invalid>',
      expect => qr/Cancel with Supersedes header/,
      extra => { Supersedes => '<old4@example.invalid>' },
      variants => [ 'Cancel <t4@example.invalid>', 'CANCEL <t4@example.invalid>' ] },
    { name => 'Big 8 newgroup source', control => 'newgroup comp.example.new',
      expect => qr/Big 8 newgroup message from wrong address/,
      extra => { Approved => 'admin@example.invalid' },
      variants => [ 'Newgroup comp.example.new', 'NEWGROUP comp.example.new' ] },
    { name => 'unapproved rmgroup', control => 'rmgroup alt.example.old',
      expect => qr/Unapproved rmgroup message/,
      variants => [ 'Rmgroup alt.example.old', 'RmGroup alt.example.old' ] },
    { name => 'poison newgroup', control => 'newgroup alt.binaires.example',
      expect => qr/Newgroup for poison group alt\.binaires\.example/,
      extra => { Approved => 'admin@example.invalid' },
      variants => [ 'Newgroup alt.binaires.example', 'NEWGROUP alt.binaires.example' ] },
    { name => 'obsolete version', control => 'version',
      expect => qr/Obsolete version control message/,
      variants => [ 'Version', 'VERSION' ] },
    { name => 'obsolete sendsys', control => 'sendsys',
      expect => qr/Obsolete sendsys control message/,
      variants => [ 'SendSys', 'SENDSYS' ] },
    { name => 'unwanted ihave', control => 'ihave <x@example.invalid>',
      expect => qr/Unwanted ihave control message/,
      variants => [ 'IHave <x@example.invalid>', 'IHAVE <x@example.invalid>' ] },
    { name => 'unwanted sendme', control => 'sendme <x@example.invalid>',
      expect => qr/Unwanted sendme control message/,
      variants => [ 'Sendme <x@example.invalid>', 'SENDME <x@example.invalid>' ] },
);

%Bad_Cancel_Path = ('rogue.example' => 1);
$MIDhistory->add('<t3@example.invalid>');
for my $case (@cases) {
    my $flag = $case->{flag} || '';
    local $config{block_user_cancels} = $flag eq 'block_user_cancels' ? 1 : 0;
    local $config{block_late_cancels} = $flag eq 'block_late_cancels' ? 1 : 0;
    my %extra = %{ $case->{extra} || {} };

    my $want = filter_control($case->{control}, %extra);
    like($want, $case->{expect}, "$case->{name}: lowercase verb is rejected");
    for my $variant (@{ $case->{variants} }) {
        is(filter_control($variant, %extra), $want,
            "$case->{name}: '$variant' is rejected like the lowercase verb");
    }
}

# innd passes the Control field as received, folded or padded, and
# controlchan unfolds it before it acts (Mail::Header), so every check must
# meet the folded field like the plain one.
for my $case (@cases) {
    my $flag = $case->{flag} || '';
    local $config{block_user_cancels} = $flag eq 'block_user_cancels' ? 1 : 0;
    local $config{block_late_cancels} = $flag eq 'block_late_cancels' ? 1 : 0;
    my %extra = %{ $case->{extra} || {} };
    my $want = filter_control($case->{control}, %extra);
    is(filter_control("\r\n $case->{control}", %extra), $want,
        "$case->{name}: folded before the verb");
    next unless $case->{control} =~ / /;
    (my $inner = $case->{control}) =~ s/ /\r\n\t/;
    is(filter_control($inner, %extra), $want, "$case->{name}: folded after the verb");
}
{
    local $config{block_late_cancels} = 1;
    like(filter_control('cancel <t3@EXAMPLE.INVALID> '), qr/Cancel for rejected article/,
        'late cancel: a domain in capitals and a trailing space');
}
# innd skips white space between Path entries; so must the path lists.
for my $path ("peer.example! rogue.example !not-for-mail",
              "peer.example!\r\n rogue.example!not-for-mail") {
    like(filter_control('cancel <t9@example.invalid>', Path => $path),
        qr/Cancel with rogue\.example in path/, 'bad cancel path with white space in Path');
}

# Each control check reports its documented reason code, and the
# Supersedes check does not take its code from the verb's spelling.
my $approved = { Approved => 'admin@example.invalid' };
my $supersedes = { Supersedes => '<old@example.invalid>' };
for my $code_case (
    [ 'newgroup comp.example.new', $approved, 'CF-CONTROL-BIG8-SOURCE' ],
    [ 'rmgroup alt.example.old', {}, 'CF-CONTROL-UNAPPROVED' ],
    [ 'newgroup alt.binaires.example', $approved, 'CF-CONTROL-POISON-GROUP' ],
    [ 'version', {}, 'CF-CONTROL-OBSOLETE' ],
    [ 'ihave <x@example.invalid>', {}, 'CF-CONTROL-INVALID' ],
    [ 'checkgroups', $supersedes, 'CF-SUPERSEDES' ],
    [ 'html', $supersedes, 'CF-SUPERSEDES' ],
    [ 'md5', $supersedes, 'CF-SUPERSEDES' ],
) {
    my ($control, $extra, $code) = @$code_case;
    like(filter_control($control, %$extra), qr/^\[\Q$code\E\] /,
        "'$control'" . (%$extra ? ' with ' . join(',', keys %$extra) : '')
        . " is $code");
}

# An unrelated control verb is still accepted whatever its case.
is(filter_control('checkgroups'), '', 'checkgroups is accepted');
is(filter_control('CheckGroups'), '', 'CheckGroups is accepted');

done_testing();
