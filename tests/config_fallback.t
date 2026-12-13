#!/usr/bin/perl
# A cleanfeed.local that fails to load or to validate leaves the previous
# settings, restricted groups, policy tables and hooks in effect (the
# built-in ones at the first load).
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

BEGIN {
    $ENV{CLEANFEED_CONFIG_DIR} = '';
    package INN;
    sub syslog { push @main::Logged, $_[1]; return 1 }
    sub newsgroup { return '' }
}
package main;
our (@Logged, %config, %Restricted_Groups, %Peer_Policies, %Hierarchy_Policies,
     $config_dir, $Local_Conf_Err, $Local_Config_Loaded, %Config_Input_Digest);
do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: $@ $!";

my $dir = tempdir(CLEANUP => 1);
$config_dir = $dir;
sub local_file {
    my ($text) = @_;
    open my $fh, '>', "$dir/cleanfeed.local" or die $!;
    print {$fh} $text;
    close $fh or die $!;
}

# First load, invalid: the built-in settings.
%config = ();
local_file(<<'CF');
%config_local = (maxgroups => -1, verbose => 0);
%Peer_Policies = ('^bad\.peer$' => { mode => 'reject' });
CF
get_config();
is($Local_Conf_Err, 1, 'first load: the validation error is reported');
is($config{maxgroups}, 14, 'first load: the built-in maxgroups');
is($config{verbose}, 1, 'first load: no other value of the failed file');
is(scalar keys %Peer_Policies, 0, 'first load: no policy table of the failed file');

# A valid file.
local_file(<<'CF');
%config_local = (maxgroups => 20);
$Restricted_Groups{local} = '^local\.';
%Peer_Policies = ('^good\.peer$' => { mode => 'audit' });
sub local_filter_last { return 'good hook' }
CF
get_config();
is($Local_Conf_Err, 0, 'a valid file loads');
my $valid_digest = $Config_Input_Digest{'cleanfeed.local'};
is($config{maxgroups}, 20, 'its setting is used');
ok(exists $Restricted_Groups{local}, 'its restricted group is used');

# A reload with values that fail validation keeps the valid file in effect.
local_file(<<'CF');
%config_local = (maxgroups => -1, verbose => 0);
$Restricted_Groups{other} = '^other\.';
%Peer_Policies = ('^bad\.peer$' => { mode => 'reject' });
sub local_filter_last { return 'bad hook' }
CF
get_config();
is($Local_Conf_Err, 1, 'invalid reload: the error is reported');
is($config{maxgroups}, 20, 'invalid reload: the previous maxgroups');
is($config{verbose}, 1, 'invalid reload: no other value of the failed file');
ok(exists $Restricted_Groups{local} && !exists $Restricted_Groups{other},
    'invalid reload: the previous restricted groups');
ok(exists $Peer_Policies{'^good\.peer$'} && !exists $Peer_Policies{'^bad\.peer$'},
    'invalid reload: the previous policy table');
is(local_filter_last(), 'good hook', 'invalid reload: the previous hook');
is($Local_Config_Loaded, 0, 'invalid reload: the file counts as not loaded');
is($Config_Input_Digest{'cleanfeed.local'}, $valid_digest,
    'invalid reload: the fingerprint input is the valid file');

# A file that dies after setting values contributes none of them.
local_file(<<'CF');
%config_local = (maxgroups => 30);
die "broken\n";
CF
get_config();
is($Local_Conf_Err, 1, 'a dying file is reported');
is($config{maxgroups}, 20, 'a dying file: the previous maxgroups');
is($Config_Input_Digest{'cleanfeed.local'}, $valid_digest,
    'a dying file: the fingerprint input is the valid file');

# local_config() that dies is caught and reported.
local_file(<<'CF');
%config_local = (maxgroups => 40);
sub local_config { die "local_config broke\n" }
CF
@Logged = ();
my $ok = eval { get_config(); 1 };
ok($ok, 'a dying local_config() does not escape get_config()');
is($Local_Conf_Err, 1, 'and is reported');
ok((grep { /local_config\(\) in .* failed/ } @Logged), 'with its own log line');
is($config{maxgroups}, 20, 'a dying local_config(): the previous maxgroups');

done_testing();
