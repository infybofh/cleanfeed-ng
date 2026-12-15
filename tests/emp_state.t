#!/usr/bin/perl
# EMP rate-limit state: PHR Path fallback keys, restored history decay and
# the EMP dump file.
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

BEGIN {
    $ENV{CLEANFEED_CONFIG_DIR} = '';
    package INN;
    sub syslog {
        push @main::Captured_Syslog, [ @_ ];
        return 1;
    }
    sub newsgroup { return '' }
    sub addhist   { return 1 }
    sub cancel    { return 1 }
    sub filesfor  { return '' }
    sub head      { return '' }
}

package main;
our (@Captured_Syslog, %hdr, %config, %Peer_Policies, %Hierarchy_Policies,
     $MD5history, $PHLhistory, $PHNhistory, $PHRhistory, $FSLhistory,
     $Runtime_Banner_Logged, $Last_Trim, $Last_Stats, $Last_Bad_Mtime_Check);

do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: " . ($@ || $!);

my $tmp = tempdir(CLEANUP => 1);

sub logged {
    my ($level, $re) = @_;
    return scalar grep { $_->[0] eq $level and $_->[1] =~ $re } @Captured_Syslog;
}

# PHR with phr_aggressive: articles without a posting host are keyed by the
# right-most FQDN of the Path.  A bare .POSTED marker is no identity.
{
    get_config();
    $config{$_} = '' for qw(statfile html_statfile metrics_status_file
        metrics_csv_file debug_batch_directory);
    $config{$_} = 0 for qw(policy_enabled malformed_encoding_check
        binary_byte_profile_enabled path_sanity_enabled anomaly_rate_enabled
        block_late_cancels do_md5 do_phl do_phn do_fsl do_scoring_filter
        timer_info);
    $config{long_line_mode} = 'off';
    $config{do_phr} = 1;
    $config{phr_aggressive} = 1;
    $config{flood_groups} = '^misc\.flood\.test$';
    clear_group_class_cache();
    local %Peer_Policies = ();
    local %Hierarchy_Policies = ();
    $Runtime_Banner_Logged = 1;
    $Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

    my $n = 0;
    my $post = sub {
        my ($path) = @_;
        $n++;
        %hdr = (
            From => "poster$n\@example.invalid",
            Subject => "flood test $n",
            Newsgroups => 'misc.flood.test',
            'Message-ID' => "<phr-$n\@example.invalid>",
            Path => $path,
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            __BODY__ => "Body of article $n.\n",
            __LINES__ => 1,
        );
        return filter_art();
    };

    local $PHRhistory = Cleanfeed::RateLimit->new();
    $PHRhistory->init(2, 80, 3600);
    my @verdicts = map { $post->("hub.example!inj$_.example!.POSTED!not-for-mail") } 1 .. 6;
    is(scalar(grep { $_ ne '' } @verdicts), 0,
        'distinct injectors behind a bare .POSTED marker are not rejected');
    is($PHRhistory->value('.posted'), 0,
        'a bare .POSTED marker is not a shared PHR key');

    $PHRhistory = Cleanfeed::RateLimit->new();
    $PHRhistory->init(2, 80, 3600);
    @verdicts = map { $post->('hub.example!relay.example!inj1.example!not-for-mail') } 1 .. 3;
    is_deeply([ map { $_ ne '' ? 1 : 0 } @verdicts ], [ 0, 0, 1 ],
        'repeated posts from one injector still trip PHR');
    like($verdicts[2], qr/\[CF-EMP-PHR\]/, 'the PHR reject code is used');

    $PHRhistory = Cleanfeed::RateLimit->new();
    $PHRhistory->init(2, 80, 3600);
    @verdicts = map { $post->('hub.example!inj1.example!.POSTED.192.0.2.7!not-for-mail') } 1 .. 3;
    is_deeply([ map { $_ ne '' ? 1 : 0 } @verdicts ], [ 0, 0, 1 ],
        'a .POSTED.<address> source is still counted');
}

# Restored history: decay due for the time since the dump applies before
# new hits.
{
    get_config();
    $config{do_emp_dump} = 1;
    $config{emp_dump_file} = "$tmp/decay.dump";
    local ($PHLhistory, $PHNhistory, $PHRhistory, $FSLhistory);
    local $MD5history = Cleanfeed::RateLimit->new();
    $MD5history->init(5, 85, 7200);
    $MD5history->{history} = {
        aged  => [ 5, time - 90000 ],
        fresh => [ 5, time ],
    };
    dump_emp();
    $MD5history->{history} = {};
    restore_emp();
    is($MD5history->add('aged'), 0,
        'an aged restored entry at the threshold does not trip on the next add');
    is($MD5history->add('fresh'), 1,
        'a fresh restored entry at the threshold trips on the next add');
}

# The dump replaces the old file only after a complete write.
{
    get_config();
    $config{do_emp_dump} = 1;
    my $file = $config{emp_dump_file} = "$tmp/emp.dump";
    local ($PHLhistory, $PHNhistory, $PHRhistory, $FSLhistory);
    local $MD5history = Cleanfeed::RateLimit->new();
    $MD5history->init(5, 85, 7200);
    $MD5history->{history} = { kept => [ 3, time ] };

    @Captured_Syslog = ();
    dump_emp();
    ok(logged('N', qr/Saved EMP database/), 'successful dump is logged');
    ok(!-e "$file.tmp", 'no temporary file is left after a dump');
    {
        # The dump holds posting hosts and accounts: readable by owner only.
        my $old = umask 022;
        dump_emp();
        umask $old;
        is((stat $file)[2] & 07777, 0600, 'the dump is written with mode 0600');
        # A stale temporary file or symlink is replaced, never followed.
        symlink("$tmp/victim", "$file.tmp") or die "symlink: $!";
        dump_emp();
        ok(!-e "$tmp/victim", 'a symlink at the temporary name is not followed');
        ok(!-e "$file.tmp", 'the stale temporary name is gone after the dump');
    }
    $MD5history->{history} = {};
    restore_emp();
    is($MD5history->value('kept'), 3, 'dump and restore round trip');

    open(my $fh, '<', $file) or die "$file: $!";
    my $good = do { local $/; <$fh> };
    close $fh;

    sub file_content {
        open(my $in, '<', $_[0]) or return undef;
        local $/;
        return scalar <$in>;
    }

    # The temporary file cannot be created (a directory is in its place;
    # this also fails for root).
    $MD5history->{history} = { changed => [ 7, time ] };
    mkdir "$file.tmp" or die "mkdir: $!";
    @Captured_Syslog = ();
    dump_emp();
    rmdir "$file.tmp";
    ok(file_content($file) eq $good, 'open failure keeps the old dump');
    ok(logged('E', qr/EMP database could not be dumped/), 'open failure is logged as an error');
    ok(!logged('N', qr/Saved EMP database/), 'open failure is not logged as saved');

    # A failed save when INN throttles must not make the resume replace the
    # live history with the older dump.
    $MD5history->{history} = { live_at_throttle => [ 4, time ] };
    mkdir "$file.tmp" or die "mkdir: $!";
    {
        local %main::mode = (Mode => 'running', NewMode => 'throttled', reason => 'test');
        filter_mode();
    }
    rmdir "$file.tmp";
    {
        local %main::mode = (Mode => 'throttled', NewMode => 'running', reason => 'test');
        filter_mode();
    }
    is($MD5history->value('live_at_throttle'), 4,
        'resume after a failed throttle save keeps the live history');

    # innd shutting down saves the history for the next start.
    $MD5history->{history} = { live_at_shutdown => [ 3, time ] };
    {
        local %main::mode = (Mode => 'running', NewMode => 'shutdown', reason => 'test');
        filter_mode();
    }
    like(file_content($file), qr/live_at_shutdown/, 'shutdown saves the EMP history');
    # A shutdown while throttled keeps the dump saved at the throttle.
    {
        local %main::mode = (Mode => 'running', NewMode => 'throttled', reason => 'test');
        filter_mode();
    }
    $MD5history->{history} = {};
    {
        local %main::mode = (Mode => 'throttled', NewMode => 'shutdown', reason => 'test');
        filter_mode();
    }
    like(file_content($file), qr/live_at_shutdown/, 'shutdown while throttled keeps the throttle dump');
    # The tests below compare against the earlier dump.
    open(my $restore, '>', $file) or die "$file: $!";
    print {$restore} $good;
    close $restore or die "$file: $!";

    {
        # A failed write of the history (as on a full disk) is a failure.
        no warnings 'redefine';
        local *Cleanfeed::RateLimit::dump = sub { return 0 };
        @Captured_Syslog = ();
        dump_emp();
        ok(file_content($file) eq $good, 'write failure keeps the old dump');
        ok(logged('E', qr/EMP database could not be dumped/), 'write failure is logged as an error');
        ok(!logged('N', qr/Saved EMP database/), 'write failure is not logged as saved');
        ok(!-e "$file.tmp", 'the failed temporary file is removed');
    }

    # A truncated dump is not restored and is reported.
    open(my $out, '>', $file) or die "$file: $!";
    print $out substr($good, 0, int(length($good) / 2));
    close $out;
    $MD5history->{history} = { live => [ 2, time ] };
    @Captured_Syslog = ();
    $config{do_md5} = 1;
    restore_emp();
    is($MD5history->value('live'), 2, 'a truncated dump leaves the live history alone');
    ok(logged('E', qr/EMP database could not be restored/), 'a truncated dump is logged as an error');
}

done_testing();
