#!/usr/bin/perl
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

    package INN::Config;
    our $dontrejectfiltered = 0;
    $INC{'INN/Config.pm'} = __FILE__;
}

package main;
our (@Captured_Syslog, %hdr, %state, %config, %Peer_Policies,
     %Hierarchy_Policies, %policy_rule_count, %policy_peer_count,
     %policy_hierarchy_count, @groups, @followups, %status, %timer,
     $MIDhistory, $MID_History_Reinit_Logged, $Runtime_Banner_Logged,
     $INN_Dontrejectfiltered, $Study_Max_Lines_Configured,
     $Local_Config_Loaded, $Local_Conf_Err,
     $Last_Trim, $Last_Stats, $Last_Bad_Mtime_Check, $Last_Metrics_CSV,
     $Do_Log, $now, $Start_Time, $Cleanfeed_Bootstrap_OK,
     $Cleanfeed_Bootstrap_Error, $Cleanfeed_Bootstrap_Error_Logged,
     %Prepared_Output_Directory, %Output_Path_Warning_Logged);

do "$FindBin::Bin/../cleanfeed"
    or die "Cannot load cleanfeed: " . ($@ || $!);

$config{$_} = '' for qw(statfile html_statfile metrics_status_file
                        metrics_csv_file debug_batch_directory);
$Cleanfeed_Bootstrap_OK = 1;
ensure_mid_history();

# The MIME HTML attachment check (block_mime_html) on one long
# Content-Disposition line with many "filename" words.  Before the fix the
# two greedy .* backtracked over every "filename": about 17 s for this line
# on Perl 5.40.
require Time::HiRes;  # no import: cleanfeed in package main uses the core time()

sub mime_article {
    my ($id, $body) = @_;
    return (
        __BODY__ => $body,
        __LINES__ => scalar(() = $body =~ /\n/g),
        'Content-Transfer-Encoding' => '8bit',
        'Content-Type' => 'multipart/mixed; boundary="b"',
        'Injection-Info' => '', 'X-Trace' => '',
        Path => 'news.example!not-for-mail',
        Newsgroups => 'comp.misc', 'Followup-To' => '',
        'Message-ID' => $id, 'NNTP-Posting-Host' => '',
        From => 'tester@example.invalid', Subject => 'mime html test',
    );
}

my $long = "Content-Disposition: x" . ('filename' x 60000);

# The long line reaches the check: with ".htm" at its end it is rejected.
%hdr = mime_article('<mh-reach@example.invalid>', "--b\n$long.htm\n\n--b--\n");
my $t0 = Time::HiRes::time();
like(filter_art(), qr/HTML file attachment/, 'long line with .htm at its end is an HTML attachment');
ok(Time::HiRes::time() - $t0 < 2, 'matching long line is checked in under 2 seconds');

# ".htm" only on a later line: no match, and no quadratic backtracking.
%hdr = mime_article('<mh-dos@example.invalid>', "--b\n$long\n\nsee page.htm\n--b--\n");
$t0 = Time::HiRes::time();
my $res = filter_art();
my $elapsed = Time::HiRes::time() - $t0;
unlike($res, qr/HTML file attachment/, '.htm on a later line is not an HTML attachment');
ok($elapsed < 2, sprintf('non-matching long line is checked in under 2 seconds (%.2fs)', $elapsed));

# A long run of blanks after ".html" that does not end the name.
%hdr = mime_article('<mh-blanks@example.invalid>',
    "--b\nContent-Disposition: attachment; filename=x.html" . (' ' x 60000) . "x\n\n--b--\n");
$t0 = Time::HiRes::time();
$res = filter_art();
$elapsed = Time::HiRes::time() - $t0;
unlike($res, qr/HTML file attachment/, '.html followed by blanks and more text is not an HTML attachment');
ok($elapsed < 2, sprintf('blanks after .html are checked in under 2 seconds (%.2fs)', $elapsed));

%hdr = mime_article('<mh-hit@example.invalid>',
    "--b\nContent-Type: text/plain\n\nhi\n--b\nContent-Type: text/html\n"
    . "Content-Disposition: attachment; filename=\"page.html\"\n\n<p>hi</p>\n--b--\n");
like(filter_art(), qr/HTML file attachment/, 'a real HTML file attachment is still rejected');

# Each HTML check reports its own documented reason code, not the
# generic CF-HTML-ARTICLE.
%hdr = mime_article('<mh-code-att@example.invalid>',
    "--b\nContent-Type: text/plain\n\nhi\n--b\nContent-Type: text/html\n"
    . "Content-Disposition: attachment; filename=\"page.html\"\n\n<p>hi</p>\n--b--\n");
like(filter_art(), qr/^\[CF-HTML-ATTACHMENT\] HTML file attachment/,
    'HTML file attachment is CF-HTML-ATTACHMENT');

%hdr = mime_article('<mh-code-mp@example.invalid>',
    "--b\nContent-Type: text/plain\n\nhi\n--b\nContent-Type: text/html\n\n<p>hi</p>\n--b--\n");
like(filter_art(), qr/^\[CF-HTML-MULTIPART\] HTML Multipart$/,
    'HTML multipart is CF-HTML-MULTIPART');

{
    local $config{block_html_multipart} = 0;
    %hdr = mime_article('<mh-code-noplain@example.invalid>',
        "--b\nContent-Type: text/html\n\n<p>only html</p>\n--b--\n");
    like(filter_art(), qr/^\[CF-HTML-MULTIPART-NO-PLAIN\] HTML Multipart without/,
        'HTML multipart without text/plain is CF-HTML-MULTIPART-NO-PLAIN');
}

%hdr = mime_article('<mh-code-img@example.invalid>',
    "--b\nContent-Type: text/plain\n\nsee <img src=\"x.png\"> here\n--b--\n");
like(filter_art(), qr/^\[CF-HTML-IMAGE\] HTML Image Tags/,
    'HTML image tag is CF-HTML-IMAGE');

%hdr = (mime_article('<mh-code-post@example.invalid>', "<p>html post</p>\n"),
    'Content-Type' => 'text/html; charset=UTF-8');
like(filter_art(), qr/^\[CF-HTML-ARTICLE\] HTML post/,
    'text/html article is still CF-HTML-ARTICLE');

# Only a filename or file reference that ends in .htm or .html is an HTML
# attachment.
my $n = 0;
sub attachment_verdict {
    my ($headers) = @_;
    $n++;
    %hdr = mime_article("<mh-name-$n\@example.invalid>",
        "--b\nContent-Type: text/plain\n\nsee the patch\n"
        . "--b\nContent-Type: text/x-patch\n$headers\n\n--- a/x\n+++ b/x\n--b--\n");
    return filter_art();
}
is(attachment_verdict('Content-Disposition: attachment; filename="index.html.patch"'), '',
    'a filename with .html before its last suffix is not an HTML attachment');
is(attachment_verdict("Content-Disposition: attachment;\n filename=\"index.html.patch\""), '',
    'a folded filename with .html before its last suffix is not an HTML attachment');
is(attachment_verdict("Content-Disposition: attachment; filename=\"x.txt\"\nX-Note: see a.html"), '',
    'a .html on the next header line is not part of the filename');
is(attachment_verdict('Content-Base: "file:///home/u/index.html.patch"'), '',
    'a Content-Base file reference with .html before its last suffix is not an HTML attachment');
for my $h ('Content-Disposition: attachment; filename="x.html"',
           'Content-Disposition: attachment; filename=x.htm',
           "Content-Disposition: attachment; filename='x.HTM'; size=10",
           "Content-Disposition: attachment; filename=\"x.html\"\r",
           'Content-Disposition: attachment; filename="x.html "',
           'Content-Disposition: attachment; filename="x.html."',
           'Content-Base: "file:///home/u/x.html"',
           "Content-Disposition: attachment;\n filename=\"x.html\"",
           "Content-Disposition: attachment;\r\n\tfilename=x.htm",
           "Content-Disposition: attachment; filename=\n \"x.html\"",
           "Content-Base:\n \"file:///home/u/x.html\"") {
    like(attachment_verdict($h), qr/^\[CF-HTML-ATTACHMENT\]/, "HTML attachment is rejected: $h");
}

# A folded part Content-Type is read like an unfolded one.
my $plain = "--b\nContent-Type: text/plain\n\nhi\n";
my $plain_folded = "--b\nContent-Type:\n\ttext/plain\n\nhi\n";
my $html = "--b\nContent-Type: text/html\n\n<p>hi</p>\n";
my $html_folded = "--b\nContent-Type:\n text/html; charset=UTF-8\n\n<p>hi</p>\n";
my $html_folded_crlf = "--b\r\nContent-Type: \r\n\ttext/html\r\n\r\n<p>hi</p>\r\n";
for my $case (
    [ 1, "$plain$html_folded--b--\n", qr/^\[CF-HTML-MULTIPART\] HTML Multipart$/, 'folded text/html' ],
    [ 1, "$plain$html_folded_crlf--b--\r\n", qr/^\[CF-HTML-MULTIPART\] HTML Multipart$/, 'folded text/html with CRLF' ],
    [ 1, "$plain_folded$html--b--\n", qr/^\[CF-HTML-MULTIPART\] HTML Multipart$/, 'folded text/plain' ],
    [ 0, "$html_folded--b--\n", qr/^\[CF-HTML-MULTIPART-NO-PLAIN\]/, 'folded text/html without text/plain' ],
    [ 0, "$plain_folded$html--b--\n", qr/\A\z/, 'folded text/plain with text/html' ],
    [ 0, "$plain$html_folded--b--\n", qr/\A\z/, 'text/plain with folded text/html' ],
) {
    my ($setting, $body, $want, $name) = @$case;
    local $config{block_html_multipart} = $setting;
    $n++;
    %hdr = mime_article("<mh-fold-$n\@example.invalid>", $body);
    like(filter_art(), $want, "block_html_multipart=$setting: $name");
}

done_testing();
