#!/usr/bin/perl
# url_rules_match() decides bad_url rules like /$HTTP\S*(rules)/i, in linear
# time on long lines without spaces.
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
our ($HTTP);

do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: " . ($@ || $!);

ok(defined &url_rules_match, 'url_rules_match exists');

my @rules = ('spam\.example(?![\w\-]|\.[\w\-])', 'evil-host\.test/promo',
             'two words', 'click-[a-f0-9]{4}\.track\.example');
my $rules = join '|', @rules;
my $old = qr/$HTTP\S*($rules)/i;
my $new = qr/\G\S*?($rules)/i;
my @text = (
    'see https://spam.example/x', "see https://www.Spam.Example\r\n",
    'http://cdn.spam.example:81/', 'https://spam.example.org/', 'https://spam.examples/',
    'nothttp://spam.example', 'xwww.spam.example', 'https://other.test/spam.example',
    'www.www.www.spam.example', 'https://a.test/ https://spam.example',
    'https://a.test/ spam.example', 'https://evil-host.test/promo/1', 'evil-host.test/promo',
    'http://two words', 'http://x two words', "http://x\r\ntwo words",
    'http://click-ab12.track.example', 'http://click-ab1.track.example',
    'HTTPS://SPAM.EXAMPLE', 'https://', 'www.', '', 'no url here',
    'a.//www.spam.example', 'https://x.test/?u=www.spam.example',
);
for my $t (@text) {
    my $want = $t =~ $old ? 1 : 0;
    is(url_rules_match($t, $new) ? 1 : 0, $want, "same decision as one regex: '$t'");
}
is(url_rules_match('https://spam.example', undef), 0, 'no compiled list matches nothing');

# Fifty rules on 64 kB of "www." without a space: the single regex took
# more than 20 s on test hosts; the scan must stay far below the alarm.
my $many = join '|', map { "spam$_\\.example(?![\\w\\-]|\\.[\\w\\-])" } 1 .. 50;
my $fast = qr/\G\S*?($many)/i;
for my $body ('www.' x 16384, 'a.//' x 16384, 'http://' . ('a.' x 32768),
              ('www.' x 16383) . 'spam7.example') {
    my $hit = eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm 10;
        my $r = url_rules_match($body, $fast) ? 1 : 0;
        alarm 0;
        $r;
    };
    alarm 0;
    is($@, '', 'a 64 kB line without spaces is scanned within 10 s ('
        . substr($body, 0, 8) . '...)');
    is($hit, $body =~ /spam7\.example\z/ ? 1 : 0, 'and decided right');
}

done_testing();
