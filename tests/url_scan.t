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

my @rule_sets = (
    ['spam\.example(?![\w\-]|\.[\w\-])', 'evil-host\.test/promo', 'two words',
     'click-[a-f0-9]{4}\.track\.example'],
    ['(?<=//)spam\.example', '\bevil\b', '^www\.start', 'end\.example$'],
    [' space-first', '(?:)'],
);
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
    'www.start here', 'x www.start', 'see http://end.example', 'http://end.example x',
    'http://x.test/evil', 'http://x.test/devil', 'http://x space-first', 'http://x  space-first',
    'evil http://x', 'spam.example spam.example http://y/spam.example',
);
for my $set (@rule_sets) {
    my $rules = join '|', @$set;
    my $old = qr/$HTTP\S*($rules)/i;
    my $new = qr/(?=$rules)/i;
    for my $t (@text) {
        my $want = $t =~ $old ? 1 : 0;
        is(url_rules_match($t, $new) ? 1 : 0, $want, "same decision as one regex: /$rules/ on '$t'");
    }
}
is(url_rules_match('https://spam.example', undef), 0, 'no compiled list matches nothing');

# 64 kB lines that made one of the two forms slow on test hosts: the single
# regex took 15 s on "www." repeated with fifty rules; a per-run search
# took 0.2 s on short runs with one rule.  Perl defers an alarm until the
# regex ends, so the time is measured instead.
use Time::HiRes qw(time);
my $one = qr/(?=spam7\.example(?![\w\-]|\.[\w\-]))/i;
my $many = join '|', map { "spam$_\\.example(?![\\w\\-]|\\.[\\w\\-])" } 1 .. 50;
my $fifty = qr/(?=$many)/i;
for my $case (['www.' x 16384, 0], ['a.//' x 16384, 0], ['http://' . ('a.' x 32768), 0],
              [('www.' x 16383) . 'spam7.example', 1], [('www.a ' x 10922), 0],
              [('www.a ' x 10921) . 'spam7.example', 0], [('http://a.b/ ' x 5460) . 'www.spam7.example', 1]) {
    my ($body, $want) = @$case;
    for my $re ($one, $fifty) {
        my $t = time;
        my $hit = url_rules_match($body, $re) ? 1 : 0;
        my $took = time - $t;
        ok($took < 0.1, sprintf('a 64 kB line is scanned fast (%.3f s, %s...)', $took, substr($body, 0, 8)));
        is($hit, $want, 'and decided right');
    }
}

done_testing();
