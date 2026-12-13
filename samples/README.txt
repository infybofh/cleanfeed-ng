CLEANFEED EXTERNAL RULE FILES - EXAMPLES AND FORMAT
===================================================

This directory contains safe example files for Cleanfeed external rules.
All example rules are commented out. Copy only the files you intend to use to
the Cleanfeed configuration directory and uncomment rules after testing them.

IMPORTANT SAFETY RULES
----------------------

1. bad_paths, bad_cancel_paths, bad_adult_paths, bad_hosts and
   bad_hosts_central hold exact tokens separated by whitespace: Path
   tokens (case-sensitive) or posting hosts (compared in lower case, as
   cleanfeed lowercases the posting host). They are not regular
   expressions, so rules 3 to 5 do not apply to them. In every other file
   each non-empty, non-comment line is a Perl regular expression. A broad or
   malformed expression can reject legitimate traffic.
2. Lines beginning with # are comments and are ignored. In the regex files
   each line is one whole expression: spaces and a # later in the line are
   part of it.
3. Do not add surrounding /.../ delimiters.
4. Escape literal dots as \.
5. Prefer anchors (^ and $) whenever the value should match a complete host,
   group, address, or subject.
6. Test every changed file with the filter in audit mode where possible.
7. Reload the Perl filter and inspect news.notice after a change.
8. Keep site-specific rules under version control.

FILES
-----

bad_adult_paths
    Exact Path tokens considered unacceptable for articles posted to adult
    groups.

bad_body
    Body expressions that reject an article. They are not applied to
    followups (articles with References) or to articles posted only to
    spam_report_groups. This
    is the most dangerous external rule file; use narrowly scoped
    expressions.

bad_cancel_paths
    Exact Path tokens from which user-generated cancel messages and
    Supersedes articles are rejected.
    INN2 remains responsible for Cancel-Lock/Cancel-Key verification.

bad_from
    Expressions matched against From, Reply-To, and related identity fields.

bad_hosts
    Exact posting hosts (names or IP addresses) considered abusive.

bad_hosts_central
    Same syntax as bad_hosts, intended for a centrally generated/shared list.

bad_paths
    Exact tokens matched against each "!"-separated Path element.

bad_subject
    Subject expressions that cause unconditional rejection.

bad_url
    Local URL/domain expressions used by the scoring filter. These entries
    affect score rather than necessarily causing immediate rejection.

bad_url_central
    Same syntax as bad_url, intended for a centrally generated/shared list.

The comments inside each file contain syntax examples and operational notes.

TRUSTED LISTS
-------------
trusted_paths, trusted_hosts, trusted_from, and trusted_message_ids are optional
allowlists. A match does not bypass every filter. cleanfeed.local controls the
individual bypass classes (scoring, content, binary, crosspost, and size).
The safe defaults only bypass scoring/EMP checks. Binary, size, and crosspost
checks remain active unless explicitly changed.


REGEX QUICK CHECKLIST
---------------------
Before enabling any line:

1. Escape literal dots in hostnames and newsgroups (example\\.net).
2. Anchor exact strings with ^ and $.
3. For Path tokens, use (?:^|!) and (?:!|$).
4. Prefer bounded repetitions such as [0-9]{6} over .+ or .*.
5. Test at least one intended match and several legitimate non-matches.
6. Run cleanfeed-admin.pl --check-config after editing.
7. Deploy behavioural changes in audit mode before reject mode.

See docs/REGEX-COOKBOOK.md for a longer tutorial and copyable examples.


TROUBLESHOOTING A MATCH
-----------------------
When an external rule fires, use the structured cleanfeed_event rule/CF code and
consult docs/REASON-CODES.md first. Then identify the external file named in the
relevant source/configuration documentation. Keep a small local corpus containing
one intended match and several non-matches for every site-specific expression.
