BADURLS OFFLINE UTILITY
=======================

PURPOSE
-------
`badurl.py` is an optional offline support utility. It scans Cleanfeed
mbox-style diagnostic logs, counts URL/host matches, stores cumulative data in
SQLite and writes a generated `bad_url_central` file.

It is not imported or executed by Cleanfeed and must never be called from the
synchronous `innd` article-processing path.

REQUIREMENTS
------------
- Python 3
- Python standard-library `sqlite3`
- Local readable Cleanfeed diagnostic logs
- Writable paths for the SQLite database and generated output

CONFIGURATION
-------------
Edit `config.py` before use. Verify at least:

- `dbfile`: SQLite database path;
- `regex`: expression whose first capture group is counted. The default
  counts http://, https:// and www. URLs. Only the first match on a
  line counts: a line with several URLs adds one count;
- `threshold`: count required for automatic output;
- `minimum_hits`: minimum count retained in the database;
- `expire_hours`: age after which old database data expires;
- `filelist`: path to `logfile_list`;
- `exclude`: path to `exclude_list`;
- `include`: path to `include_list`;
- `textfile`: generated `bad_url_central` path.

The supplied list files contain comments/examples only and activate nothing by
default.

EXPIRY AND APPENDS
------------------
Counts age together from the first scan of a log after rotation. The scanner
stores a line checkpoint in SQLite. Once those counts expire, rescanning the
same log ignores the lines already seen. New lines start a fresh counting
period. A change to the hashed log prefix still signals rotation.

The scanner creates the checkpoint table on first use. If a log has already
expired in an older database, its last scanned line is unknown. The first
scan treats the entire existing file as expired and records its end. Lines
appended after that scan count normally.

VALIDATION AND EXECUTION
------------------------

  python3 -m py_compile badurl.py config.py
  chmod 0755 badurl.py
  ./badurl.py

Review the generated central list before installing it. Broad expressions,
small thresholds or unrepresentative log samples can create false positives.


RELATION TO THE RUNTIME FILTER
------------------------------
The generated bad_url_central file is consumed only after the normal cleanfeed
external-list loader reads it. The Python utility does not assign CF reason
codes itself. Runtime URL matches are classified/logged by cleanfeed; use
`docs/REASON-CODES.md` and the scoring section of `cleanfeed` when tracing them.
