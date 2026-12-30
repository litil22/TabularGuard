# Contributing

Report defects with your Python version, a minimal non-sensitive CSV example,
and the expected result. Avoid sharing private production data.

Run `python -m unittest discover -s tests -v` before proposing changes.
Add regression tests for new dialect, key or formula-prefix behavior.

Keep default reports free of raw data, preserve report-only behavior,
and document any backward-incompatible report schema changes.
