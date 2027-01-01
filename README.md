# TabularGuard

A small, dependency-free Python CLI for auditing CSV files before a spreadsheet import, data transfer, ETL pipeline or quality check. Works locally, reads once and never modifies the input.

## Quick start

Requires Python 3.11+.

```bash
python -m tabularguard examples/sample.csv --key id
python -m tabularguard examples/sample.csv --key id --json
python -m tabularguard data.tsv --delimiter tab --key account_id
```

You can also install the CLI from an existing local checkout:

```bash
python -m pip install .
tabularguard examples/sample.csv --key id
```

The package adds no runtime dependencies. Building it with pip may retrieve setuptools if the required build tools are not already cached.

## Checks

| Check | Meaning |
| --- | --- |
| `blank_header` / `duplicate_header` | Empty header or repeated header after trimming and case-folding. |
| `blank_row` | Empty record or all fields contain only whitespace. |
| `inconsistent_width` | Record's number of fields differs from the header width. |
| `blank_key` / `duplicate_key` | A selected key is absent/blank or a later nonblank key tuple repeats an earlier one. |
| `missing_key_column` / `ambiguous_key_column` | A requested key column is unavailable or not uniquely identifiable. |
| `formula_prefix` | Potential spreadsheet formula/control prefix (see limitations). |
| `parse_error` / `missing_header` | Strict CSV parsing stopped or first record has no fields. |

The first record must be the header. Key checks are optional: supply `--key id` or repeat the option to check a composite key (`--key account --key date`). Header/key-column matching is case-insensitive and ignores surrounding whitespace. Key **values** compare case-sensitively after trimming; only nonblank complete tuples count toward duplicate keys. All counts are independent, so one row can have multiple findings.

The default delimiter is comma; set a single-character delimiter explicitly. UTF-8 with optional BOM is the default file encoding; `--encoding` can override it. For stdin, use `-` (stdin uses the shell's encoding). Invalid encoded bytes are rejected rather than silently ignored, and LF, CRLF and CR record separators are preserved for CSV parsing.

## Reports and automation

Human-readable output includes counts, physical line ranges, field numbers (one-based columns), and first-seen line numbers for duplicate keys. JSON mode exposes schema version 1 with the same information and details in input order. Raw cell values and file paths are deliberately omitted.

```bash
python -m tabularguard exports.csv --key id --format json > audit.json
```

By default, details are capped at 100 to limit noisy output; counts remain exact for all records read. Set `--max-details 0` for counts-only output or a larger number if you need more detail.

Exit status:

- `0`: completed audit, no findings.
- `1`: completed audit, one or more findings.
- `2`: input, configuration, parse or key-resolution failure; a partial JSON report is emitted if enough structured CSV data was accessible.

Rows are streamed. Duplicate-key tracking requires memory proportional to distinct complete keys; very large high-cardinality CSVs may need additional RAM.

## Safety and limitations

CSV quoting is parsed according to Python's standard CSV dialect. Strict parsing catches some malformed input, but it is not a validator for every external dialect or spreadsheet application. Such programs can interpret cell text differently.

The formula-prefix check is **conservative and report-only**. It detects cells starting (including after ordinary whitespace) with equals, plus, minus, at signs, their full-width equivalents, or tab/CR/LF prefixes. Legitimate signed numbers and other benign values may therefore be flagged. A finding does not establish that a payload will execute in a particular application; conversely, passing does not establish that spreadsheet import is safe.

No detected content is executed, transformed, removed, or written back. Use your trusted application's import controls and appropriate escaping according to its documentation. Review sensitive data locally.

## Development

Tests require only the standard library:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions is configured to run the tests with Python 3.11 and 3.13.

## License

MIT, see [LICENSE](LICENSE).
