"""TabularGuard: offline CSV quality and spreadsheet formula-prefix audit."""

from __future__ import annotations

import argparse
import collections
import csv
import io
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TextIO

__version__ = "0.1.0"

# Some spreadsheet programs interpret these beginnings as formulas or control prefixes.
# This is intentionally conservative: legitimate signed numbers can also be flagged.
FORMULA_PREFIXES = frozenset("=+-@＝＋－＠")
CONTROL_PREFIXES = frozenset("\t\r\n")


@dataclass(slots=True)
class Finding:
    code: str
    line: int
    message: str
    column: int | None = None
    related_line: int | None = None
    end_line: int | None = None


@dataclass(slots=True)
class Report:
    schema_version: int = 1
    complete: bool = True
    header_columns: int = 0
    data_rows: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    details: list[Finding] = field(default_factory=list)
    omitted_details: int = 0

    @property
    def total_findings(self) -> int:
        return sum(self.counts.values())

    def to_dict(self) -> dict:
        return {"total_findings": self.total_findings, **asdict(self)}


class Auditor:
    def __init__(self, *, max_details: int):
        if max_details < 0:
            raise ValueError("max-details must be nonnegative")
        self.max_details = max_details
        self.report = Report()

    def note(self, code: str, line: int, message: str, *,
             column: int | None = None, related_line: int | None = None,
             end_line: int | None = None) -> None:
        report = self.report
        report.counts[code] = report.counts.get(code, 0) + 1
        if len(report.details) < self.max_details:
            report.details.append(Finding(code, line, message, column, related_line, end_line))
        else:
            report.omitted_details += 1


def formula_prefix_risk(value: str) -> bool:
    """Identify conservative potential formula injection signals, not confirmed exploits."""
    # Strip only non-control whitespace so leading tabs, CR and LF remain detectable.
    position = 0
    while position < len(value) and value[position].isspace() and value[position] not in CONTROL_PREFIXES:
        position += 1
    if position == len(value):
        return False
    return value[position] in FORMULA_PREFIXES or value[position] in CONTROL_PREFIXES


def _validate(delimiter: str, key_columns: tuple[str, ...]) -> None:
    if len(delimiter) != 1 or delimiter in '\r\n"\x00':
        raise ValueError("delimiter must be one character other than quote, CR, LF or NUL")
    if any(not name.strip() for name in key_columns):
        raise ValueError("key column names must not be blank")
    if len(set(name.strip().casefold() for name in key_columns)) != len(key_columns):
        raise ValueError("key column names must not be repeated")


def audit(stream: TextIO, *, delimiter: str = ",", key_columns: tuple[str, ...] = (),
          max_details: int = 100) -> Report:
    """Read CSV once and report issues without mutating source data.

    Physical line numbers are used; multiline records include their final line.
    Header matching trims surrounding whitespace and ignores case; key tuples
    trim surrounding whitespace but otherwise compare exactly.
    """
    _validate(delimiter, key_columns)
    auditor = Auditor(max_details=max_details)
    report = auditor.report
    reader = csv.reader(stream, delimiter=delimiter, strict=True)
    header_positions: dict[str, list[int]] = collections.defaultdict(list)
    try:
        header = next(reader, None)
    except csv.Error:
        report.complete = False
        auditor.note("parse_error", 1, "CSV parser rejected the header", end_line=max(1, reader.line_num))
        return report
    if not header:
        report.complete = False
        auditor.note("missing_header", 1, "First record is missing or has no fields")
        return report

    report.header_columns = len(header)
    header_end = reader.line_num
    for index, value in enumerate(header):
        column = index + 1
        normalized = value.strip().casefold()
        if not normalized:
            auditor.note("blank_header", 1, "Header name is blank", column=column, end_line=header_end)
        else:
            previous = header_positions[normalized]
            if previous:
                auditor.note("duplicate_header", 1,
                             f"Duplicate normalized header; first appears in column {previous[0] + 1}",
                             column=column, end_line=header_end)
            previous.append(index)
        if formula_prefix_risk(value):
            auditor.note("formula_prefix", 1, "Potential spreadsheet formula/control prefix in header",
                         column=column, end_line=header_end)

    key_indices: list[int] = []
    for name in key_columns:
        positions = header_positions.get(name.strip().casefold(), [])
        if len(positions) != 1:
            code = "missing_key_column" if not positions else "ambiguous_key_column"
            auditor.note(code, 1, "Requested key column is absent or not uniquely identifiable",
                         end_line=header_end)
        else:
            key_indices.append(positions[0])
    if len(key_indices) != len(key_columns):
        # Continue the generic CSV audit, but do not perform a partial composite-key check.
        key_indices = []
        report.complete = False

    seen_keys: dict[tuple[str, ...], int] = {}
    while True:
        line = reader.line_num + 1
        try:
            row = next(reader)
        except StopIteration:
            break
        except csv.Error:
            auditor.note("parse_error", line, "CSV parser rejected a record", end_line=max(line, reader.line_num))
            report.complete = False
            break
        end_line = reader.line_num
        report.data_rows += 1

        if not row or all(not value.strip() for value in row):
            auditor.note("blank_row", line, "Record contains no non-whitespace fields", end_line=end_line)
        # Even blank rows can have a different width; report both independent issues.
        if len(row) != report.header_columns:
            auditor.note("inconsistent_width", line,
                         f"Expected {report.header_columns} fields; found {len(row)}", end_line=end_line)

        for index, value in enumerate(row):
            if formula_prefix_risk(value):
                auditor.note("formula_prefix", line, "Potential spreadsheet formula/control prefix in cell",
                             column=index + 1, end_line=end_line)

        if key_indices:
            key_values = []
            blank = False
            for index in key_indices:
                value = row[index].strip() if index < len(row) else ""
                if not value:
                    auditor.note("blank_key", line, "Selected key cell is absent or blank",
                                 column=index + 1, end_line=end_line)
                    blank = True
                key_values.append(value)
            if not blank:
                key = tuple(key_values)
                if key in seen_keys:
                    auditor.note("duplicate_key", line, "Selected key tuple duplicates an earlier record",
                                 related_line=seen_keys[key], end_line=end_line)
                else:
                    seen_keys[key] = line

    return report


def report_text(report: Report) -> str:
    lines = [
        f"Header columns: {report.header_columns}",
        f"Data records read: {report.data_rows}",
        f"Audit complete: {'yes' if report.complete else 'no'}",
        f"Findings: {report.total_findings}",
    ]
    lines.extend(f"  {code}: {count}" for code, count in sorted(report.counts.items()))
    for detail in report.details:
        where = f"line {detail.line}"
        if detail.end_line is not None and detail.end_line != detail.line:
            where += f"-{detail.end_line}"
        if detail.column is not None:
            where += f", column {detail.column}"
        if detail.related_line is not None:
            where += f" (first seen on line {detail.related_line})"
        lines.append(f"{where}: [{detail.code}] {detail.message}")
    if report.omitted_details:
        lines.append(f"Additional finding details omitted: {report.omitted_details}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", help="CSV path, or '-' for stdin")
    parser.add_argument("--key", action="append", default=[], metavar="COLUMN",
                        help="key column; repeat for a composite key")
    parser.add_argument("--delimiter", default=",", help="single character delimiter; use tab for TSV")
    parser.add_argument("--encoding", default="utf-8-sig", help="text file encoding (default: utf-8-sig)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--json", action="store_const", const="json", dest="format",
                        help="shortcut for --format json")
    parser.add_argument("--max-details", type=int, default=100, help="maximum detailed findings in output")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    delimiter = "\t" if args.delimiter == "tab" else args.delimiter
    try:
        options = dict(delimiter=delimiter, key_columns=tuple(args.key), max_details=args.max_details)
        if args.csv_file == "-":
            # Keep the shell-selected encoding but reject undecodable bytes and
            # preserve CSV record separators, just as with an opened file.
            if isinstance(sys.stdin, io.TextIOWrapper):
                sys.stdin.reconfigure(errors="strict", newline="")
            report = audit(sys.stdin, **options)
        else:
            with Path(args.csv_file).open(encoding=args.encoding, newline="") as handle:
                report = audit(handle, **options)
    except (OSError, UnicodeError, LookupError, ValueError) as exc:
        # Do not include the exception text: it may contain a private path or data excerpt.
        print(f"tabularguard: cannot complete audit ({type(exc).__name__}); check path, encoding and options",
              file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(report_text(report))
    if not report.complete:
        return 2
    return 1 if report.total_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
