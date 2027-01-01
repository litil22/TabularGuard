from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tabularguard import audit, formula_prefix_risk, report_text


def run_audit(data, **kwargs):
    return audit(StringIO(data, newline=""), **kwargs)


class AuditTests(unittest.TestCase):
    def test_clean_unicode_and_quoted_comma(self):
        result = run_audit('id,name\n1,"यादव, लिटिल"\n2,अनिता\n', key_columns=("id",))
        self.assertEqual(result.total_findings, 0)
        self.assertEqual(result.data_rows, 2)
        self.assertTrue(result.complete)

    def test_blank_and_duplicate_header_normalization(self):
        result = run_audit("id, Name, name ,\n1,A,A,1\n")
        self.assertEqual(result.counts, {"duplicate_header": 1, "blank_header": 1})
        self.assertEqual(result.details[0].column, 3)

    def test_blank_rows_and_ragged_rows(self):
        result = run_audit("id,name\n\n1\n2,B,extra\n, \n")
        self.assertEqual(result.data_rows, 4)
        self.assertEqual(result.counts, {"blank_row": 2, "inconsistent_width": 3})

    def test_duplicate_key_and_first_line(self):
        result = run_audit("ID,name\n001,A\n 001 ,B\n002,C\n001,D\n", key_columns=("id",))
        self.assertEqual(result.counts, {"duplicate_key": 2})
        self.assertEqual([x.related_line for x in result.details], [2, 2])
        self.assertEqual([x.line for x in result.details], [3, 5])

    def test_key_case_sensitive(self):
        result = run_audit("id\na\nA\n", key_columns=("id",))
        self.assertEqual(result.total_findings, 0)

    def test_composite_keys_and_blanks(self):
        result = run_audit("a,b\n1,x\n1,y\n1,x\n1, \n", key_columns=("a", "b"))
        self.assertEqual(result.counts, {"duplicate_key": 1, "blank_key": 1})
        self.assertEqual(result.details[0].related_line, 2)

    def test_blank_key_from_missing_field(self):
        result = run_audit("id,name\nx\n", key_columns=("name",))
        self.assertEqual(result.counts, {"inconsistent_width": 1, "blank_key": 1})
        self.assertEqual(result.details[1].column, 2)

    def test_ambiguous_and_missing_keys_still_audit(self):
        result = run_audit("id,ID,name\n1,1\n", key_columns=("ID", "missing"))
        self.assertFalse(result.complete)
        self.assertEqual(result.counts, {
            "duplicate_header": 1, "ambiguous_key_column": 1,
            "missing_key_column": 1, "inconsistent_width": 1,
        })

    def test_formula_signals_detect_only(self):
        suspicious = ["=1+1", "+44", "-1", "@name", " \tname", "\nfoo", "＝formula", "\rbar"]
        benign = ["", "  ", "hello", "a+b", "123", "'=literal", "हिंदी"]
        for value in suspicious:
            with self.subTest(value=value):
                self.assertTrue(formula_prefix_risk(value))
        for value in benign:
            with self.subTest(value=value):
                self.assertFalse(formula_prefix_risk(value))

    def test_formula_header_and_quoted_value(self):
        result = run_audit('@name,other\n"=SUM(1,2)",safe\n')
        self.assertEqual(result.counts, {"formula_prefix": 2})
        self.assertEqual([x.column for x in result.details], [1, 1])

    def test_multiline_record_physical_start_and_end(self):
        result = run_audit('id,description\na,"line one\nline two"\na,dup\n', key_columns=("id",))
        self.assertEqual(result.counts, {"duplicate_key": 1})
        detail = result.details[0]
        self.assertEqual((detail.related_line, detail.line, detail.end_line), (2, 4, 4))

    def test_multiline_risk_range(self):
        result = run_audit('id,description\na,"=one\ntwo"\n')
        detail = result.details[0]
        self.assertEqual((detail.line, detail.end_line), (2, 3))

    def test_strict_parse_error_partial_report(self):
        result = run_audit('id,name\n1,A\n2,"unterminated\n', key_columns=("id",))
        self.assertEqual(result.data_rows, 1)
        self.assertFalse(result.complete)
        self.assertEqual(result.counts, {"parse_error": 1})

    def test_missing_header(self):
        result = run_audit("")
        self.assertFalse(result.complete)
        self.assertEqual(result.counts, {"missing_header": 1})

    def test_detail_cap_preserves_counts(self):
        result = run_audit("id\na\na\na\n", key_columns=("id",), max_details=0)
        self.assertEqual(result.total_findings, 2)
        self.assertEqual(result.details, [])
        self.assertEqual(result.omitted_details, 2)
        self.assertIn("Additional finding details omitted: 2", report_text(result))

    def test_report_does_not_expose_raw_values(self):
        secret_value = "abc-private-value"
        result = run_audit(f"id\n{secret_value}\n{secret_value}\n", key_columns=("id",))
        self.assertNotIn(secret_value, json.dumps(result.to_dict()))
        self.assertNotIn(secret_value, report_text(result))

    def test_custom_delimiter(self):
        result = run_audit("id\tname\n1\tA\n1\tB\n", delimiter="\t", key_columns=("id",))
        self.assertEqual(result.counts, {"duplicate_key": 1})

    def test_invalid_configuration(self):
        for config in ({"delimiter": ""}, {"delimiter": "||"}, {"delimiter": '"'},
                       {"key_columns": ("",)}, {"key_columns": ("a", " A ")},
                       {"max_details": -1}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                run_audit("id\n1\n", **config)


class CliTests(unittest.TestCase):
    cli = Path(__file__).resolve().parents[1] / "tabularguard.py"

    def run_cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, str(self.cli), *args],
                              input=stdin, capture_output=True, encoding="utf-8", timeout=10)

    def test_cli_good_stdin(self):
        proc = self.run_cli("-", "--key", "id", "--json", stdin="id\n1\n2\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["total_findings"], 0)

    def run_cli_bytes(self, data, encoding="utf-8:surrogateescape"):
        return subprocess.run(
            [sys.executable, str(self.cli), "-", "--key", "id", "--json"],
            input=data, capture_output=True, timeout=10,
            env={**os.environ, "PYTHONIOENCODING": encoding},
        )

    def test_cli_invalid_stdin_bytes_fail_closed(self):
        proc = self.run_cli_bytes(b"id,name\n1,\xff\n")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn(b"UnicodeDecodeError", proc.stderr)

    def test_cli_stdin_preserves_shell_encoding(self):
        proc = self.run_cli_bytes(b"id,name\n1,caf\xe9\n", encoding="cp1252:replace")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["complete"])

    def test_cli_cr_only_stdin_matches_file(self):
        data = b'id,note\r1,"first\rsecond"\r1,other\r'
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.csv"
            source.write_bytes(data)
            file_result = self.run_cli(str(source), "--key", "id", "--json")
        stdin_result = self.run_cli_bytes(data)
        self.assertEqual(file_result.returncode, 1)
        self.assertEqual(stdin_result.returncode, 1, stdin_result.stderr)
        self.assertEqual(json.loads(stdin_result.stdout), json.loads(file_result.stdout))
        detail = json.loads(stdin_result.stdout)["details"][0]
        self.assertEqual((detail["line"], detail["related_line"]), (4, 2))

    def test_cli_crlf_and_lf_mixed_stdin_matches_file(self):
        data = b'id,note\r\n1,"first\r\nsecond"\n1,other\r\n'
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.csv"
            source.write_bytes(data)
            file_result = self.run_cli(str(source), "--key", "id", "--json")
        stdin_result = self.run_cli_bytes(data)
        self.assertEqual(file_result.returncode, 1)
        self.assertEqual(stdin_result.returncode, 1, stdin_result.stderr)
        self.assertEqual(json.loads(stdin_result.stdout), json.loads(file_result.stdout))

    def test_cli_findings_exit_one(self):
        proc = self.run_cli("-", "--key", "id", "--json", stdin="id\n1\n1\n")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["counts"]["duplicate_key"], 1)

    def test_cli_malformed_exit_two(self):
        proc = self.run_cli("-", "--json", stdin='id\n"x')
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(json.loads(proc.stdout)["complete"])

    def test_cli_bom_and_input_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.csv"
            original = "\ufeffid,name\r\n1,अनिता\r\n1,बीना\r\n".encode("utf-8")
            source.write_bytes(original)
            proc = self.run_cli(str(source), "--key", "id", "--json")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(json.loads(proc.stdout)["counts"], {"duplicate_key": 1})
            self.assertEqual(source.read_bytes(), original)

    def test_cli_missing_and_bad_encoding(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.csv"
            proc = self.run_cli(str(source))
            self.assertEqual(proc.returncode, 2)
            source.write_bytes(b"\xff\xef")
            proc = self.run_cli(str(source))
            self.assertEqual(proc.returncode, 2)

    def test_cli_invalid_option(self):
        proc = self.run_cli("-", "--max-details", "-1", stdin="id\n1\n")
        self.assertEqual(proc.returncode, 2)

    def test_cli_version(self):
        proc = self.run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "0.1.0")


if __name__ == "__main__":
    unittest.main()
