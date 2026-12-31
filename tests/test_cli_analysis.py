import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ENTRY_POINT = ROOT / "src" / "main.py"
sys.path.insert(0, str(ROOT / "src"))
from nginx_access_log_parser.analyzer import analyze_log


class AnalyzeCliTests(unittest.TestCase):
    def test_filters_metrics_and_parse_error_exports(self):
        log_lines = [
            '192.0.2.10 - - [21/Apr/2026:18:00:00 +0300] "GET /ok HTTP/1.1" 200 100 "-" "Example/1.0"',
            '192.0.2.11 - - [21/Apr/2026:18:05:00 +0300] "GET /edge-start HTTP/1.1" 404 50 "-" "Example/1.0"',
            '192.0.2.13 - - [21/Apr/2026:18:10:00 +0300] "GET /missing HTTP/1.1" 404 300 "-" "Example/1.0"',
            'not a valid access record',
            '192.0.2.14 - - [21/Apr/2026:18:15:00 +0300] "GET /edge-end HTTP/1.1" 500 700 "-" "Example/1.0"',
            '192.0.2.12 - - [21/Apr/2026:18:20:00 +0300] "GET /later HTTP/1.1" 500 500 "-" "Example/1.0"',
        ]
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            log = temp / "synthetic.log"
            log.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
            report = temp / "report.json"
            errors_csv = temp / "errors.csv"
            errors_json = temp / "errors.json"
            command = [
                sys.executable, str(ENTRY_POINT), "analyze", "--log", str(log),
                "--since", "2026-04-21T15:05:00Z",
                "--until", "2026-04-21T18:15:00+03:00", "--status", "404", "--status", "500",
                "--no-markdown", "--no-csv", "--json", str(report),
                "--errors-csv", str(errors_csv), "--errors-json", str(errors_json),
            ]
            completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(result["total_lines"], 6)
            self.assertEqual(result["parsed_lines"], 5)
            self.assertEqual(result["failed_lines"], 1)
            self.assertEqual(result["filtered_lines"], 2)
            self.assertEqual(result["total_requests"], 5)
            self.assertEqual(result["included_requests"], 3)
            self.assertEqual(result["status_codes"], {"404": 2, "500": 1})
            self.assertEqual(result["response_bytes"], 1050)
            self.assertEqual(result["average_response_bytes"], 350.0)
            self.assertNotIn("parse_errors", result)
            with errors_csv.open(encoding="utf-8", newline="") as file:
                rows = list(csv.DictReader(file))
                self.assertEqual(rows, [{"line_number": "4", "raw_line": "not a valid access record"}])
            self.assertEqual(json.loads(errors_json.read_text(encoding="utf-8")), [
                {"line_number": 4, "raw_line": "not a valid access record"}
            ])

    def test_error_details_are_opt_in_for_empty_and_large_corrupt_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            empty_log = temp / "empty.log"
            empty_log.write_text("", encoding="utf-8")
            empty_result = analyze_log(empty_log)
            self.assertEqual(empty_result.total_lines, 0)
            self.assertEqual(empty_result.failed_lines, 0)
            self.assertEqual(empty_result.parse_errors, [])

            corrupt_log = temp / "corrupt.log"
            corrupt_count = 10_000
            corrupt_line = "malformed synthetic record with payload"
            corrupt_log.write_text((corrupt_line + "\n") * corrupt_count, encoding="utf-8")
            result_without_details = analyze_log(corrupt_log)
            self.assertEqual(result_without_details.failed_lines, corrupt_count)
            self.assertEqual(result_without_details.parse_errors, [])

            result_with_details = analyze_log(corrupt_log, collect_parse_errors=True)
            self.assertEqual(len(result_with_details.parse_errors), corrupt_count)
            self.assertEqual(result_with_details.parse_errors[0], {
                "line_number": 1, "raw_line": corrupt_line
            })
            self.assertEqual(result_with_details.parse_errors[-1]["line_number"], corrupt_count)

    def test_rejects_timezone_free_filter(self):
        completed = subprocess.run(
            [sys.executable, str(ENTRY_POINT), "analyze", "--log", "missing.log", "--since", "2026-04-21T18:00:00"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("include a timezone offset", completed.stderr)


if __name__ == "__main__":
    unittest.main()
