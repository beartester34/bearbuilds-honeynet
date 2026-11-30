"""Tests generate synthetic JSONL/gzip test fixtures, never real attack logs."""

import gzip
import json

from tests._support import OfflineFixtures
from tools import load_events


class LoadEventsTests(OfflineFixtures):
    def fixture(self, text, name="month-test-fixture.jsonl.gz"):
        path = self.fixture_root / name
        with gzip.open(path, "wt", encoding="utf-8", newline="\n") as destination:
            destination.write(text)
        return path

    def events(self, services):
        return "".join(json.dumps({"service": value, "test_fixture": True}) + "\n" for value in services)

    def test_cli_exact_sorted_counts_from_gzipped_fixture(self):
        source = self.fixture(self.events(["ssh", "http", "ssh", "dns", "http", "ssh"]))
        process = self.run_cli("load_events.py", source)
        self.assertEqual((process.returncode, process.stdout, process.stderr), (0, '{"dns": 1, "http": 2, "ssh": 3}\n', ""))

    def test_one_pass_iterator_without_bulk_read(self):
        class OnlyIterator:
            def __init__(self, testcase):
                self.testcase = testcase
                self.iterated = False
            def __iter__(self):
                self.testcase.assertFalse(self.iterated)
                self.iterated = True
                yield '{"service": "ssh", "test_fixture": true}\n'
                yield '{"service": "dns", "test_fixture": true}\n'
                yield '{"service": "ssh", "test_fixture": true}\n'
            def read(self, *args):
                raise AssertionError("stream must not bulk-read")
            def readlines(self, *args):
                raise AssertionError("stream must not bulk-read")
        self.assertEqual(load_events.count_services(OnlyIterator(self)), {"dns": 1, "ssh": 2})

    def test_large_fixture_exact_counts(self):
        source = self.fixture(self.events(["ssh", "http", "dns"] * 10000 + ["ssh"]))
        self.assertEqual(load_events.load_counts(source), {"dns": 10000, "http": 10000, "ssh": 10001})

    def test_empty_gzip_and_blank_lines(self):
        for text in ("", "\n \n\t\n"):
            with self.subTest(text=repr(text)):
                source = self.fixture(text)
                process = self.run_cli("load_events.py", source)
                self.assertEqual((process.returncode, process.stdout, process.stderr), (0, "{}\n", ""))

    def test_original_case_and_service_spelling_are_not_normalized(self):
        source = self.fixture(self.events(["ssh", "SSH", " ssh ", "SSH"]))
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stdout, '{" ssh ": 1, "SSH": 2, "ssh": 1}\n')

    def test_other_fields_including_addresses_and_urls_are_inert(self):
        source = self.fixture(json.dumps({
            "service": "http", "test_fixture": True,
            "src_ip": "192.0.2.1", "url": "https://example.invalid/test-fixture",
            "payload": "SYNTHETIC TEST FIXTURE: never execute",
        }) + "\n")
        process = self.run_cli("load_events.py", source)
        self.assertEqual((process.returncode, process.stdout, process.stderr), (0, '{"http": 1}\n', ""))

    def test_untrusted_service_control_characters_are_json_escaped(self):
        source = self.fixture(self.events(["ssh\n\x1b[31mTEST_FIXTURE"]))
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stdout.count("\n"), 1)
        self.assertNotIn("\x1b", process.stdout)
        self.assertEqual(json.loads(process.stdout), {"ssh\n\x1b[31mTEST_FIXTURE": 1})

    def test_final_line_without_newline(self):
        source = self.fixture(self.events(["ssh"]).rstrip("\n"))
        self.assertEqual(load_events.load_counts(source), {"ssh": 1})

    def test_invalid_json_is_error_with_line_number_and_no_partial_counts(self):
        source = self.fixture(self.events(["ssh"]) + "TEST_FIXTURE_NOT_JSON\n")
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")
        self.assertIn("line 2", process.stderr)
        self.assertNotIn("TEST_FIXTURE_NOT_JSON", process.stderr)

    def test_invalid_service_values_are_errors_not_guessed_counts(self):
        for value in (None, True, 22, [], {}, "", " \t"):
            with self.subTest(value=value):
                source = self.fixture(self.events([value]))
                process = self.run_cli("load_events.py", source)
                self.assertEqual(process.returncode, 1)
                self.assertEqual(process.stdout, "")
                self.assertIn("nonempty string service", process.stderr)

    def test_missing_service_is_error(self):
        source = self.fixture('{"test_fixture": true}\n')
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")
        self.assertIn("nonempty string service", process.stderr)

    def test_non_object_json_values_are_errors(self):
        for text in ('[]', 'null', '"TEST_FIXTURE"', '22'):
            with self.subTest(text=text):
                source = self.fixture(text + "\n")
                process = self.run_cli("load_events.py", source)
                self.assertEqual(process.returncode, 1)
                self.assertEqual(process.stdout, "")
                self.assertIn("expected a JSON object", process.stderr)

    def test_duplicate_json_keys_are_rejected(self):
        source = self.fixture('{"service":"ssh","service":"http","test_fixture":true}\n')
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")
        self.assertIn("invalid JSON object", process.stderr)

    def test_nonfinite_json_numbers_are_rejected(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(value=value):
                source = self.fixture('{"service":"ssh","test_fixture":true,"value":' + value + '}\n')
                process = self.run_cli("load_events.py", source)
                self.assertEqual(process.returncode, 1)
                self.assertEqual(process.stdout, "")

    def test_concatenated_gzip_members_are_streamed(self):
        source = self.fixture_root / "concatenated-month-test-fixture.jsonl.gz"
        source.write_bytes(gzip.compress(self.events(["ssh"]).encode()) + gzip.compress(self.events(["http", "ssh"]).encode()))
        self.assertEqual(load_events.load_counts(source), {"http": 1, "ssh": 2})

    def test_invalid_utf8_is_error(self):
        source = self.fixture_root / "invalid-utf8-month-test-fixture.jsonl.gz"
        source.write_bytes(gzip.compress(b'{"service":"ssh","test_fixture":true}\n\xff'))
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")

    def test_truncated_gzip_is_error_without_partial_counts(self):
        source = self.fixture_root / "truncated-month-test-fixture.jsonl.gz"
        source.write_bytes(gzip.compress(self.events(["ssh", "http"]).encode())[:-5])
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")
        self.assertIn("load_events:", process.stderr)

    def test_corrupt_gzip_crc_is_error_without_partial_counts(self):
        compressed = bytearray(gzip.compress(self.events(["ssh"]).encode()))
        compressed[-8] ^= 1
        source = self.fixture_root / "bad-crc-month-test-fixture.jsonl.gz"
        source.write_bytes(compressed)
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")

    def test_plaintext_is_not_accepted_as_gzip(self):
        source = self.fixture_root / "plaintext-month-test-fixture.jsonl.gz"
        source.write_text(self.events(["ssh"]), encoding="utf-8")
        process = self.run_cli("load_events.py", source)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")

    def test_missing_file_is_error(self):
        process = self.run_cli("load_events.py", self.fixture_root / "missing-month-test-fixture.jsonl.gz")
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")
        self.assertIn("load_events:", process.stderr)
