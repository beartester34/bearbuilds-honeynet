"""Tests use synthetic local test fixtures, never the default remote feed."""

import contextlib
import io
import os
from unittest import mock

from tests._support import OfflineFixtures
from tools import fetch_blocklist


class FetchBlocklistTests(OfflineFixtures):
    def fixture(self, text, name="blocklist-test-fixture.txt"):
        path = self.fixture_root / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_default_url_is_exact_without_fetching_it(self):
        self.assertEqual(
            fetch_blocklist.DEFAULT_URL,
            "https://raw.githubusercontent.com/beartester34/bearbuilds-honeynet/main/feeds/blocklist-7d.txt",
        )

    def test_comments_blank_lines_and_inline_comments(self):
        result, invalid = fetch_blocklist.parse_blocklist([
            "# SYNTHETIC TEST FIXTURE\n", "  \n",
            " 198.51.100.9 # synthetic IPv4\n", "2001:db8::9\n",
        ])
        self.assertEqual(result, ["198.51.100.9", "2001:db8::9"])
        self.assertEqual(invalid, 0)

    def test_numeric_order_and_canonical_deduplication(self):
        result, invalid = fetch_blocklist.parse_blocklist([
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "198.51.100.10", "198.51.100.2", "2001:db8::1",
            "2001:DB8::A", "2001:db8::2", "198.51.100.2",
        ])
        self.assertEqual(result, [
            "198.51.100.2", "198.51.100.10",
            "2001:db8::1", "2001:db8::2", "2001:db8::a",
        ])
        self.assertEqual(invalid, 0)

    def test_untrusted_non_ip_tokens_are_rejected_not_followed(self):
        invalid_tokens = [
            "https://198.51.100.1/test-fixture", "example.invalid",
            "198.51.100.0/24", "198.51.100.1:80", "[2001:db8::1]",
            "fe80::1%eth0", "198.051.100.1", "4294967295",
            "198.51.100.1 198.51.100.2", "999.51.100.1", "１２７.0.0.1",
            "198.51.100.1;echo TEST_FIXTURE", "198.51.100.1\x00",
        ]
        result, invalid = fetch_blocklist.parse_blocklist(invalid_tokens)
        self.assertEqual(result, [])
        self.assertEqual(invalid, len(invalid_tokens))

    def test_local_input_bom_and_no_network_opener(self):
        path = self.fixture("\ufeff# SYNTHETIC TEST FIXTURE\n192.0.2.7\n")
        with mock.patch.object(
            fetch_blocklist.urllib.request, "build_opener",
            side_effect=AssertionError("local --input must not create an opener"),
        ):
            self.assertEqual(fetch_blocklist.read_blocklist(path), (["192.0.2.7"], 0))

    def test_cli_local_input_output_and_warning(self):
        source = self.fixture(
            "# SYNTHETIC TEST FIXTURE\n2001:db8::2\n198.51.100.10\n"
            "198.51.100.2 # fixture\n198.51.100.2\nexample.invalid\n"
        )
        destination = self.fixture_root / "blocklist-test-fixture-output.txt"
        process = self.run_cli(
            "fetch_blocklist.py", "--input", source, "--output", destination
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stdout, "")
        self.assertEqual(process.stderr, "warning: ignored 1 invalid non-comment line(s)\n")
        self.assertEqual(destination.read_text(), "198.51.100.2\n198.51.100.10\n2001:db8::2\n")

    def test_cli_stdout(self):
        source = self.fixture("# SYNTHETIC TEST FIXTURE\n192.0.2.5\n")
        process = self.run_cli("fetch_blocklist.py", "--input", source)
        self.assertEqual((process.returncode, process.stdout, process.stderr), (0, "192.0.2.5\n", ""))

    def test_main_with_local_input_does_not_build_network_opener(self):
        source = self.fixture("# SYNTHETIC TEST FIXTURE\n192.0.2.8\n")
        output = io.StringIO()
        with mock.patch.object(fetch_blocklist.urllib.request, "build_opener") as opener:
            with contextlib.redirect_stdout(output):
                result = fetch_blocklist.main(["--input", str(source)])
        self.assertEqual(result, 0)
        self.assertEqual(output.getvalue(), "192.0.2.8\n")
        opener.assert_not_called()

    def test_missing_local_input_is_error_not_remote_fallback(self):
        process = self.run_cli("fetch_blocklist.py", "--input", self.fixture_root / "missing-test-fixture.txt")
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")
        self.assertIn("fetch_blocklist:", process.stderr)

    def test_all_invalid_input_does_not_replace_existing_output(self):
        source = self.fixture("# SYNTHETIC TEST FIXTURE\nexample.invalid\n")
        destination = self.fixture("192.0.2.99\n", "existing-test-fixture-output.txt")
        process = self.run_cli("fetch_blocklist.py", "--input", source, "--output", destination)
        self.assertEqual(process.returncode, 1)
        self.assertIn("all-invalid", process.stderr)
        self.assertEqual(destination.read_text(), "192.0.2.99\n")

    def test_comment_only_fixture_produces_empty_output(self):
        source = self.fixture("# SYNTHETIC EMPTY TEST FIXTURE\n\n")
        process = self.run_cli("fetch_blocklist.py", "--input", source)
        self.assertEqual((process.returncode, process.stdout, process.stderr), (0, "", ""))

    def test_invalid_utf8_does_not_replace_existing_output(self):
        source = self.fixture_root / "invalid-utf8-test-fixture.txt"
        source.write_bytes(b"# SYNTHETIC TEST FIXTURE\n192.0.2.1\n\xff")
        destination = self.fixture("192.0.2.99\n", "existing-test-fixture-output.txt")
        process = self.run_cli("fetch_blocklist.py", "--input", source, "--output", destination)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(destination.read_text(), "192.0.2.99\n")

    def test_same_input_output_is_rejected(self):
        source = self.fixture("# SYNTHETIC TEST FIXTURE\n192.0.2.1\n")
        original = source.read_bytes()
        process = self.run_cli("fetch_blocklist.py", "--input", source, "--output", source)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(source.read_bytes(), original)

    def test_symlink_alias_is_rejected(self):
        source = self.fixture("# SYNTHETIC TEST FIXTURE\n192.0.2.1\n")
        alias = self.fixture_root / "alias-test-fixture.txt"
        alias.symlink_to(source)
        process = self.run_cli("fetch_blocklist.py", "--input", source, "--output", alias)
        self.assertEqual(process.returncode, 1)
        self.assertTrue(alias.is_symlink())

    def test_hardlink_alias_is_rejected(self):
        source = self.fixture("# SYNTHETIC TEST FIXTURE\n192.0.2.1\n")
        alias = self.fixture_root / "hardlink-test-fixture.txt"
        os.link(source, alias)
        process = self.run_cli("fetch_blocklist.py", "--input", source, "--output", alias)
        self.assertEqual(process.returncode, 1)
        self.assertIn("same file", process.stderr)

    def test_missing_output_parent_is_clean_error(self):
        source = self.fixture("# SYNTHETIC TEST FIXTURE\n192.0.2.1\n")
        destination = self.fixture_root / "absent" / "output-test-fixture.txt"
        process = self.run_cli("fetch_blocklist.py", "--input", source, "--output", destination)
        self.assertEqual(process.returncode, 1)
        self.assertFalse(destination.exists())

    def test_atomic_write_failure_preserves_existing_output_and_cleans_temp(self):
        destination = self.fixture("192.0.2.99\n", "existing-test-fixture-output.txt")
        with mock.patch.object(fetch_blocklist.os, "replace", side_effect=OSError("test-fixture write failure")):
            with self.assertRaises(OSError):
                fetch_blocklist.write_atomic(destination, "192.0.2.1\n")
        self.assertEqual(destination.read_text(), "192.0.2.99\n")
        self.assertEqual(list(self.fixture_root.glob(".blocklist-*")), [])
