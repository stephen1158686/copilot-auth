import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import export_copilot_token as export


class MacExportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.config = self.root / "config.json"
        self.config.write_text('''{
          // Selected account, with a URL that must stay intact.
          "lastLoggedInUser": {"host": "https://github.com", "login": "Alice",},
          "unused": "/* not a comment */",
        }''')
        self.token = "gho_" + "fixture" * 5

    def test_jsonc_and_check_only_never_read_credentials_or_create_exports(self):
        output = io.StringIO()
        destination = self.root / "not-created"
        with patch.object(export.sys, "platform", "darwin"), \
                patch.dict(os.environ, {"COPILOT_HOME": str(self.root)}), \
                patch.object(export.subprocess, "run") as run, contextlib.redirect_stdout(output):
            code = export.main(["--check-only", "--output-root", str(destination)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["SelectedAccount"], "Alice")
        self.assertFalse(json.loads(output.getvalue())["CredentialRead"])
        run.assert_not_called()
        self.assertFalse(destination.exists())

    def test_export_queries_only_selected_account_and_protects_files(self):
        output = io.StringIO()
        destination = self.root / "exports"
        with patch.object(export.sys, "platform", "darwin"), \
                patch.dict(os.environ, {"COPILOT_HOME": str(self.root)}), \
                patch.object(export.subprocess, "run") as run, contextlib.redirect_stdout(output):
            run.return_value = subprocess.CompletedProcess([], 0, self.token.encode() + b"\n", b"")
            self.assertEqual(export.main(["--output-root", str(destination)]), 0)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0], ["/usr/bin/security", "find-generic-password",
                         "-s", "copilot-cli", "-a", "https://github.com:Alice", "-w"])
        self.assertEqual(output.getvalue(), self.token + "\n")
        folder, = destination.iterdir()
        self.assertEqual((folder / "copilot-token.txt").read_text(), self.token)
        if os.name == "posix":
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            for file in folder.iterdir():
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_missing_denied_invalid_and_timeout_do_not_leak_credentials(self):
        for rc, value in [(44, self.token), (36, self.token), (0, "unsupported-secret")]:
            with self.subTest(rc=rc), patch.object(export.subprocess, "run") as run:
                run.return_value = subprocess.CompletedProcess([], rc, value.encode(), b"private detail")
                with self.assertRaises(export.ExportError) as error:
                    export.read_token("https://github.com", "Alice")
                self.assertNotIn(value, str(error.exception))
                self.assertNotIn("private detail", str(error.exception))
        with patch.object(export.subprocess, "run", side_effect=subprocess.TimeoutExpired("security", 120)):
            with self.assertRaisesRegex(export.ExportError, "超时"):
                export.read_token("https://github.com", "Alice")

    def test_unselected_account_is_not_guessed(self):
        self.config.write_text('{"loggedInUsers": [{"host":"https://github.com", "login":"Alice"}]}')
        with self.assertRaisesRegex(export.ExportError, "没有选中"):
            export.selected_account(self.config)

    def test_partial_export_is_removed_on_write_failure(self):
        destination = self.root / "exports"
        original = export.private_file
        def write(path, text):
            if path.name == "README.txt":
                raise OSError("disk full")
            return original(path, text)
        with patch.object(export, "private_file", side_effect=write):
            with self.assertRaises(OSError):
                export.export_token(destination, "Alice", self.token)
        self.assertEqual(list(destination.iterdir()), [])
