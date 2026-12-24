import json
from pathlib import Path
import subprocess
import tempfile
import unittest


class AgentCli(unittest.TestCase):
    def test_preview_conflicts(self):
        result = subprocess.run(["./dyno", "compare", "a", "b", "--preview",
                                 "--output", "runs/sign", "--format", "ascii"],
                                capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        diagnostic = result.stderr.splitlines()[-1]
        self.assertIn("--output", diagnostic)
        self.assertIn("--format", diagnostic)

    def test_verbose_json(self):
        result = subprocess.run(["./dyno", "replay", "--from", ".", "--verbose", "--json"],
                                text=True, capture_output=True)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        diagnostic = json.loads(result.stderr)
        self.assertEqual(diagnostic["category"], "invalid_input")
        self.assertIn("--verbose", diagnostic["error"])
        self.assertIn("--json", diagnostic["error"])

    def test_project_version(self):
        version = Path("VERSION").read_text().strip()
        output = subprocess.check_output(["./dyno", "--version"], text=True)
        self.assertEqual(output, f"libcrypto-dyno {version}\n")

    def test_short_help(self):
        text = subprocess.check_output(["./dyno","--help"], text=True)
        self.assertLessEqual(len(text.splitlines()), 24)
        self.assertIn("--help-all", text)

    def test_report_option_category(self):
        result = subprocess.run(["./dyno", "report", "--from", ".", "--public"],
                                capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertEqual(json.loads(result.stderr)["category"], "invalid_input")

    def test_suite_recovery(self):
        result = subprocess.run(["./dyno", "compare", ".", ".", "--preview", "--json",
                                 "--suite", "core", "--api", "EVP_PKEY_sign"],
                                capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn("Replace --suite core with --mode quick", json.loads(result.stderr)["error"])

    def test_terminal_event(self):
        with tempfile.TemporaryDirectory() as d:
            events = Path(d)/"events"
            result = subprocess.run(["./dyno","compare","--preview","--events",events,"--json"],
                                    capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout), (2,""))
            self.assertTrue(events.exists())
            rows = [json.loads(line) for line in events.read_text().splitlines()]
            self.assertEqual(rows[0]["event"], "started")
            self.assertEqual(rows[-1]["event"], "failed")
            self.assertEqual(rows[-1].get("category"), "invalid_input")

    def test_fresh_events(self):
        with tempfile.TemporaryDirectory() as d:
            events = Path(d)/"events"
            events.write_text("saved")
            result = subprocess.run(["./dyno","compare","--preview","--events",events,"--json"],
                                    capture_output=True, text=True)
            self.assertEqual(events.read_text(), "saved")
            self.assertIn("output_exists", result.stderr)

    def test_empty_bundle_filter(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "evidence.zip"
            result = subprocess.run([
                "./dyno", "report", "--format", "bundle", "--public",
                "--from", folder, "--output", output, "--api", "",
            ], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("empty", result.stderr.lower())
            self.assertIn("--api", result.stderr)
            self.assertFalse(output.exists())

    def test_closed_explanation_pipe(self):
        import os
        reader, writer = os.pipe()
        os.close(reader)
        env = os.environ.copy()
        env.pop("PYTHONUNBUFFERED", None)
        with os.fdopen(writer, "wb") as out:
            result = subprocess.run(["./dyno", "explain", "evp_sign", "--json"],
                                    env=env, stdout=out, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 141)
        self.assertEqual(result.stderr, b"")

    def test_empty_search_root(self):
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run([
                Path("dyno").resolve(), "report", "--from", "", "--format", "bundle",
                "--public", "--output", "review.zip",
            ], cwd=folder, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("empty path", result.stderr.lower())
            self.assertFalse((Path(folder) / "review.zip").exists())
