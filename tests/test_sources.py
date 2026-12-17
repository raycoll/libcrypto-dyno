import json
import pathlib
import subprocess
import tempfile
import unittest

from sources import validate

ROOT = pathlib.Path(__file__).resolve().parents[1]


class LocalSource(unittest.TestCase):
    def test_frozen_source(self):
        with tempfile.TemporaryDirectory(prefix="dyno path ") as folder:
            base = pathlib.Path(folder)
            repo = base / "local checkout"
            repo.mkdir()

            def git(*args):
                subprocess.run(["git", "-c", "user.name=fixture", "-c",
                                "user.email=fixture@example.invalid", *args],
                               cwd=repo, check=True, capture_output=True)

            def dyno(*args):
                subprocess.run([ROOT / "dyno", *args, "--offline"], cwd=base,
                               check=True, stdout=subprocess.PIPE)

            git("init")
            sample = repo / "sample"
            sample.write_text("base")
            git("add", ".")
            git("commit", "-m", "base")
            sample.write_text("candidate")
            git("commit", "-am", "candidate")
            sources = {key: dict(repo="boringssl", path=repo.name, ref=ref)
                       for key, ref in [("a", "HEAD^"), ("b", "HEAD")]}
            spec = dict(schema_version=2, name="local", profile="default",
                        sources=sources, left=dict(source="a"), right=dict(source="b"))
            (base / "study.json").write_text(json.dumps(spec))
            dyno("plan", "--spec", "study.json", "--lock", "lock.json")
            sample.write_text("later")
            git("commit", "-am", "later")
            sample.write_text("dirty")
            dyno("stage", "--lock", "lock.json", "--output", "stage")
            self.assertEqual((base / "stage/right/sample").read_text(), "candidate")
            self.assertEqual((base / "stage/left/sample").read_text(), "base")
            self.assertEqual(sample.read_text(), "dirty")


class ImportSelection(unittest.TestCase):
    def setUp(self):
        self.spec = json.loads((ROOT / "examples/local-import.json").read_bytes())
        self.candidate = self.spec["right"]

    def test_top_level_import(self):
        self.spec["bignum"] = self.candidate.pop("bignum")
        with self.assertRaisesRegex(ValueError, "bignum"):
            validate(self.spec)

    def test_misspelled_bignum(self):
        self.candidate["big_num"] = self.candidate.pop("bignum")
        with self.assertRaisesRegex(ValueError, "right.*big_num"):
            validate(self.spec)

    def test_vendored_override(self):
        self.candidate["bignum"]["mode"] = "vendored"
        with self.assertRaisesRegex(ValueError, "right.*vendored.*source"):
            validate(self.spec)
