import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sources import plan, stage


class PatchIdentity(unittest.TestCase):
    def test_patch_drift(self):
        with tempfile.TemporaryDirectory() as workspace:
            base = Path(workspace)
            repo = base / "checkout"
            subprocess.run(["git", "init", "-q", repo], check=True)
            sample = repo / "example"
            sample.write_text("original\n")
            subprocess.run(["git","add","example"], cwd=repo,check=True)
            subprocess.run(["git","-c","user.name=fixture","-c","user.email=fixture@example.invalid",
                            "commit","-qm","original"],cwd=repo,check=True)
            patch = base / "candidate.patch"
            sample.write_text("candidate\n")
            patch.write_bytes(subprocess.check_output(["git","diff"],cwd=repo))
            src = dict(path=repo.name,repo="boringssl",ref="HEAD")
            spec = dict(schema_version=2,name="patch",profile="default",
                        sources={"base":src,"changed":dict(src,patch=patch.name)},
                        left={"source":"base"},right={"source":"changed"})
            path = base / "spec.json"
            path.write_text(json.dumps(spec))
            lock=base/"locked.json"
            plan(path, lock)
            stage(lock, base/"first")
            self.assertEqual((base/"first/right/example").read_text(), "candidate\n")
            patch.write_bytes(patch.read_bytes().replace(b"+candidate", b"+replacement"))
            with self.assertRaisesRegex(ValueError, "Patch changed"):
                stage(lock, base/"second")

    def test_original_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "wrapper"
            area = repo / "third_party/s2n-bignum"
            vendor = area / "s2n-bignum-imported"
            vendor.mkdir(parents=True)
            (vendor / "example").touch()
            (area / "import.sh").touch()
            metadata = area / "META.yml"
            metadata.write_text("commit: " + "a"*40 + "\n")
            for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "base"]):
                subprocess.run(["git", "-C", repo, "-c", "user.name=Test", "-c",
                                "user.email=test@example.org", "-c", "commit.gpgsign=false",
                                *args], check=True)
            metadata.write_text("commit: " + "b"*40 + "\n")
            (root / "change.patch").write_bytes(subprocess.check_output(["git", "diff"], cwd=repo))
            src = dict(repo="aws-lc", path=repo.name, ref="HEAD", patch="change.patch")
            spec = dict(schema_version=2, name="patch", profile="default", sources={"aws":src},
                        left=dict(source="aws"), right=dict(source="aws"))
            path, lock = root / "spec.json", root / "locked.json"
            path.write_text(json.dumps(spec))
            planned = plan(path, lock)
            receipt = stage(lock, root / "stage")["right"]
            self.assertEqual(receipt["original"]["commit"], "a"*40)
            self.assertEqual(receipt["effective"]["commit"], "b"*40)
            self.assertEqual(planned["sources"]["aws"]["vendored_commit"], "a"*40)
