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
