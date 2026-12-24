import json
from pathlib import Path
import subprocess
import tempfile
import unittest


class Dispatch(unittest.TestCase):
    def test_input_series(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            from fastp import MARKERS
            for name in MARKERS:
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            subprocess.run(["git", "init", "-q", tmp], check=True)
            subprocess.run(["git", "-C", tmp, "add", "."], check=True)
            subprocess.run(["git", "-C", tmp, "-c", "user.name=Test", "-c",
                            "user.email=test@example.org", "commit", "-qm", "fixture"], check=True)
            preview = subprocess.check_output([
                "./dyno", "compare", "--input", tmp+"@HEAD:noroutines",
                "--input", tmp+":auto", "--input", tmp+":nopairs",
                "--bench", "p384", "--preview", "--json"])
            pairs = json.loads(preview)["pairs"]
            self.assertEqual([[p["result"][s]["dispatch_request"] for s in ("left","right")]
                              for p in pairs], [["noroutines","auto"], ["noroutines","nopairs"]])

    def test_dispatch_typo(self):
        from dispatch import request
        with self.assertRaisesRegex(ValueError, "nopair.*nopairs"):
            request("fastp", "nopair")

    def test_dispatch_receipt(self):
        from curves import P384
        from interoperability import verify_receipt
        builds = dict(left=dict(repo="fastp", dispatch_request="auto", dispatch="cpu 65948 of 65948"),
                      right=dict(repo="aws-lc"))
        receipt = dict(fixtures=15, corpus=P384.corpus)
        for side, peer in (("left", "right"), ("right", "left")):
            receipt[side] = dict(**builds[side], verified_by=peer, answers=15, fresh_signatures=15,
                                 peer_positive_checks=15, peer_changed_digest_rejections=15)
        verify_receipt(receipt, builds)
        receipt["left"]["dispatch_request"] = "nopairs"
        with self.assertRaisesRegex(ValueError, "dispatch_request"):
            verify_receipt(receipt, builds)

    def test_summary(self):
        from series import grid
        row = dict(operation="ecdsa_raw_verify", us=[50, 39], intervals={"cross":[1.2,1.25,1.3]})
        table = "\n".join(grid(["auto", "nopairs"], [
            ([row], {"ecdsa_raw_verify":"right"}), ([row], {"ecdsa_raw_verify":"control failure"})
        ], 80))
        self.assertIn("ECDSA verify", table)
        self.assertIn("-20.0%", table)
        self.assertIn("control failure", table)
        self.assertEqual(table.count("%"), 1)

    def test_literal_colon(self):
        from dispatch import operands
        path = "a:b/notes:nopairs"
        self.assertEqual(operands([path], [path, path+":default"]),
                         [(path, None), ("a:b/notes","nopairs"), (path,"default")])
