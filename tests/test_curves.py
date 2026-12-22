import json
from pathlib import Path
import subprocess
import tempfile
import unittest


class Curves(unittest.TestCase):
    def test_curve_identity(self):
        from worker_cache import identity
        arm = dict(origin="supplied", repo="aws-lc", archive="a"*64, headers_sha256="b"*64)
        spec = dict(left=arm, profile="default")
        self.assertNotEqual(identity(spec, "left", {}),
                            identity(dict(spec, curve="p521"), "left", {}))

    def test_curve_receipt(self):
        from interoperability import verify_receipt
        from vectors import CORPUS
        records = {side: dict(repo="aws-lc", curve="p521") for side in ("left", "right")}
        receipt = dict(corpus=CORPUS, fixtures=15)
        for side, peer in (("left", "right"), ("right", "left")):
            receipt[side] = dict(repo="aws-lc", verified_by=peer, answers=135,
                                 fresh_signatures=60, peer_positive_checks=120,
                                 peer_changed_digest_rejections=120)
        with self.assertRaisesRegex(ValueError, "curve|corpus"):
            verify_receipt(receipt, records)

    def test_curve_catalog(self):
        data = json.loads(subprocess.check_output(
            ["./dyno", "explain", "--bench", "p521", "--json"]))
        self.assertEqual(data, json.loads(subprocess.check_output(
            ["./dyno", "explain", "p521", "--json"])))
        self.assertEqual(data["curve"], "p521")
        rows = {row["id"]: row for row in data["workloads"]}
        self.assertEqual(len(rows), 38)
        self.assertEqual({row["scope"] for row in rows.values()}, {"both"})
        self.assertIn("SHA-512", rows["evp_sign"]["boundary"])
        self.assertIn("64-byte", rows["evp_sign"]["boundary"])
        self.assertIn("66-byte", rows["ecdh"]["boundary"])
        self.assertNotIn("hash_to_curve", rows)

    def test_one_benchmark(self):
        result = subprocess.run(["./dyno", "explain", "--bench", "p384", "--bench", "p521", "--json"],
                                text=True, capture_output=True)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn("one benchmark", json.loads(result.stderr)["error"])

    def test_saved_benchmark(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp)
            (pair / "lock.json").write_text('{"curve":"p521"}')
            output = pair / "timing"
            result = subprocess.run(["./dyno", "run", "--pair", pair, "--bench", "p384",
                                     "--output", output, "--json"], text=True, capture_output=True)
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            self.assertIn("P-521", json.loads(result.stderr)["error"])
            self.assertFalse(output.exists())

    def test_p521_vectors(self):
        from vectors import generate
        self.assertEqual(generate("p521"), Path("native/public-p521.txt").read_bytes())
