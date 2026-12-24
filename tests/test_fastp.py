import subprocess
import tempfile
import unittest
from pathlib import Path


class FastP(unittest.TestCase):
    def test_note_checkout(self):
        from providers import identify_source
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                subprocess.run(["git", "-C", tmp, *args], check=True)
            git("init", "-q")
            note = Path(tmp) / "notes/000002-fast-p521-p384"
            for name in ("code/small/c/fastp.h", "bench/adapter.h", "bench/mac/small.c"):
                path = note / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            git("add", ".")
            git("-c", "user.name=Test", "-c", "user.email=test@example.org",
                "commit", "-qm", "fixture")
            (note / "code/small/c/fastp.h").unlink()
            self.assertEqual(identify_source(tmp, "HEAD"), "fastp")

    def test_fastp_intersection(self):
        from capabilities import matrix
        from suites import workload_cycles
        builds = dict(left=dict(repo="fastp", curve="p521", probes={}),
                      right=dict(repo="aws-lc", curve="p521", probes={}))
        cycles = workload_cycles("libcrypto", builds, False)
        self.assertEqual(list(cycles), ["ecdsa_raw_sign", "ecdsa_raw_verify", "keygen_encode", "ecdh_decode"])
        self.assertEqual(matrix(list(builds.values()))["common"], list(cycles))

    def test_unavailable_api(self):
        from suites import selection
        with self.assertRaisesRegex(ValueError, "EVP_PKEY_sign"):
            selection(["EVP_PKEY_sign"], "libcrypto", fastp=True)

    def test_cross_check(self):
        from curves import P384
        from interoperability import verify_receipt
        builds = dict(left=dict(repo="aws-lc"), right=dict(repo="fastp"))
        counts = dict(answers=15, fresh_signatures=15, peer_positive_checks=15,
                      peer_changed_digest_rejections=15)
        receipt = dict(fixtures=15, corpus=P384.corpus, left=dict(counts, **builds["left"], verified_by="right"),
                       right=dict(counts, **builds["right"], verified_by="left"))
        verify_receipt(receipt, builds)
        receipt["right"]["peer_changed_digest_rejections"] = 0
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            verify_receipt(receipt, builds)
