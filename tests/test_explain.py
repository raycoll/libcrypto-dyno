import json
import subprocess
import unittest


class Explain(unittest.TestCase):
    def test_point_variants(self):
        result = subprocess.run(
            ["./dyno", "explain", "EC_POINT_mul", "--suite", "core", "--json"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = json.loads(result.stdout)["workloads"]
        self.assertEqual({row["id"] for row in rows}, {"mul_base", "mul_peer", "mul_both"})
        self.assertEqual(len({row["boundary"] for row in rows}), 3)

    def test_libcrypto_scope(self):
        from suites import CORE, OPERATIONS, workload_cycles
        result = subprocess.run(
            ["./dyno", "explain", "--suite", "libcrypto", "--json"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = json.loads(result.stdout)["workloads"]
        shared = {k for k,v in OPERATIONS.items() if v["scope"] == "both"}
        self.assertEqual({r["id"] for r in rows}, shared)
        self.assertEqual(len(shared), 39)
        builds = {side: dict(repo=repo, probes=dict.fromkeys(OPERATIONS,"supported"))
                  for side, repo in (("left","aws-lc"),("right","boringssl"))}
        cycles = workload_cycles("libcrypto", builds, False)
        self.assertEqual(set(cycles), shared)
        self.assertEqual(cycles["evp_sign"], CORE["evp_sign"] // 8)
        self.assertEqual(set(workload_cycles("libcrypto", builds, True).values()), {2})
        builds["right"]["probes"]["stream_sign"] = "unsupported"
        self.assertEqual(set(workload_cycles("libcrypto", builds, False)), shared-{"stream_sign"})

    def test_screen_order(self):
        result = subprocess.run(
            ["./dyno", "explain", "--suite", "libcrypto", "--json"],
            capture_output=True, text=True, check=True)
        rows = json.loads(result.stdout)["workloads"]
        self.assertEqual([r["id"] for r in rows[:2]], ["evp_sign", "sign"])

    def test_api_schedule(self):
        from suites import CORE, OPERATIONS, workload_cycles, selection
        builds = {side: dict(repo=repo, probes=dict.fromkeys(OPERATIONS, "supported"))
                  for side,repo in (("left","aws-lc"), ("right","boringssl"))}
        ids = selection(["EVP_PKEY_sign", "EC_POINT_mul"], "review")
        self.assertEqual(set(ids), {"evp_sign", "mul_base", "mul_peer", "mul_both"})
        self.assertEqual(workload_cycles("review", builds, False, ids), {k: CORE[k] for k in ids})

    def test_api_unavailable(self):
        from suites import workload_cycles
        builds = {side: {"probes": {}} for side in ("left", "right")}
        with self.assertRaisesRegex(ValueError, "stream_sign"):
            workload_cycles("libcrypto", builds, False, ["stream_sign"])
