import json
import subprocess
import unittest


class MeasurementDisplay(unittest.TestCase):
    def test_review_plan(self):
        from suites import timing_preview
        text = timing_preview("review", False, ["evp_sign"])
        self.assertIn("review timing", text)
        self.assertIn("24 paired rounds", text)
        self.assertIn("2,880 calls per batch", text)
        self.assertIn("360 calls per batch", timing_preview("libcrypto", False, ["evp_sign"]))
        self.assertNotIn("calls per batch", timing_preview("review", False, ["sign", "verify"]))

    def test_recorded_batch(self):
        from timing_header import measurement_facts
        reg = dict(suite="review", smoke=False, rounds=24, cycles={"sign": 64})
        facts = dict(measurement_facts(reg))
        self.assertEqual(facts["Mode"], "review")
        self.assertEqual(facts["Batch"], "960 calls")
        reg["cycles"]["verify"] = 16
        self.assertNotIn("Batch", dict(measurement_facts(reg)))

    def test_dispatch_display(self):
        from dispatch import dispatch_rows
        builds = [dict(repo="fastp", dispatch_request=name, dispatch=f"cpu {mask} of 65948")
                  for name, mask in [("noroutines", 412), ("nopairs", 156), ("portable", 24)]]
        rows = dict(dispatch_rows(builds))
        self.assertEqual(rows["FASTP_PAIRS"], ["on", "off", "off"])
        self.assertEqual(rows["FASTP_A64"], ["on", "on", "off"])
        self.assertEqual(rows["CPU mask"], ["412", "156", "24"])
        self.assertFalse(dict(dispatch_rows([*builds, {"repo": "aws-lc"}])))

    def test_repeated_input(self):
        p = subprocess.run(["./dyno", "run", "--input", "first:auto", "--input", "second:nopairs",
                            "--preview", "--json"], text=True, capture_output=True)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stdout, "")
        self.assertIn("dyno compare", json.loads(p.stderr)["error"])
