import unittest
from unittest.mock import patch


class Reports(unittest.TestCase):
    def test_muted_time(self):
        from reporting import saving
        self.assertIsNone(saving("control failure", 0.7))

    def test_right_latency(self):
        from reporting import saving
        self.assertAlmostEqual(saving("right", 1.25), 20)

    def test_quality_counts(self):
        from reporting import summary
        session = dict(smoke=False, exclusion="", joint={"a":"left","b":"right",
                                                         "c":"control failure","d":"within 5%"})
        self.assertEqual(summary(session), "4 workloads | 2 differences beyond 5% | 1 within 5% | 1 control failure")

    def test_relative_time(self):
        from report import timing_change
        self.assertEqual(timing_change("left", 0.8), "right +25.0% CPU time")

    def test_reference_direction(self):
        from report import timing_change
        self.assertEqual(timing_change("right", 1.25), "right -20.0% CPU time")

    def test_single_result(self):
        from report import combined_text
        bounds = dict(cross=(0.98, 1.0, 1.02), left_self=(0.99, 1, 1.01),
                      right_self=(0.99, 1, 1.01))
        row = dict(api="ECDSA_sign", operation="sign", us=[10, 10], intervals=bounds)
        clock = dict(registration=dict(smoke=False, rounds=24), results=[row],
                     manifest=dict(sha256={"raw.csv": "abc"}))
        with patch("report.report_header", return_value=["host"]):
            text = combined_text(dict(cpu=clock, wall=clock, exclusion="",
                                      joint={"sign": "within 5%"}))
        self.assertIn("ECDSA_sign", text.splitlines()[0])
        self.assertEqual(text.count("within 5%"), 1)
        self.assertNotIn("1 workload", text)

    def test_smoke_list(self):
        from report import ascii_report
        with patch("report.report_header", return_value=[]):
            text = ascii_report(dict(registration=dict(smoke=True),
                                     results=[dict(operation="sign"), dict(operation="verify")]))
        self.assertIn("no timing", text.lower())
        self.assertEqual(text.splitlines()[-2:], ["ECDSA_sign", "ECDSA_verify"])

    def test_table_units(self):
        from reporting import text_report
        session = dict(smoke=False, exclusion="", joint={"sign": "within 5%"},
                       estimator="paired-v3", builds={})
        row = dict(operation="sign", api="ECDSA_sign", cpu_left_us=1, cpu_right_us=1, cpu_cross_ratio=1,
                   cpu_cross_low=0.99, cpu_cross_high=1.01, decision="within 5%")
        info = dict(smoke=False, cpu="cpu", arch="arm64", os="Linux", kernel="", logical=1,
                    suite="core", raw_sha256="abc", registered="today", peak_load=None,
                    left_compiler="cc", right_compiler="cc", observations=[row])
        session["builds"] = {"left": {}, "right": {}}
        with patch("reporting.identify", return_value="build"):
            text = text_report([session], [info], "markdown")
        header = next(line for line in text.splitlines() if line.startswith("| API"))
        self.assertIn("us/call", header)
        self.assertIn("left/right", header)
