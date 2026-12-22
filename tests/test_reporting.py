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
        self.assertEqual(summary(session), "4 operations | 2 differences beyond 5% | 1 within 5% | 1 control failure")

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
        self.assertNotRegex(text, r"\b1 (?:operation|workload)\b")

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
        header = next(line for line in text.splitlines() if line.startswith("| "))
        self.assertTrue(header.startswith("| Operation |"))
        self.assertTrue(header.endswith("| Change |"))
        self.assertIn("us/call", header)
        self.assertIn("left/right", header)


class TimingLayout(unittest.TestCase):
    def setUp(self):
        def clock(values):
            rows = []
            for op, times, ratio in values:
                bounds = dict(cross=(ratio - .01, ratio, ratio + .01),
                              left_self=(.99, 1, 1.01), right_self=(.99, 1, 1.01))
                rows.append(dict(operation=op, us=times, intervals=bounds))
            return dict(results=rows, manifest={"sha256": {"raw.csv": "a"*64}},
                        registration=dict(registered="today", smoke=False, builds={},
                                          host=dict(os="Darwin", kernel="27", arch="arm64",
                                                    placement="OS-selected")))
        self.data = dict(cpu=clock([("evp_sign", [100, 25.1], 4), ("ecdh_lifecycle", [1, 1], 1)]),
                         wall=clock([("evp_sign", [101, 26], 3.885), ("ecdh_lifecycle", [1, 1], 1)]),
                         joint={"evp_sign": "right", "ecdh_lifecycle": "within 5%"}, exclusion="")

    def test_compact_columns(self):
        from report import combined_text
        lines = combined_text(self.data).splitlines()
        self.assertIn("CPU time per call", lines)
        header = next(line for line in lines if line.startswith("Operation"))
        self.assertEqual(" ".join(header.split()), "Operation Before (us) After (us) Change")
        first = next(s for s in lines if s.startswith("EVP_PKEY_sign"))
        last = next(s for s in lines if s.startswith("EC_KEY_generate_key + ECDH_compute_key"))
        self.assertLessEqual(max(map(len, lines)), 80)
        # The paired ratio is 4, even though the displayed medians give 100 / 25.1.
        self.assertEqual(first.split()[1:], ["100.000", "25.100", "-75.0%"])
        self.assertEqual([i for i, ch in enumerate(first) if ch == "."][:2],
                         [i for i, ch in enumerate(last) if ch == "."])
        self.assertTrue(last.endswith("within 5%"))

    def test_compact_control(self):
        from report import combined_text
        self.data["wall"]["results"][0]["intervals"]["right_self"] = (.92, 1, 1.01)
        self.data["joint"]["evp_sign"] = "control failure"
        text = combined_text(self.data)
        row = next(s for s in text.splitlines() if s.startswith("EVP_PKEY_sign"))
        self.assertEqual(row.split(), ["EVP_PKEY_sign", "control", "failure"])

    def test_detail_columns(self):
        from report import combined_text
        lines = combined_text(self.data, verbose=True).splitlines()
        controls = next(i for i, s in enumerate(lines) if s.startswith("Same-build"))
        labels, cpu, wall = lines[controls:controls+3]
        self.assertEqual([labels.index(k) + len(k) for k in ("left", "right")],
                         [i+1 for i, ch in enumerate(cpu) if ch == "]"])
        self.assertEqual(cpu[4:], wall[4:])
        self.assertIn("3.885", lines[controls-1])
        self.assertEqual(len({line for line in lines if line.startswith("us/call")}), 1)


class ComparisonHeader(unittest.TestCase):
    def setUp(self):
        def build(commit, pin):
            return dict(repo="aws-lc", commit=commit*40, s2n_commit=pin*40,
                        worker_sha256="f"*64, archive=commit*64,
                        toolchain=["Apple clang version 21.0.0 (clang-2100)"],
                        settings=dict(CMAKE_BUILD_TYPE="Release", OPENSSL_NO_ASM="OFF", FIPS="OFF"))
        self.builds = dict(left=build("a", "c"), right=build("b", "d"))
        self.reg = dict(curve="p521", registered="today", builds=self.builds, rounds=24,
                        smoke=False, host=dict(os="Darwin", kernel="27.0.0", arch="arm64",
                                               cpu="Apple M5 Max", placement="OS-selected",
                                               version="ProductName: macOS\nProductVersion: 27.0"))

    def test_shared_build(self):
        from report import report_header
        lines = report_header(dict(registration=self.reg), brief=True)
        self.assertEqual(lines[0], "P-521")
        self.assertIn("OS            macOS 27.0", lines)
        self.assertIn("CPU           Apple M5 Max (arm64)", lines)
        self.assertIn("Build         Release, assembly on, FIPS off", lines)
        self.assertEqual(" ".join(lines).count("Apple Clang 21.0.0"), 1)
        self.assertIn(["AWS-LC", "aaaaaaaa", "bbbbbbbb"], [line.split() for line in lines])
        self.assertIn(["s2n-bignum", "cccccccc", "dddddddd"], [line.split() for line in lines])

    def test_different_builds(self):
        from report import report_header
        self.builds["right"]["toolchain"] = ["clang version 20.1.0"]
        self.builds["right"]["settings"]["OPENSSL_NO_ASM"] = "ON"
        lines = report_header(dict(registration=self.reg), brief=True)
        compiler = next(line for line in lines if line.startswith("Compiler"))
        build = next(line for line in lines if line.startswith("Build "))
        self.assertLess(compiler.index("Apple Clang 21"), compiler.index("Clang 20"))
        self.assertLess(build.index("assembly on"), build.index("assembly off"))
        self.assertLessEqual(max(map(len, lines)), 80)

    def test_supplied_headers(self):
        from report import report_header
        for build in self.builds.values():
            for key in ("settings", "commit", "s2n_commit"):
                del build[key]
            build.update(origin="supplied", profile="unknown", headers_sha256="a"*64)
        lines = report_header(dict(registration=self.reg), brief=True)
        self.assertIn(["Archive", "a"*12, "b"*12], [line.split() for line in lines])
        self.assertNotIn("clang", " ".join(lines).lower())
        self.assertIn("unknown", " ".join(lines).lower())

    def test_complete_report(self):
        from reporting import render
        keys = ("evp_sign", "sign", "evp_verify", "verify", "point_add")
        bounds = dict(cross=(.99, 1, 1.01), left_self=(.99, 1, 1.01), right_self=(.99, 1, 1.01))
        rows = [dict(operation=op, api=op, intervals=bounds, us=[1, 1]) for op in keys]
        session = dict(self.reg, raw_sha256="0"*64, suite="core", estimator="paired-v3",
                       peak_load=0, exclusion="", cpu=rows, wall=rows, joint=dict.fromkeys(keys, "within 5%"))
        text = render([session], "slack")
        self.assertEqual(text.count("EC_POINT_add"), 1)
        self.assertLess(text.index("EVP_PKEY_sign"), text.index("EC_POINT_add"))
        self.assertIn("5 operations, 5 within 5%", text)

    def test_direction_counts(self):
        from report import timing_summary
        counts = timing_summary(["left", "left", "right", "within 5%", "control failure"], directional=True)
        self.assertEqual(counts, "5 operations, 1 faster, 2 slower, 1 within 5%, 1 control failure")
