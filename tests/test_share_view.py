import subprocess
import unittest


def sample():
    build = dict(repo="aws-lc", commit="a"*40, archive="c"*64, worker_sha256="d"*64)
    row = dict(operation="evp_sign", api="EVP_PKEY_sign", us=[20, 16],
               intervals=dict(cross=(1.2, 1.25, 1.3), left_self=(1, 1, 1), right_self=(1, 1, 1)))
    return dict(curve="p384", suite="libcrypto", rounds=24, estimator="paired-v3",
                smoke=False, host=dict(cpu="Test CPU", arch="arm64", os="Linux", kernel="6"),
                builds=dict(left=build, right=dict(build, commit="b"*40)), exclusion="",
                registered="today", raw_sha256="1"*64, cpu=[row], wall=[row],
                joint={"evp_sign": "right"})


class ShareView(unittest.TestCase):
    def test_share_series(self):
        from reporting import plain_report
        a, b = sample(), sample()
        b["builds"]["right"]["commit"] = "f"*40
        b["joint"]["evp_sign"] = "control failure"
        text = plain_report([a, b], "slack", 80, grouped=True)
        self.assertEqual(text.count("```"), 2)
        self.assertEqual(text.count("EVP_PKEY_sign"), 1)
        self.assertIn("-20.0%", text)
        self.assertIn("control failure", text)
        self.assertIn("baseline", text.lower())

    def test_share_format_conflict(self):
        p = subprocess.run(["./dyno", "replay", "--from", ".", "--timer", "cpu",
                            "--format", "slack"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stdout, "")
        self.assertIn("--timer both", p.stderr)

    def test_shared_settings(self):
        from reporting import plain_report
        s = sample()
        s["host"]["study_host"] = {"label": "aaaabbbbccccdddd"}
        s["builds"]["left"]["settings"] = {"configure": ["--prefix=/home/local-dev/tool"]}
        text = plain_report([s], "slack", 80)
        self.assertNotIn("local-dev", text)
        self.assertNotIn("aaaabbbbccccdddd", text)
        self.assertIn("Test CPU", text)

    def test_share_one(self):
        from reporting import plain_report
        s = sample()
        s["joint"]["evp_sign"] = "control failure"
        text = plain_report([s], "ascii", 80)
        self.assertIn("control failure", text)
        self.assertNotIn("16.000", text)

    def test_legacy_view(self):
        from reporting import comparison_text
        s = sample()
        del s["estimator"]
        result = dict(cpu=dict(registration=s, results=s["cpu"]), joint=s["joint"], exclusion="")
        self.assertIn("legacy-v2", comparison_text([result], "ascii"))
        self.assertNotIn("estimator", result["cpu"])

    def test_series_host(self):
        from series import summary
        s = sample()
        s["host"]["study_host"] = dict(label="aaaabbbbccccdddd", image="ami-11111111",
                                       region="us-west-2", instance_type="c7g.large")
        line = next(line for line in summary([s, s]).splitlines() if line.startswith("CPU "))
        self.assertEqual(line.split(), ["CPU", "Test", "CPU", "c7g.large", "(arm64)"])

    def test_archive_compiler(self):
        from reporting import describe
        s = sample()
        s["peak_load"] = 1
        s["builds"]["left"] = dict(repo="aws-lc", origin="supplied", archive="c"*64,
                                   toolchain=["clang version 21"])
        s["builds"]["right"]["toolchain"] = ["clang version 20"]
        info = describe(s)
        self.assertIsNone(info["left_compiler"])
        self.assertEqual(info["right_compiler"], "clang version 20")
