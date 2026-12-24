import json
from pathlib import Path
import subprocess
import tempfile
import unittest


def dependency(base):
    repo = base / "local bignum"
    repo.mkdir()
    for name in ("include/s2n-bignum.h", "arm/Makefile", "x86/Makefile"):
        path = repo / name
        path.parent.mkdir()
        path.touch()
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "base"],
                 ["commit", "--allow-empty", "-qm", "tip"]):
        subprocess.run(["git", "-C", repo, "-c", "user.name=Test", "-c",
                        "user.email=test@example.org", "-c", "commit.gpgsign=false", *args],
                       check=True)
    return repo


class ComparePreview(unittest.TestCase):
    def test_wrong_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = dependency(Path(tmp))
            result = subprocess.run([
                "./dyno", "compare", "--left", "aws-lc:HEAD", "--left-path", root,
                "--right", "aws-lc:HEAD", "--right-path", root,
                "--right-bignum", f"{root}/arm@HEAD", "--preview"
            ], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("s2n-bignum", result.stderr)

    def test_import_pin(self):
        with tempfile.TemporaryDirectory(prefix="local sources ") as tmp:
            repo = Path(tmp) / "checkout"

            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", repo, "-c", "user.name=Test", "-c",
                     "user.email=test@example.org", "-c", "commit.gpgsign=false", *args],
                    text=True).strip()

            repo.mkdir()
            git("init", "-q")
            dep_repo = dependency(Path(tmp))
            parent = subprocess.check_output(["git", "-C", dep_repo, "rev-parse", "HEAD^"],
                                             text=True).strip()
            git("commit", "--allow-empty", "-qm", "tip")
            result = subprocess.run([
                "./dyno", "compare", "--left", "aws-lc:HEAD", "--left-path", repo,
                "--right", "aws-lc:HEAD", "--right-path", repo,
                "--right-bignum", f"{dep_repo}@HEAD^", "--preview", "--json",
            ], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            locked = json.loads(result.stdout)
            dep = locked["right"]["bignum"]["source"]
            self.assertEqual(locked["sources"][dep]["commit"], parent)
            self.assertEqual(locked["left"]["bignum"], {"mode": "vendored"})
            self.assertNotIn(str(repo), result.stdout)

    def test_pair_lock(self):
        with tempfile.TemporaryDirectory(prefix="checked pair ") as tmp:
            pair = Path(tmp)
            build = pair / "build"
            build.mkdir()
            (build / "build.json").write_text('{"lock_sha256":"stale"}')
            (pair / "lock.json").write_text("{}")
            output = pair / "timing"
            cmd = ["./dyno", "run", "--pair", pair, "--suite", "core", "--output", output]
            for flags, reason in (([], "Stale build"), (["--build-dir", build], "--build-dir")):
                result = subprocess.run(cmd + flags, capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn(reason, json.loads(result.stderr)["error"])
                self.assertFalse(output.exists())

    def test_positional_revision(self):
        with tempfile.TemporaryDirectory(prefix="fork @ user ") as tmp:
            repo = Path(tmp)
            base = repo / "include/openssl/base.h"
            base.parent.mkdir(parents=True)
            def git(*args):
                return subprocess.check_output([
                    "git", "-C", repo, "-c", "user.name=Test", "-c",
                    "user.email=test@example.org", "-c", "commit.gpgsign=false",
                    *args], text=True).strip()
            git("init", "-q")
            base.write_text("#define OPENSSL_IS_AWSLC\n")
            git("add", ".")
            git("commit", "-qm", "original")
            original = git("rev-parse", "HEAD")
            base.write_text("#define OPENSSL_IS_BORINGSSL\n")
            git("commit", "-qam", "switch")
            base.write_text("uncommitted edit\n")
            result = subprocess.run([
                "./dyno", "compare", f"{repo}@HEAD^", repo, "--bignum",
                f"{dependency(repo)}@HEAD", "--preview", "--json"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            spec = json.loads(result.stdout)
            self.assertEqual(spec["sources"]["left"]["commit"], original)
            self.assertEqual(spec["sources"]["left"]["repo"], "aws-lc")
            self.assertEqual(spec["sources"]["right"]["repo"], "boringssl")
            self.assertEqual(spec["left"]["bignum"]["mode"], "import")
            self.assertEqual(base.read_text(), "uncommitted edit\n")

    def test_archive_header_ambiguity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "lib/libcrypto.a"
            archive.parent.mkdir()
            archive.write_bytes(b"!<arch>\n")
            for parent in (root, archive.parent):
                headers = parent / "include/openssl"
                headers.mkdir(parents=True)
                (headers / "base.h").write_text("#define OPENSSL_IS_AWSLC\n")
            result = subprocess.run(["./dyno", "compare", archive, archive, "--preview"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Multiple header trees", result.stderr)
            self.assertIn("--left-include", result.stderr)

    def test_compare_patch_side(self):
        import argparse
        from compare import arguments, specification
        parser = argparse.ArgumentParser()
        arguments(parser.add_subparsers())
        with tempfile.TemporaryDirectory() as tmp:
            diff = Path(tmp)/"review.patch"
            diff.write_text("side selection only")
            args = parser.parse_args(["compare", "--left", "aws-lc:HEAD",
                                      "--right", "boringssl:HEAD", "--left-path", tmp,
                                      "--right-path", tmp, "--right-patch", str(diff)])
            spec, _ = specification(args)
            self.assertEqual(spec["sources"]["right"].get("patch"), str(diff.resolve()))
            self.assertNotIn("patch",spec["sources"]["left"])

    def test_baseline_pairs(self):
        from compare import baseline_pairs
        self.assertEqual(baseline_pairs(["A","B","C"]), [["A","B"],["A","C"]])

    def test_reference_drift(self):
        from compare import verify_reference
        record = dict(commit="a"*40, worker_sha256="b"*64)
        with self.assertRaisesRegex(ValueError, "reference"):
            verify_reference(record, dict(record,worker_sha256="c"*64))


class ResultDelivery(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        headers = self.root / "include/openssl"
        headers.mkdir(parents=True)
        (headers / "base.h").write_text("#define OPENSSL_IS_AWSLC 1\n")
        for h in "bn bytestring hpke evp sha ec ec_key ecdh ecdsa err nid".split():
            (headers / f"{h}.h").touch()
        self.left, self.right = self.root / "a.a", self.root / "b.a"
        for path in (self.left, self.right):
            path.write_bytes(b"!<arch>\n")
        self.command = ["./dyno", "compare", self.left, self.right, "--preview"]

    def test_lock_before_output(self):
        import os
        output = self.root / "run"
        env = dict(os.environ, P384_DYNO_MEASUREMENT_LOCK=str(self.root / "missing" / "lock"))
        result = subprocess.run(["./dyno", "compare", self.left, self.right,
                                 "--api", "EVP_PKEY_sign", "--output", output,
                                 "--cache-dir", self.root / "cache", "--json"],
                                env=env, capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertFalse(output.exists())
        self.assertIn("P384_DYNO_MEASUREMENT_LOCK", json.loads(result.stderr.splitlines()[-1])["error"])

    def test_closed_result_pipe(self):
        import os
        events = self.root / "events"
        reader, writer = os.pipe()
        os.close(reader)
        env = os.environ.copy()
        env.pop("PYTHONUNBUFFERED", None)
        with os.fdopen(writer, "wb") as out:
            run = subprocess.run([*self.command, "--json", "--events", events],
                                 stdout=out, stderr=subprocess.PIPE, env=env)
        self.assertEqual(json.loads(events.read_text().splitlines()[-1])["event"], "failed")
        self.assertEqual(run.returncode, 141)
        self.assertNotIn(b"Traceback", run.stderr)
        self.assertNotIn(b"Broken pipe", run.stderr)

    def test_bench_preview(self):
        def preview(*options):
            return subprocess.check_output([*self.command, *options], text=True, stderr=subprocess.PIPE)

        self.assertIn("execution check only", preview())
        timed = preview("--bench", "P-521")
        self.assertIn("quick timing | libcrypto suite", timed)
        self.assertIn("P-521", timed)
        self.assertIn("quick timing | evp_sign", preview("--bench", "p521", "--api", "EVP_PKEY_sign"))
        self.assertIn("execution check only", preview("--bench", "p521", "--mode", "smoke"))

    def test_local_preview_paths(self):
        run = subprocess.run(self.command, capture_output=True, text=True, check=True)
        self.assertLess(run.stdout.index(str(self.left)), run.stdout.index(str(self.right)))
        self.assertIn(str(self.root / "include"), run.stdout)

    def test_control_before_ratio(self):
        from report import combined_text
        api = "EC_hash_to_curve_p384_xmd_sha384_sswu"
        row = dict(api=api, operation="hash_to_curve", us=[30, 19], intervals=dict(
            cross=[1.56, 1.565, 1.57], left_self=[1.1, 1.2, 1.3], right_self=[.99, 1, 1.01]))
        host = dict(arch="arm64", os="Darwin", kernel="27", placement="default")
        cpu = dict(results=[row], manifest={"sha256": {"raw.csv": "0"*64}},
                   registration=dict(host=host, smoke=False, registered="today", builds={}))
        text = combined_text(dict(cpu=cpu, wall=cpu, exclusion=None,
                                  joint={"hash_to_curve": "control failure"}))
        visible = "\n".join(line[:80] for line in text.splitlines())
        self.assertIn("control failure", visible[visible.index(api):visible.index("1.565")].lower())


class LibraryCapabilities(unittest.TestCase):
    def test_missing_probe(self):
        from capabilities import matrix
        a = dict(repo="openssl", worker_sha256="a"*64, archive="1"*64, probes={})
        b = dict(a, repo="aws-lc", probes={"point_add":"supported"})
        row = matrix([a,b])["operations"]["point_add"]
        self.assertEqual(row, ["unprobed", "supported"])

    def test_conflicting_headers(self):
        from providers import family
        with self.assertRaises(ValueError):
            family("#define OPENSSL_IS_AWSLC 1", "#define OPENSSL_VERSION_MAJOR 3")

    def test_single_preview(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "VERSION.dat").write_text("MAJOR=3\n")
            (root / "Configure").touch()
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=fixture@example.org",
                            "-c", "commit.gpgsign=false", "commit", "-qm", "OpenSSL"], cwd=root, check=True)
            result = subprocess.run([Path("dyno").resolve(), "run", root, "--preview", "--json"],
                                    cwd=root, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            sources = json.loads(result.stdout)["sources"]
            self.assertEqual(sources["left"]["repo"], "openssl")
            self.assertEqual(sources["left"], sources["right"])
            self.assertFalse((root/"runs").exists())


class SingleInput(unittest.TestCase):
    def test_single_smoke(self):
        import compare
        from argparse import Namespace
        from suites import timing_request
        from unittest.mock import patch

        args = Namespace(source="local", include=None, api=None, suite=None,
                         smoke=True, mode=None, wait_idle=0, json=False, preview=True)
        with patch("compare.compare", side_effect=timing_request):
            _, smoke, _ = compare.single(args)
        self.assertTrue(smoke)
