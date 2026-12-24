import csv
import json
from pathlib import Path
import tempfile
import unittest

from campaign import ROOT, FIXTURE, digest, schedule
from report import outcome, replay
from suites import CORE


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        cycles = dict.fromkeys(CORE, 2)
        self.rows = [row + [30, 100, 110, i] for i, row in
                     enumerate(schedule(cycles, 2, 384107008), 1)]
        self.reg = dict(version=2, suite="core", smoke=True, seed=384107008,
                        rounds=2, cycles=cycles, controls=1.02, margin=1.05,
                        bootstrap=10000, block=2, fixture_sha256=digest(FIXTURE),
                        registry_sha256=digest(ROOT/"operations.json"),
                        builds={side:dict(repo="aws-lc", commit=token*40,
                                          worker_sha256=token*64, archive=token*64,
                                          preflight="15 fixtures passed")
                                for side,token in [("left","a"),("right","b")]})
        self.write()
        self.assertEqual(len(replay(self.root)["results"]), len(CORE))

    def write(self):
        (self.root/"registration.json").write_text(json.dumps(self.reg))
        (self.root/"host.jsonl").write_text('{"round":1}\n{"round":2}\n')
        with (self.root/"raw.csv").open("w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow("round operation arm leg label side cycles offset n cpu_ns wall_ns start_ns".split())
            writer.writerows(self.rows)
        files = ["registration.json","host.jsonl","raw.csv"]
        manifest = dict(batches=len(self.rows),sha256={k:digest(self.root/k) for k in files})
        (self.root/"manifest.json").write_text(json.dumps(manifest))


    def test_empty_verified_query(self):
        import subprocess
        command = ["./dyno", "results", "point_add", "--from", self.root, "--json"]
        run = subprocess.run([*command, "--allow-empty"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout), {"sessions": []})
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)

    def test_replay_comparison(self):
        import subprocess
        capture = self.root / "capture"
        capture.mkdir()
        for name in ("registration.json", "manifest.json", "raw.csv", "host.jsonl"):
            (self.root/name).rename(capture/name)
        (self.root/"lock.json").write_text("{}")
        command = ["./dyno", "replay", "--timer", "both", "--json", "--from"]
        result = subprocess.run([*command, self.root], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, subprocess.check_output([*command, capture]))

    def test_explain_pair_root(self):
        from types import SimpleNamespace
        from explain import explain
        capture = self.root / "capture"
        capture.mkdir()
        for name in ("registration.json", "manifest.json", "raw.csv", "host.jsonl"):
            (self.root/name).rename(capture/name)
        args = SimpleNamespace(folder=self.root, api="ECDSA_sign", suite=None, json=True)
        try:
            result = json.loads(explain(args))
        except FileNotFoundError:
            self.fail("explain must accept the comparison output directory")
        self.assertEqual(result["raw_sha256"], digest(capture/"raw.csv"))

    def test_existing_interop_receipt(self):
        from interoperability import exchange
        output = self.root / "check.json"
        output.write_text("first receipt")
        try:
            with self.assertRaises(FileExistsError):
                exchange(self.root/"unbuilt", output)
        except FileNotFoundError:
            self.fail("refuse to overwrite before reading or probing the build")
        self.assertEqual(output.read_text(), "first receipt")

    def test_without_fixture(self):
        from unittest.mock import patch
        with patch("report.FIXTURE", self.root/"absent"):
            self.assertEqual(len(replay(self.root)["results"]), len(CORE))

    def test_original_corpus(self):
        self.reg["fixture_sha256"] = "74e4b6e0685acfa723db4a2daaea4a11444017f3f27a1ba2165585470fce0e5c"
        self.write()
        self.assertEqual(len(replay(self.root)["results"]), len(CORE))

    def test_previous_registry(self):
        self.reg["registry_sha256"] = "aba5dfaf732bc7da7cbf398c4cdc56ac5f7e51eb75ef4046fca3d3b4bc74428e"
        self.write()
        self.assertEqual(replay(self.root)["registration"], self.reg)

    def test_unknown_registry(self):
        self.reg["registry_sha256"] = "0" * 64
        self.write()
        with self.assertRaisesRegex(ValueError, "registry"):
            replay(self.root)

    def test_changed_registry(self):
        from unittest.mock import patch
        self.reg["registry_sha256"] = "aba5dfaf732bc7da7cbf398c4cdc56ac5f7e51eb75ef4046fca3d3b4bc74428e"
        self.write()
        with patch("evidence.REGISTRY_SHA256", "f" * 64):
            with self.assertRaisesRegex(ValueError, "registry"):
                replay(self.root)

    def test_curve_export(self):
        from curves import P521
        from share import export
        from suites import registry_digest
        import subprocess

        self.reg.update(host=dict(os="Darwin", arch="arm64"), registered="2026-12-15T00:00:00Z")
        self.write()
        folder = self.root/"exports"
        export(self.root, folder/"old")
        self.rows[0][-3] += 1  # Distinct raw samples, as in two separate sessions.
        self.reg.update(curve="p521", registry_sha256=registry_digest(P521),
                        fixture_sha256=P521.corpus)
        for build in self.reg["builds"].values():
            build["curve"] = "p521"
        self.write()
        export(self.root, folder/"new")
        data = subprocess.check_output(["./dyno", "results", "--from", folder,
                                        "--bench", "p521", "--json"])
        self.assertEqual([s["paths"] for s in json.loads(data)["sessions"]],
                         [[str(folder/"new")]])

    def test_curve_replay(self):
        self.reg["curve"] = "p521"
        self.write()
        with self.assertRaisesRegex(ValueError, "curve|[Ff]ixture"):
            replay(self.root)

    def test_unknown_fixture(self):
        from unittest.mock import patch
        self.reg["fixture_sha256"] = "f"*64
        self.write()
        with patch("report.FIXTURE", self.root/"absent"):
            with self.assertRaisesRegex(ValueError, "Fixture"):
                replay(self.root)

    def test_local_fixture_mismatch(self):
        from unittest.mock import patch
        changed = self.root/"different.tsv"
        changed.write_text("changed corpus")
        with patch("report.FIXTURE", changed):
            with self.assertRaisesRegex(ValueError, "Fixture"):
                replay(self.root)

    def test_registration_snapshot(self):
        from unittest.mock import patch
        original = Path.read_bytes
        target = self.root/"registration.json"

        def replace_after_read(path):
            data = original(path)
            if path == target:
                path.write_text(json.dumps(dict(self.reg, registered="changed")))
            return data

        with patch.object(Path, "read_bytes", replace_after_read):
            result = replay(self.root)
        self.assertEqual(result["registration"], self.reg)

    def test_confirmation_concurrency(self):
        from share import export
        self.reg.update(host=dict(os="Darwin"), concurrent=True,
                        confirmation=dict(checks=[]))
        self.write()
        shared = self.root/"shared"
        export(self.root, shared)
        self.assertTrue(replay(shared)["registration"]["concurrent"])

    def test_receipt_worker(self):
        from interoperability import verify_receipt
        def receipt(side, other):
            return dict(self.reg["builds"][side], answers=135, fresh_signatures=60,
                        peer_positive_checks=120, peer_changed_digest_rejections=120,
                        verified_by=other)
        check = dict(corpus=self.reg["fixture_sha256"], fixtures=15,
                     left=receipt("left", "right"), right=receipt("right", "left"))
        check["right"]["worker_sha256"] = "c"*64
        with self.assertRaisesRegex(ValueError, "right worker_sha256"):
            verify_receipt(check, self.reg["builds"])

    def test_default_replay_control(self):
        import subprocess
        from suites import workload_cycles
        for build in self.reg["builds"].values():
            build["probes"] = {"stream_sign": "supported"}
        cycles = workload_cycles("extended", self.reg["builds"], False)
        host = dict(os="Darwin", arch="arm64", placement="OS-selected", kernel="27")
        self.reg.update(host=host, registered="2026-12-15T00:00:00Z",
                        suite="extended", cycles=cycles, rounds=24, smoke=False)
        self.rows = []
        for i, row in enumerate(schedule(cycles, 24, self.reg["seed"])):
            cpu = 200 if row[2] == "cross" and row[4] == "B" else 100
            wall = 300 if row[2] == "right_self" and row[4] == "A" else cpu
            self.rows.append(row + [row[6]*15, cpu, wall, i])
        self.write()
        hostfile = self.root / "host.jsonl"
        hostfile.write_text("".join(json.dumps(dict(round=i, load=[1,1,1])) + "\n"
                                    for i in range(1,25)))
        manifest = self.root / "manifest.json"
        data = json.loads(manifest.read_bytes())
        data["sha256"]["host.jsonl"] = digest(hostfile)
        manifest.write_text(json.dumps(data))
        text = subprocess.check_output(["./dyno", "replay", "--from", self.root], text=True)
        self.assertIn("control failure", text)
        self.assertNotIn("Left lead", text)

    def test_bundle_contents(self):
        import subprocess
        import zipfile
        from report import combined
        self.reg.update(host=dict(os="Darwin",arch="arm64"), registered="2026-12-15T00:00:00Z")
        self.write()
        (self.root / "concurrent.local").write_text("private review note")
        output = self.root / "bundle.zip"
        result = subprocess.run(["./dyno","report","--from",self.root,"--format","bundle",
                                 "--public","--output",output], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        with zipfile.ZipFile(output) as archive:
            version = subprocess.check_output(["./dyno", "--version"], text=True).strip()
            self.assertIn(version, archive.read("README.txt").decode())
            self.assertFalse(any(b"private review note" in archive.read(k) for k in archive.namelist()))
            archive.extractall(self.root/"read")
        reader = self.root/"read"
        captures = list((reader/"sessions").iterdir())
        self.assertEqual(len(captures), 1)
        self.assertEqual(combined(captures[0])["joint"], combined(self.root)["joint"])
        self.assertTrue(json.loads((captures[0]/"registration.json").read_bytes())["concurrent"])
        self.assertTrue((reader/"SHA256SUMS").is_file())

    def test_result_copies(self):
        from results import discover
        from share import export
        self.reg.update(host=dict(os="Darwin", arch="arm64"), registered="2026-12-15T00:00:00Z")
        self.write()
        export(self.root, self.root/"shared")
        sessions = discover(self.root, "EVP_PKEY_sign", None)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(len(sessions[0]["paths"]), 2)
        self.assertEqual(sessions[0]["joint"], {"evp_sign": "smoke only"})

    def test_replaced_csv(self):
        raw = self.root/"raw.csv"
        raw.write_bytes(raw.read_bytes().replace(b",100,110,", b",101,110,"))
        with self.assertRaisesRegex(ValueError, "Evidence mismatch in raw.csv"):
            replay(self.root)

    def test_missing_leg(self):
        del self.rows[-4:]
        self.write()
        with self.assertRaisesRegex(ValueError, "Invalid batch count"):
            replay(self.root)

    def test_wrong_call(self):
        swap = {"sign":"evp_sign", "evp_sign":"sign"}
        for row in self.rows:
            row[1] = swap.get(row[1],row[1])
        self.write()
        with self.assertRaisesRegex(ValueError, "Unexpected operation"):
            replay(self.root)

    def test_archive_origin(self):
        side = self.reg["builds"]["left"]
        side.update(origin="supplied", profile="unknown", headers_sha256="c"*64)
        self.write()
        with self.assertRaisesRegex(ValueError, "Unverified source"):
            replay(self.root)
        del side["commit"]
        self.write()
        self.assertEqual(replay(self.root)["registration"]["builds"]["left"], side)

    def test_changed_pin(self):
        self.reg["builds"]["right"]["commit"] = "abc123"
        self.write()
        with self.assertRaisesRegex(ValueError, "Invalid commit"):
            replay(self.root)

    def test_intel_clock(self):
        from share import export
        self.reg["host"] = dict(os="Linux",arch="x86_64",
                                cpu="Intel(R) Xeon(R) CPU @ 2.40GHz")
        self.write()
        folder = self.root/"share"
        export(self.root, folder)
        self.assertEqual(replay(folder)["registration"]["host"]["cpu"],
                         "Intel(R) Xeon(R) CPU at 2.40GHz")

    def test_macos_clock_export(self):
        from share import export
        model = "machdep.cpu.brand_string"
        self.reg["host"] = {"os": "Darwin", "arch": "x86_64", model: "Intel Core i7 @ 2.60GHz"}
        self.write()
        folder = self.root/"share"
        export(self.root, folder)
        self.assertEqual(replay(folder)["registration"]["host"][model], "Intel Core i7 at 2.60GHz")

    def test_export_concurrency(self):
        from share import export
        from measurement import telemetry_status

        self.reg["host"] = dict(os="Darwin", arch="arm64")
        self.write()
        (self.root/"concurrent.local").write_text("private build label")
        shared = self.root/"shared"
        export(self.root, shared)
        public = replay(shared)["registration"]
        self.assertNotIn("confirmation", public)
        self.assertNotIn("private build label", json.dumps(public))
        self.assertFalse((shared/"concurrent.local").exists())
        samples = [dict(round=i, load=[2, 3, 4]) for i in range(1, 25)]
        self.assertEqual(telemetry_status(samples, public, False), (2, "concurrent work"))


class Controls(unittest.TestCase):
    def test_right_control(self):
        self.assertEqual(outcome([2, 3, 4], [.995, 1, 1.005], [.99, 1, 1.03]),
                         "Control failed")
