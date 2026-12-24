import fcntl
import tempfile
import unittest
from unittest.mock import patch


class Readiness(unittest.TestCase):
    def test_brand_independent_start(self):
        from readiness import reason
        host = {"machdep.cpu.brand_string": "Apple M5 Max", "logical": 18}
        self.assertEqual(reason(host, 8.0, ""), "")

    def test_load_policy_replay(self):
        from measurement import ROUNDS, telemetry_status
        from load_policy import policy
        samples = [dict(round=i, load=[18]) for i in range(1, ROUNDS+1)]
        host = dict(logical=18)
        reg = dict(version=3, host=host, load_policy=policy(host))
        self.assertEqual(telemetry_status(samples, reg, False), (18, "high load"))
        legacy = dict(version=2, host=host)
        self.assertEqual(telemetry_status(samples, legacy, False), (18, ""))
        host["machdep.cpu.brand_string"] = "Apple M5 Max"
        self.assertEqual(telemetry_status(samples, legacy, False), (18, "high load"))

    def test_invalid_policy(self):
        from load_policy import check_policy, policy
        host = dict(logical=8)
        with self.assertRaisesRegex(ValueError, "load policy"):
            check_policy(dict(version=3, host=host, load_policy=policy(dict(logical=32))))

    def test_thermal_limit(self):
        from readiness import reason
        self.assertIn("thermal", reason({"logical":8}, 1, "CPU_Speed_Limit = 76"))

    def test_contended_lock(self):
        from readiness import acquire, HostBusy
        with tempfile.NamedTemporaryFile() as held, open(held.name, "a") as other:
            fcntl.flock(held, fcntl.LOCK_EX)
            with patch("readiness.os.getloadavg", return_value=(0,0,0)):
                with self.assertRaisesRegex(HostBusy, "measurement"):
                    acquire(other, {"os":"Linux", "logical":4}, 0)

    def test_wait_deadline(self):
        from readiness import acquire, HostBusy
        with tempfile.TemporaryFile() as lock, \
                patch("readiness.os.getloadavg", return_value=(9,0,0)), \
                patch("readiness.time.sleep") as sleep, \
                patch("readiness.time.monotonic", side_effect=[0,0,2,2,2]):
            with self.assertRaisesRegex(HostBusy, "load"):
                acquire(lock, {"os":"Linux", "logical":4}, 2)
            sleep.assert_called_once_with(2)

    def test_retry_format(self):
        from argparse import Namespace
        from pathlib import Path
        from build import measure
        from readiness import HostBusy
        args = Namespace(action="run", pair=None, mode="review", wait_idle=10,
                         host=None, json=False, verbose=False, format="slack")
        with tempfile.TemporaryDirectory() as tmp, \
                patch("build.read_workers", return_value=({}, {})), \
                patch("build.collect", side_effect=HostBusy("busy")), \
                self.assertRaises(HostBusy) as error:
            root = Path(tmp)
            measure(root/"lock.json", root/"capture", root/"build", False, 1, options=args)
        argv = error.exception.command
        self.assertIn("--format", argv)
        self.assertEqual(argv[argv.index("--format") + 1], "slack")
