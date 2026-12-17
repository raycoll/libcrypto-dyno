import fcntl
import tempfile
import unittest
from unittest.mock import patch


class Readiness(unittest.TestCase):
    def test_m5_max_load_limit(self):
        from readiness import reason
        host = {"machdep.cpu.brand_string": "Apple M5 Max", "logical": 18}
        self.assertIn("load", reason(host, 8.0, ""))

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
