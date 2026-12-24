import unittest
import hostinfo
from unittest.mock import patch


class LinuxHost(unittest.TestCase):
    def test_linux_cpu_label(self):
        raw = "Architecture: aarch64\nVendor ID: Apple\nModel name: -\n"
        self.assertEqual(hostinfo.cpu_label(raw, "aarch64"), "Apple aarch64 (model unknown)")

    def test_host_metadata(self):
        note = dict(label="b3f5a9934c1e9b77", instance_type="c8g.2xlarge",
                    region="us-west-2", image="ami-0123456789abcdef0")
        self.assertEqual(hostinfo.validate(note), note)
        with self.assertRaises(ValueError):
            hostinfo.validate(dict(note, instance_id="i-0123456789abcdef0"))

    def test_linux_without_inventory(self):
        with patch("hostinfo.subprocess.check_output", side_effect=FileNotFoundError), \
                patch("hostinfo.os.sched_getaffinity", return_value={1, 3}, create=True):
            host = hostinfo.linux("x86_64")
        self.assertEqual(host["allowed_cpus"], [1, 3])
        self.assertIn("unknown", host["cpu"])

    def test_limited_build(self):
        with patch("hostinfo.os.cpu_count", return_value=32), \
                patch("hostinfo.os.sched_getaffinity", return_value=set(range(6)), create=True), \
                patch("hostinfo.cpu_quota", return_value=2):
            self.assertEqual(hostinfo.build_jobs(), 2)
