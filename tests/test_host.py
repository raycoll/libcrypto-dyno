import unittest
import hostinfo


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
