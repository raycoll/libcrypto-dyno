from pathlib import Path
import tempfile
import unittest


class WorkerCache(unittest.TestCase):
    def test_dependency_identity(self):
        from worker_cache import identity
        pin = dict(repo="aws-lc", commit="a"*40, tree="b"*40)
        dep = dict(repo="s2n-bignum", commit="c"*40, tree="d"*40)
        spec = dict(sources=dict(wrapper=pin, dep=dep), profile="default",
                    left=dict(source="wrapper", bignum=dict(mode="import", source="dep")))
        before = identity(spec, "left", {})
        # Two commits with identical source trees still have distinct provenance.
        dep["commit"] = "e"*40
        self.assertNotEqual(before, identity(spec, "left", {}))

    def test_archive_headers(self):
        from worker_cache import identity
        side = dict(origin="supplied", repo="aws-lc", archive="a"*64, headers_sha256="b"*64)
        spec = dict(left=side, profile="default")
        before = identity(spec, "left", {})
        side["headers_sha256"] = "c"*64
        self.assertNotEqual(before, identity(spec, "left", {}))

    def test_changed_toolchain(self):
        from worker_cache import identity
        pin = dict(repo="boringssl", commit="a"*40, tree="b"*40)
        spec = dict(sources=dict(b=pin), profile="default", right=dict(source="b"))
        self.assertNotEqual(identity(spec, "right", {"clang":"old"}),
                            identity(spec, "right", {"clang":"new"}))

    def test_untracked_payload(self):
        from worker_cache import contents
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p/"worker").write_bytes(b"binary")
            before = contents(p)
            (p/"notes").write_text("Keep these notes.")
            self.assertNotEqual(before, contents(p))

    def test_link_rejection(self):
        from worker_cache import contents
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p/"worker").write_bytes(b"binary")
            (p/"header").symlink_to("worker")
            with self.assertRaisesRegex(ValueError, "link"):
                contents(p)
