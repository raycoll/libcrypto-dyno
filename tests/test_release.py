import unittest


class Release(unittest.TestCase):
    def test_fixture_der(self):
        import vectors
        # The high bit requires an unsigned padding byte in the signature.
        self.assertEqual(vectors.der_integer("80"), bytes.fromhex("02020080"))

    def test_public_corpus(self):
        from local_io import FIXTURE
        from vectors import generate
        self.assertEqual(generate(), FIXTURE.read_bytes())
