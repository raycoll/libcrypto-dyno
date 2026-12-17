import unittest
from unittest.mock import patch


class PublicInputs(unittest.TestCase):
    def test_gerrit_shard(self):
        from public_inputs import review
        self.assertEqual(review("boringssl:12008/2"),
                         ("boringssl", "refs/changes/08/12008/2"))

    def test_pull_head(self):
        from public_inputs import review
        self.assertEqual(review("s2n-bignum#530"),
                         ("s2n-bignum", "refs/pull/530/head"))

    def test_offline_review(self):
        from public_inputs import resolve
        with patch("public_inputs.lookup", return_value="a"*40) as lookup:
            with self.assertRaisesRegex(ValueError, "--fetch"):
                resolve("aws-lc#123", False)
            lookup.assert_not_called()
