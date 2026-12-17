import math
import unittest

from report import interval


class PairedIntervals(unittest.TestCase):
    def test_two_tails(self):
        logs = [i / 100 for i in range(-11, 12, 2) for _ in range(2)]
        low, point, high = interval(logs, 384107008)
        self.assertLess(low, point)
        self.assertGreater(high, point)
        self.assertAlmostEqual(point, 1)
        self.assertAlmostEqual(math.log(high), -math.log(low))

    def test_wall_control(self):
        from report import joint_verdict
        self.assertEqual(joint_verdict("Left lead", "Control failed", ""), "control failure")

    def test_reciprocal_tails(self):
        from random import Random
        rng = Random(12)
        logs = [round(rng.uniform(-.04, .04), 6) for _ in range(24)]
        forward = interval(logs, 384107008)
        reverse = interval([-v for v in logs], 384107008)
        for a, b in zip(forward, reversed(reverse)):
            self.assertAlmostEqual(a*b, 1, places=12)

    def test_shared_control_draws(self):
        from measurement import estimate
        from random import Random
        rng = Random(0)
        varying = [rng.randint(95, 105) for _ in range(48)]
        samples = {(arm, label): varying if label == "A" else [100]*48
                   for arm in ("cross", "left_self", "right_self") for label in "AB"}
        result = estimate(samples, "cpu")
        self.assertEqual(result["intervals"]["left_self"], result["intervals"]["right_self"])
