"""Curve identities shared by the CLI, source locks, workers and replay."""
import argparse
from dataclasses import dataclass
from pathlib import Path

from local_io import FIXTURE


@dataclass(frozen=True)
class Curve:
    name: str
    label: str
    width: int
    digest_size: int
    fixture: Path
    corpus: str


P384 = Curve("p384", "P-384", 48, 48, FIXTURE,
             "97fed076d3f0d8d427e912f596e0a5341051790da8c9378654186a3b5b583cf9")
P521 = Curve("p521", "P-521", 66, 64, FIXTURE.with_name("public-p521.txt"),
             "2a0758e9244ece217066d4ffb0f43e818d6f6f41039739a4e670766cab044526")
CURVES = {curve.name: curve for curve in (P384, P521)}


def curve_of(record):
    # Older locks, workers and v2 captures predate curve selection.
    name = record.get("curve", "p384")
    if not isinstance(name, str) or name not in CURVES:
        raise ValueError(f"Unknown curve {name!r}")
    return CURVES[name]


def pair_curve(records):
    curve = curve_of(records["left"])
    if curve != curve_of(records["right"]):
        raise ValueError("Both workers must use the same curve")
    return curve


def parse_bench(value):
    name = value.lower()
    return {"p-384": "p384", "p-521": "p521"}.get(name, name)


class SelectBenchmark(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("Choose one benchmark per command.")
        setattr(namespace, self.dest, values)


def bench_option(parser, *, filtering=False):
    help_text = ("filter saved runs by benchmark (default: all)" if filtering else
                 "select a benchmark (default: p384 for new inputs)")
    parser.add_argument("--bench", choices=CURVES, type=parse_bench, action=SelectBenchmark,
                        help=help_text)


def check_selection(selected, record):
    curve = curve_of(record)
    if selected and selected != curve.name:
        raise ValueError(f"Saved input uses {curve.label}. Remove --bench or select a matching input.")
    return curve


def curve_title(sessions):
    return " / ".join(sorted({curve_of(session).label for session in sessions}))
