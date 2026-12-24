"""One stable operation order per suite, used by collection and replay."""
import hashlib
import json
from pathlib import Path
from measurement import FIXTURES_PER_CYCLE, ROUNDS
from curves import CURVES, P384, P521, pair_curve

REGISTRY = Path(__file__).with_name("operations.json")
_registry = REGISTRY.read_bytes()
REGISTRY_SHA256 = hashlib.sha256(_registry).hexdigest()
OPERATIONS = {row["id"]: row for row in json.loads(_registry)["workloads"]}
CORE = dict(sign=192, verify=64, evp_sign=192, evp_verify=64, do_sign=192,
            do_verify=64, digest_sign=192, digest_verify=64, keygen=192,
            generate_only=192, evp_keygen=192, ecdh=64, evp_derive=64,
            mul_base=256, mul_peer=64, mul_both=64)
EXTRA = {name: 64 for name, row in OPERATIONS.items() if row["tier"] != "core"}
EXTRA.update(key_check_public=1024, decode_uncompressed=1024, encode_uncompressed=1024,
             encode_compressed=1024, point_dbl=1024, point_add=1024, point_is_on_curve=1024,
             marshal_public=512, marshal_private=512, parse_public=512)


# Keep the original registry bytes stable for P-384 replay. A null override
# omits a curve-specific adapter, e.g. the fixed RFC 9380 P-384 vectors.
def p521_catalog():
    overrides = json.loads(REGISTRY.with_name("operations-p521.json").read_bytes())
    if overrides.keys() - OPERATIONS.keys():
        raise ValueError("Unknown P-521 operation override")
    return {key: {**row, **overrides.get(key, {})} for key, row in OPERATIONS.items()
            if overrides.get(key, {}) is not None}


P521_OPERATIONS = p521_catalog()
P521_REGISTRY = hashlib.sha256(json.dumps(list(P521_OPERATIONS.values()),
                                           sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# The four comparisons are workflows. In particular, signing omits DER and
# ECDH decodes the peer. Keep their identities distinct from historical calls.
FASTP = {
    "ecdsa_raw_sign": ("ECDSA sign (no DER)", "ECDSA_do_sign", "fastp_sign",
        "Prepared digest. libcrypto allocates and frees an ECDSA_SIG. The fastp adapter derives a nonce with fresh randomness and SHAKE256. Neither serializes DER."),
    "ecdsa_raw_verify": ("ECDSA verify (no DER)", "ECDSA_do_verify", "fastp_verify",
        "Prepared digest. libcrypto uses a parsed key and signature. fastp validates the raw point and verifies a fixed-width signature."),
    "keygen_encode": ("Key generation + public bytes", "EC_KEY_generate_key", "fastp_public_key",
        "Fresh key and uncompressed public coordinates. libcrypto allocates and frees a key and calls EC_POINT_point2oct. fastp draws the scalar into caller-owned storage."),
    "ecdh_decode": ("ECDH + peer decode", "ECDH_compute_key", "fastp_ecdh",
        "Decode and validate an uncompressed peer and return the shared x coordinate without a KDF. libcrypto calls EC_POINT_oct2point. fastp also draws a fresh seed."),
}
FASTP_CYCLES = dict(zip(FASTP, (192, 64, 192, 64), strict=True))


def has_fastp(builds):
    return any(builds[side].get("repo") == "fastp" for side in ("left", "right"))


def fastp_lock(lock):
    sources = lock.get("sources", {})
    return any(sources.get(lock.get(side, {}).get("source"), {}).get("repo") == "fastp"
               for side in ("left", "right"))


def catalog(curve, fastp=False):
    if fastp:
        return {key: dict(id=key, calls=[a,b], boundary=boundary, tier="core", scope="both", fixtures="shared")
                for key, (_,a,b,boundary) in FASTP.items()}
    return P521_OPERATIONS if curve == P521 else OPERATIONS


def registry_digest(curve, fastp=False):
    if fastp:
        return hashlib.sha256(json.dumps([curve.name, FASTP, FASTP_CYCLES]).encode()).hexdigest()
    return P521_REGISTRY if curve == P521 else REGISTRY_SHA256


def timing_boundary(key, curve=P384):
    return catalog(curve, key in FASTP)[key]["boundary"]


def display_order(keys, suite):
    """Put signing first in the screen without changing collection or replay validation."""
    if suite not in ("libcrypto", "review"):
        return list(keys)
    priority = {"evp_sign": 0, "sign": 1, "evp_verify": 2, "verify": 3}
    return sorted(keys, key=lambda key: priority.get(key, 4))


def in_suite(spec, suite):
    if suite in ("libcrypto", "review"):
        return spec["scope"] == "both"
    return not suite or spec["tier"] == suite


def timing_output(parser, json_help):
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help=json_help)
    output.add_argument("--format", choices=("ascii", "slack"),
                        help="print a compact table. slack adds code fences for pasting")
    output.add_argument("--verbose", action="store_true",
                        help="show CPU and wall ratios, intervals, same-build checks and full build IDs")


def timing_options(parser):
    parser.add_argument("--events", type=Path, metavar="FILE",
                        help="write v1 JSON Lines progress to a fresh local file")
    parser.add_argument("--wait-idle", type=int, default=0, metavar="SECONDS",
                        help="wait this long for a quiet host and measurement lock (default 0)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--mode", choices=("smoke", "quick", "review"),
                      help="measurement preset. smoke checks execution only. quick times short "
                           f"batches over {ROUNDS} paired rounds. review uses the same number "
                           "of rounds with more calls per batch")
    mode.add_argument("--suite", choices=("smoke", "libcrypto", "core", "extended",
                                          "specialized", "provider", "review"),
                      help="choose a workload group instead of --mode")
    parser.add_argument("--api", action="append", metavar="NAME",
                        help="C name or workload ID. Repeat to combine. Defaults to quick timing. Works with all modes. Compatible suites: smoke, libcrypto, review")


def timing_request(args, *, curve=None, fastp=False):
    if args.wait_idle < 0:
        raise ValueError("--wait-idle must be nonnegative")
    mode = args.mode
    if getattr(args, "smoke", False) and mode:
        raise ValueError(f"Remove --smoke to keep --mode {mode}, or remove --mode {mode} to check execution only.")
    if mode:
        suite = "review" if mode == "review" else "libcrypto"
    elif args.suite and args.suite != "smoke":
        suite = args.suite
    elif args.api:
        suite = "libcrypto"
    else:
        suite = "core"
    smoke = (getattr(args, "smoke", False) or mode == "smoke" or args.suite == "smoke"
             or not (args.api or mode or args.suite))
    curve = curve or CURVES[getattr(args, "bench", None) or "p384"]
    if fastp and suite not in ("libcrypto", "core", "review"):
        raise ValueError("fastp supports the four shared workflows. Use --mode quick or --mode review.")
    return suite, smoke, selection(args.api, suite, curve, fastp=fastp)


def check_api_suite(suite):
    if suite not in ("libcrypto", "review"):
        raise ValueError(f"Replace --suite {suite} with --mode quick to time selected APIs, "
                         f"or remove --api to run the {suite} suite.")


def selection(names, suite, curve=P384, *, fastp=False):
    if not names:
        return None
    check_api_suite(suite)
    selected = set()
    operations = catalog(curve, fastp)
    for name in names:
        ids = [k for k, spec in operations.items()
               if name and in_suite(spec, suite) and matches(k, name, curve)]
        if not ids:
            if fastp:
                raise ValueError(f"Unsupported fastp API {name!r}. Choose " + ", ".join(FASTP))
            raise ValueError(f"Unknown shared API {name!r}. Use ./dyno explain {curve.name}")
        # Prefer standalone API timings to composite workloads that also call it.
        direct = [k for k in ids if len(operations[k]["calls"]) == 1]
        selected.update(direct or ids)
    return sorted(selected)


def batch_cycles(count, suite, smoke):
    if smoke:
        return 2
    return max(2, count // 16 * 2) if suite == "libcrypto" else count


def timing_preview(suite, smoke, requested):
    if smoke:
        action = "smoke (execution check only)" if suite == "libcrypto" else "execution check only"
    elif suite in ("libcrypto", "review"):
        action = "review timing" if suite == "review" else "quick timing"
    else:
        action = "timing"
    parts = [action, ", ".join(requested) if requested else f"{suite} suite"]
    if not smoke:
        parts.append(f"{ROUNDS} paired rounds")
        if requested and len(requested) == 1:
            count = (CORE | EXTRA | FASTP_CYCLES)[requested[0]]
            calls = batch_cycles(count, suite, smoke) * FIXTURES_PER_CYCLE
            parts.append(f"{calls:,} calls per batch")
    return " | ".join(parts)


def workload_cycles(suite, builds, smoke, requested=None):
    fastp = has_fastp(builds)
    operations = catalog(pair_curve(builds), fastp)
    if fastp and suite not in ("libcrypto", "core", "review"):
        raise ValueError("No matched workloads for fastp in this suite")
    if requested is not None and suite not in ("libcrypto", "review"):
        raise ValueError("API selection requires the shared workload suite")

    if suite in ("libcrypto", "review"):
        selected = (FASTP_CYCLES if fastp else CORE).copy()
        for name, count in EXTRA.items():
            if name in operations and in_suite(operations[name], suite) and all(
                    builds[side]["probes"].get(name) == "supported" for side in ("left", "right")):
                selected[name] = count
        if requested is not None:
            if (not isinstance(requested, list) or not requested
                    or not all(isinstance(k, str) for k in requested)
                    or requested != sorted(set(requested))):
                raise ValueError("Expected sorted, unique workload IDs")
            missing = set(requested) - selected.keys()
            if missing:
                raise ValueError("No matched workloads for " + ", ".join(sorted(missing))
                                 + ". Inspect build.json probes.")
            selected = {k:v for k,v in selected.items() if k in requested}
        return {name: batch_cycles(count, suite, smoke) for name, count in selected.items()}
    if suite == "core":
        selected = (FASTP_CYCLES if fastp else CORE).copy()
    elif suite in ("extended", "specialized", "provider"):
        selected = {}
        for name, count in EXTRA.items():
            if name not in operations:
                continue
            row = operations[name]
            if row["tier"] != suite:
                continue
            if all(row["scope"] in ("both", builds[k]["repo"]) and
                   builds[k]["probes"].get(name) == "supported" for k in ("left","right")):
                selected[name] = count
        if not selected:
            raise ValueError("No matched workloads. See build.json probes and select compatible revisions.")
    else:
        raise ValueError("Unknown suite")
    return {name: 2 if smoke else count for name, count in selected.items()}


def public_name(operation):
    """Keep API names and input variants distinct in every presentation."""
    if operation in FASTP:
        return FASTP[operation][0]
    variants = {
        "mul_peer":"EC_POINT_mul kP", "mul_base":"EC_POINT_mul kG",
        "mul_both":"EC_POINT_mul nG+mP", "keygen":"EC_KEY_generate_key + lifetime",
        "generate_only":"EC_KEY_generate_key only",
        "key_check_public":"EC_KEY_check_key public",
        "key_check_pair":"EC_KEY_check_key pair",
        "decode_compressed":"EC_POINT_oct2point compressed",
        "decode_uncompressed":"EC_POINT_oct2point uncompressed",
        "encode_compressed":"EC_POINT_point2oct compressed",
        "encode_uncompressed":"EC_POINT_point2oct uncompressed",
        "stream_sign":"EVP_DigestSignInit/Update/Final",
        "stream_verify":"EVP_DigestVerifyInit/Update/Final",
        "ecdh_lifecycle":"EC_KEY_generate_key + ECDH_compute_key",
        "ecdh_ephemeral":"EC_POINT_mul + encode/decode",
    }
    return variants.get(operation, OPERATIONS[operation]["calls"][0])


def display_name(key):
    """Clarify timed setup in text without renaming serialized API labels."""
    if key == "keygen":
        return "EC_KEY_generate_key (allocate, generate, free)"
    if key == "generate_only":
        return "EC_KEY_generate_key (generate only)"
    return public_name(key)


def matches(key, query, curve=P384):
    names = [key, public_name(key), *catalog(curve, key in FASTP)[key]["calls"]]
    return not query or query.removesuffix("()").casefold() in {name.casefold() for name in names}
