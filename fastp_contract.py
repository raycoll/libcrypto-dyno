"""Pure mapping between the fastp adapter ABI, measured calls and CPU settings."""
import re

# The small adapter's argument names and bit definitions in fastp.h (ABI 2).
PRESETS = ("auto", "noroutines", "nopairs", "portable")
TUNED, PAIRS, DIT, SB, A64, WIDE = 65536, 256, 8, 16, 4, 128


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


def calls_for(inputs):
    return {key: [spec[2] if item["repo"] == "fastp" else spec[1]
                  for item in inputs] for key, spec in FASTP.items()}


def request(repo, mode):
    if mode is None or mode == "default":
        return "auto" if repo == "fastp" else None
    if repo != "fastp":
        raise ValueError(f"{repo} does not support dispatch {mode!r}. Omit the suffix.")
    if mode not in PRESETS:
        raise ValueError(f"Unknown fastp dispatch {mode!r}. Choose " + ", ".join(PRESETS))
    return mode


def cpu_masks(record):
    match = re.fullmatch(r"cpu ([0-9]+) of ([0-9]+)", record["dispatch"])
    if not match:
        raise ValueError("Missing fastp CPU mask")
    return tuple(map(int, match.groups()))


def dispatch_rows(builds):
    """Show feature bits from the observed masks, not assumptions about a preset."""
    if not all(b["repo"] == "fastp" and "dispatch_request" in b for b in builds):
        return
    masks = [cpu_masks(b)[0] for b in builds]
    for name, bit in (("TUNED", TUNED), ("PAIRS", PAIRS), ("A64", A64), ("WIDE", WIDE)):
        values = ["on" if mask & bit else "off" for mask in masks]
        if len(set(values)) > 1:
            yield "FASTP_" + name, values
    yield "CPU mask", [str(mask) for mask in masks]


def validate_dispatch(record):
    """Require the observed configuration to implement the requested preset."""
    if "dispatch_request" not in record:  # Earlier captures have build-only metadata.
        return
    name = record["dispatch_request"]
    if name not in PRESETS or request(record["repo"], name) != name:
        raise ValueError("Invalid dispatch request")
    actual, available = cpu_masks(record)
    expected = {"auto": available, "noroutines": available & ~TUNED,
                "nopairs": available & ~(TUNED | PAIRS),
                "portable": available & (DIT | SB)}
    if actual != expected[name] or (name == "nopairs" and not available & PAIRS):
        raise ValueError(f"Unexpected fastp dispatch for {name!r} on this CPU")
