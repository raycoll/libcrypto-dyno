"""Reproduce current public test inputs."""
import argparse
from pathlib import Path

from curves import CURVES, P384, bench_option
from local_io import digest
from sources import checksum


def der_integer(value):
    raw = bytes.fromhex(value).lstrip(b"\0") or b"\0"
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return bytes((2, len(raw))) + raw


def generate(name="p384"):
    """Public benchmark data only. Never use these scalars or nonces as secrets."""
    from hashlib import sha384, sha512, shake_256
    from public_points import GROUPS, encode, mul, sequence
    curve = CURVES[name]
    group = GROUPS[curve]
    G, N = group.generator, group.order
    rows = []
    for i in range(15):
        def field(label):
            seed = f"{name}-dyno/v2/{i}/{label}".encode("ascii")
            if curve == P384:
                return sha384(seed).digest()
            if label == "digest":
                return sha512(seed).digest()
            return shake_256(seed).digest(curve.width)

        def scalar(label):
            return 1 + int.from_bytes(field(label), "big") % (N - 1)

        local, peer, signing, nonce = map(scalar, ("local", "peer", "sign", "nonce"))
        message = field("digest")
        r = mul(group, nonce, G)[0] % N
        s = (int.from_bytes(message, "big") + signing*r) * pow(nonce, -1, N) % N
        if not r or not s:
            raise ValueError("Invalid public signature")
        integers = b"".join(der_integer(f"{v:0{(v.bit_length()+7)//8*2}x}") for v in (r, s))
        fields = (local.to_bytes(curve.width, "big"), encode(curve, mul(group, local, G)), encode(curve, mul(group, peer, G)),
                  mul(group, local*peer % N, G)[0].to_bytes(curve.width, "big"), signing.to_bytes(curve.width, "big"),
                  encode(curve, mul(group, signing, G)), message, sequence(integers))
        rows.append("\t".join(v.hex() for v in fields))
    return ("\n".join(rows) + "\n").encode("ascii")

ORIGINAL="74e4b6e0685acfa723db4a2daaea4a11444017f3f27a1ba2165585470fce0e5c"
CORPUS = P384.corpus

if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="./dyno vectors", description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    bench_option(parser)
    args = parser.parse_args()
    curve = CURVES[args.bench or "p384"]
    data = generate(curve.name)
    if checksum(data) != curve.corpus:
        raise ValueError("Generated public corpus changed")
    with args.output.open("xb") as f:
        f.write(data)
    print(digest(args.output))
