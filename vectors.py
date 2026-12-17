"""Reproduce current public test inputs."""
import argparse
from pathlib import Path

from local_io import digest
from sources import checksum


def der_integer(value):
    raw = bytes.fromhex(value).lstrip(b"\0") or b"\0"
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return bytes((2, len(raw))) + raw


def generate():
    """Public benchmark data only. Never use these scalars or nonces as secrets."""
    from hashlib import sha384
    from interoperability import G, N, encode, mul
    rows = []
    for i in range(15):
        def field(label):
            return sha384(f"p384-dyno/v2/{i}/{label}".encode("ascii")).digest()

        def scalar(label):
            return 1 + int.from_bytes(field(label), "big") % (N - 1)

        local, peer, signing, nonce = map(scalar, ("local", "peer", "sign", "nonce"))
        message = field("digest")
        r = mul(nonce, G)[0] % N
        s = (int.from_bytes(message, "big") + signing*r) * pow(nonce, -1, N) % N
        if not r or not s:
            raise ValueError("Invalid public signature")
        integers = b"".join(der_integer(f"{v:0{(v.bit_length()+7)//8*2}x}") for v in (r, s))
        fields = (local.to_bytes(48, "big"), encode(mul(local, G)), encode(mul(peer, G)),
                  mul(local*peer % N, G)[0].to_bytes(48, "big"), signing.to_bytes(48, "big"),
                  encode(mul(signing, G)), message, bytes([48, len(integers)]) + integers)
        rows.append("\t".join(v.hex() for v in fields))
    return ("\n".join(rows) + "\n").encode("ascii")

ORIGINAL="74e4b6e0685acfa723db4a2daaea4a11444017f3f27a1ba2165585470fce0e5c"
CORPUS = "97fed076d3f0d8d427e912f596e0a5341051790da8c9378654186a3b5b583cf9"

if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="./dyno vectors", description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = generate()
    if checksum(data) != CORPUS:
        raise ValueError("Generated public corpus changed")
    with args.output.open("xb") as f:
        f.write(data)
    print(digest(args.output))
