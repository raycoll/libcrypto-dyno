"""Independent checks for deterministic public inputs. Never use with secrets."""
from dataclasses import dataclass

from curves import P384, P521


def require(ok, message):
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True)
class Group:
    prime: int
    order: int
    generator: tuple


# SEC 2 named curves, each with coefficient a = -3.
GROUPS = {
    P384: Group(
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
        0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
        (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
         0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f)),
    P521: Group(
        0x01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
        0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
        (0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
         0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650)),
}


def add(group, a, b):
    P = group.prime
    if a is None:
        return b
    if b is None:
        return a
    x,y=a
    u,v=b
    if x==u:
        if (y+v)%P==0:
            return None
        slope=(3*x*x-3)*pow(2*y,-1,P)%P
    else:
        slope=(v-y)*pow(u-x,-1,P)%P
    z=(slope*slope-x-u)%P
    return z,(slope*(x-z)-y)%P


def mul(group, scalar, point):
    out=None
    for bit in bin(scalar)[2:]:
        out=add(group, out,out)
        if bit=="1":
            out=add(group, out,point)
    return out


def integer(data):
    return int.from_bytes(data,"big")


def point(curve, data):
    group = GROUPS[curve]
    P, G = group.prime, group.generator
    B = (G[1]**2 - G[0]**3 + 3*G[0]) % P
    split = 1 + curve.width
    x,y=integer(data[1:split]),integer(data[split:])
    require(len(data)==1+2*curve.width and data[0]==4 and x<P and y<P and
            (y*y-x*x*x+3*x-B)%P==0, "Invalid fixture point")
    return x,y


def encode(curve, q, compressed=False):
    x,y=q
    if compressed:
        return bytes([2+y%2])+x.to_bytes(curve.width,"big")
    return b"\x04"+x.to_bytes(curve.width,"big")+y.to_bytes(curve.width,"big")


def sequence(body):
    # P-521 signatures normally cross the 127-byte short-form limit.
    size = len(body)
    return (bytes([0x30, size]) if size < 128 else bytes([0x30, 0x81, size])) + body


def signature_values(curve, der):
    N = GROUPS[curve].order
    offset = 3 if der[1:2] == b"\x81" else 2
    require(8 <= len(der) <= 2*curve.width+8 and der == sequence(der[offset:]),
            "Bad DER sequence")
    values=[]
    for _ in range(2):
        require(offset+2<=len(der) and der[offset]==2,"Bad DER integer")
        n=der[offset+1]
        data=der[offset+2:offset+2+n]
        require(1<=n<=curve.width+1 and len(data)==n and data[0]<128 and
                (n==1 or data[0]!=0 or data[1]>=128),"Non-canonical DER integer")
        values.append(integer(data))
        offset+=2+n
    require(offset==len(der) and all(0<v<N for v in values),"Invalid signature range")
    return values


def verify(curve, key, message_hash, der):
    group = GROUPS[curve]
    N, G = group.order, group.generator
    r,s=signature_values(curve, der)
    inv=pow(s,-1,N)
    q=add(group, mul(group, integer(message_hash)*inv%N,G), mul(group, r*inv%N,key))
    require(q is not None and q[0]%N==r,"Independent signature check failed")
