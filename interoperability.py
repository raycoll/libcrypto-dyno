"""Independent arithmetic and cross-provider validation of public test vectors only."""
import argparse
import hashlib
import json
from providers import ADAPTERS
from pathlib import Path
import platform
import subprocess
import tempfile

from build import native_inputs
from campaign import ROOT, FIXTURE, digest
from sources import save
from vectors import CORPUS

# Textbook affine arithmetic, variable time. Never use this with secret inputs.
P = (1<<384) - (1<<128) - (1<<96) + (1<<32) - 1
N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
        "581a0db248b0a77aecec196accc52973",16)
G = (int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",16),
     int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",16))
B = (G[1]**2-G[0]**3+3*G[0])%P


def require(ok, message):
    if not ok:
        raise ValueError(message)


def add(a,b):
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


def mul(scalar, point):
    out=None
    for bit in bin(scalar)[2:]:
        out=add(out,out)
        if bit=="1":
            out=add(out,point)
    return out


def integer(data):
    return int.from_bytes(data,"big")


def point(data):
    x,y=integer(data[1:49]),integer(data[49:])
    require(len(data)==97 and data[0]==4 and x<P and y<P and
            (y*y-x*x*x+3*x-B)%P==0, "Invalid fixture point")
    return x,y


def encode(q, compressed=False):
    x,y=q
    if compressed:
        return bytes([2+y%2])+x.to_bytes(48,"big")
    return b"\x04"+x.to_bytes(48,"big")+y.to_bytes(48,"big")


def signature_values(der):
    require(8<=len(der)<=104 and der[:2]==bytes([48,len(der)-2]),"Bad DER sequence")
    offset=2
    values=[]
    for _ in range(2):
        require(offset+2<=len(der) and der[offset]==2,"Bad DER integer")
        n=der[offset+1]
        data=der[offset+2:offset+2+n]
        require(1<=n<=49 and len(data)==n and data[0]<128 and
                (n==1 or data[0]!=0 or data[1]>=128),"Non-canonical DER integer")
        values.append(integer(data))
        offset+=2+n
    require(offset==len(der) and all(0<v<N for v in values),"Invalid signature range")
    return values


def verify(key, message_hash, der):
    r,s=signature_values(der)
    inv=pow(s,-1,N)
    q=add(mul(integer(message_hash)*inv%N,G),mul(r*inv%N,key))
    require(q is not None and q[0]%N==r,"Independent signature check failed")


def read_vectors():
    require(digest(FIXTURE)==CORPUS,"Expected the original public corpus")
    rows=[]
    for line in FIXTURE.read_text().splitlines():
        fields=[bytes.fromhex(x) for x in line.split("\t")]
        require([len(x) for x in fields[:-1]]==[48,97,97,48,48,97,48],"Fixture width mismatch")
        d,local,peer,secret,signer,key,h,sig=fields
        require(0<integer(d)<N and 0<integer(signer)<N,"Invalid public test scalar")
        actual=mul(integer(d),G)
        public=mul(integer(signer),G)
        other=point(peer)
        shared=mul(integer(d),other)
        require(actual==point(local) and public==point(key) and shared[0]==integer(secret),
                "Independent key or ECDH answer differs")
        verify(public,h,sig)
        message=bytes(h[i%48]^i for i in range(128))
        results=[secret,secret,local,encode(shared),encode(add(public,shared)),
                 encode(add(other,actual)),encode(add(other,other)),encode(other,True),peer]
        rows.append((b"".join(fields[:-1])+bytes([len(sig)])+sig,results,
                     public,h,hashlib.sha384(message).digest()))
    require(len(rows)==15,"Expected 15 vectors")
    return rows


def build_probe(build, side, rec, folder):
    src=build/"sources"/side
    archive=build/("build-"+side)/ADAPTERS[rec["repo"]].archive
    if rec.get("origin") == "supplied":
        from supplied import header_digest
        archive=src/"libcrypto.a"
        require(header_digest(src/"include")==rec["headers_sha256"],"Changed supplied headers")
    require(rec["native_inputs"]==native_inputs() and digest(archive)==rec["archive"]
            and digest(build/(side+"-worker"))==rec["worker_sha256"], "Changed build")
    for name,sha in rec["headers"].items():
        require(digest(src/"include/openssl"/name)==sha,"Changed headers")
    require(all(flag.startswith("-DDYNO_") and flag[2:].isidentifier()
                for flag in rec["defines"]),"Unexpected adapter flags")
    runtime=["-lc++"] if platform.system()=="Darwin" else ["-lstdc++","-lpthread","-ldl","-lm"]
    probe=folder/side
    subprocess.run(["clang","-O3","-std=c11","-D_POSIX_C_SOURCE=200809L","-Wall","-Wextra",
                    "-Werror",*rec["defines"],"-I",src/"include",ROOT/"native/exchange.c",
                    archive,*runtime,"-o",probe],check=True)
    return probe


def verify_receipt(receipt, records):
    """Bind successful interoperability checks to the selected worker pair."""
    if receipt.get("corpus") != CORPUS or receipt.get("fixtures") != 15:
        raise ValueError("Wrong interoperability corpus. Recheck the pair.")
    for side, peer in (("left", "right"), ("right", "left")):
        build = records[side]
        checked = receipt.get(side, {})
        for field in ("repo", "worker_sha256", "archive", "commit", "origin", "headers_sha256"):
            if checked.get(field) != build.get(field):
                raise ValueError(f"Interoperability mismatch for {side} {field}. Recheck the pair.")
        required = dict(verified_by=peer, answers=135, fresh_signatures=60,
                        peer_positive_checks=120, peer_changed_digest_rejections=120)
        if any(checked.get(k) != v for k, v in required.items()):
            raise ValueError(f"Incomplete {side} interoperability check. Recheck the pair.")


def exchange(build,output):
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"{output} already exists. Inspect the saved check or choose a fresh --output.")
    meta=json.loads((build/"build.json").read_bytes())
    rows=read_vectors()
    report=dict(corpus=CORPUS,reference=digest(Path(__file__)),probe_source=digest(ROOT/"native/exchange.c"),
                scope="Untimed probes against worker archives, public inputs only",fixtures=len(rows))
    with tempfile.TemporaryDirectory(dir=build) as tmp:
        probes={k:build_probe(build,k,meta[k],Path(tmp)) for k in ["left","right"]}
        for side,other in [("left","right"),("right","left")]:
            data=subprocess.check_output([probes[side],"emit"],input=b"".join(r[0] for r in rows))
            lines=[bytes.fromhex(line) for line in data.decode().splitlines()]
            require(len(lines)==13*len(rows),"Missing probe results")
            payload=bytearray()
            for i,(raw,answers,public,h,mh) in enumerate(rows):
                result=lines[13*i:13*i+13]
                require(result[:9]==answers,f"Independent point or secret mismatch in {side} row {i}")
                payload.extend(raw)
                for j,signature in enumerate(result[9:]):
                    verify(public,h if j<2 else mh,signature)
                    payload.extend(bytes([len(signature)])+signature)
            subprocess.run([probes[other],"verify"],input=payload,check=True)
            origin = {k:meta[side][k] for k in ("commit","origin","headers_sha256") if k in meta[side]}
            report[side]=dict(repo=meta[side]["repo"],**origin,
                              worker_sha256=meta[side]["worker_sha256"],archive=meta[side]["archive"],
                              probe=digest(probes[side]),verified_by=other,answers=9*len(rows),
                              fresh_signatures=4*len(rows),peer_positive_checks=8*len(rows),
                              peer_changed_digest_rejections=8*len(rows))
    save(output,report)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    exchange(args.build.resolve(),args.output)
