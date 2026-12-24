"""Independent arithmetic and cross-provider validation of public test vectors only."""
import argparse
import hashlib
import json
from providers import ADAPTERS
from pathlib import Path
import platform
import subprocess
import tempfile

from build import native_inputs, read_workers
from suites import has_fastp
from dispatch import worker_command
from campaign import ROOT, digest
from sources import save

from curves import P384, pair_curve, curve_of
from public_points import GROUPS, add, mul, integer, point, encode, verify, require


def read_vectors(curve=P384):
    group = GROUPS[curve]
    N, G = group.order, group.generator
    w, q, hlen = curve.width, 1 + 2*curve.width, curve.digest_size
    require(digest(curve.fixture)==curve.corpus,"Expected the original public corpus")
    rows=[]
    for line in curve.fixture.read_text().splitlines():
        fields=[bytes.fromhex(x) for x in line.split("\t")]
        require([len(x) for x in fields[:-1]]==[w,q,q,w,w,q,hlen],"Fixture width mismatch")
        d,local,peer,secret,signer,key,h,sig=fields
        require(0<integer(d)<N and 0<integer(signer)<N,"Invalid public test scalar")
        actual=mul(group, integer(d),G)
        public=mul(group, integer(signer),G)
        other=point(curve, peer)
        shared=mul(group, integer(d),other)
        require(actual==point(curve, local) and public==point(curve, key) and shared[0]==integer(secret),
                "Independent key or ECDH answer differs")
        verify(curve, public,h,sig)
        message=bytes(h[i%hlen]^i for i in range(128))
        results=[secret,secret,local,encode(curve, shared),encode(curve, add(group, public,shared)),
                 encode(curve, add(group, other,actual)),encode(curve, add(group, other,other)),encode(curve, other,True),peer]
        rows.append((b"".join(fields[:-1])+bytes([len(sig)])+sig,results,
                     public,h,hashlib.new("sha"+str(hlen*8), message).digest()))
    require(len(rows)==15,"Expected 15 vectors")
    return rows


def build_probe(build, side, rec, folder):
    src=build/"sources"/side
    archive=build/("build-"+side)/ADAPTERS[rec["repo"]].archive
    if rec.get("origin") == "supplied":
        from supplied import header_digest
        archive=src/"libcrypto.a"
        require(header_digest(src/"include")==rec["headers_sha256"],"Changed supplied headers")
    require(rec["native_inputs"]==native_inputs(curve_of(rec)) and digest(archive)==rec["archive"]
            and digest(build/(side+"-worker"))==rec["worker_sha256"], "Changed build")
    for name,sha in rec["headers"].items():
        require(digest(src/"include/openssl"/name)==sha,"Changed headers")
    require(("-DDYNO_P521" in rec["defines"]) == (curve_of(rec) != P384), "Wrong worker curve")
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
    curve = pair_curve(records)
    if (curve_of(receipt) != curve or receipt.get("corpus") != curve.corpus
            or receipt.get("fixtures") != 15):
        raise ValueError("Wrong interoperability corpus. Recheck the pair.")
    for side, peer in (("left", "right"), ("right", "left")):
        build = records[side]
        checked = receipt.get(side, {})
        fields = ("repo", "worker_sha256", "archive", "commit", "origin", "headers_sha256")
        if "dispatch_request" in build:
            fields += ("dispatch_request", "dispatch")
        for field in fields:
            if checked.get(field) != build.get(field):
                raise ValueError(f"Interoperability mismatch for {side} {field}. Recheck the pair.")
        required = dict(verified_by=peer, answers=135, fresh_signatures=60,
                        peer_positive_checks=120, peer_changed_digest_rejections=120)
        if has_fastp(records):
            required = dict(verified_by=peer, answers=15, fresh_signatures=15,
                            peer_positive_checks=15, peer_changed_digest_rejections=15)
        if any(checked.get(k) != v for k, v in required.items()):
            raise ValueError(f"Incomplete {side} interoperability check. Recheck the pair.")


def exchange_workers(build, curve, rows):
    """Cross-check public signatures through each worker's own native API."""
    from public_points import sequence
    from vectors import der_integer

    paths, records = read_workers(build/"sources.lock.json", build)
    report = dict(curve=curve.name, corpus=curve.corpus, reference=digest(Path(__file__)),
                  scope="Public ECDH answers and fresh ECDSA signatures through both workers",
                  fixtures=len(rows))
    for side, worker in paths.items():
        rec = records[side]
        archive = build/("build-"+side)/ADAPTERS[rec["repo"]].archive
        if rec.get("origin") == "supplied":
            archive = build/"sources"/side/"libcrypto.a"
        require(digest(archive) == rec["archive"], "Changed worker archive")
        checked = subprocess.check_output(worker_command(worker, rec, curve.fixture, "check"), text=True)
        require(checked.strip() == "15 fixtures passed", "Missing worker checks")

    with tempfile.TemporaryDirectory(dir=build) as tmp:
        for side, peer in (("left", "right"), ("right", "left")):
            rec = records[side]
            signed = subprocess.check_output(worker_command(paths[side], rec, curve.fixture, "emit"), text=True)
            payload = []
            for line, row, hex_sig in zip(curve.fixture.read_text().splitlines(), rows,
                                          signed.splitlines(), strict=True):
                signature = bytes.fromhex(hex_sig)
                if rec["repo"] == "fastp":
                    w = curve.width
                    require(len(signature) == 2*w, "Wrong fixed-width signature")
                    signature = sequence(der_integer(signature[:w].hex()) +
                                         der_integer(signature[w:].hex()))
                _, _, public, h, _ = row
                verify(curve, public, h, signature)
                payload.append(line.rsplit("\t", 1)[0] + "\t" + signature.hex())
            fixture = Path(tmp)/(side + ".tsv")
            fixture.write_text("\n".join(payload) + "\n")
            checked = subprocess.check_output(worker_command(paths[peer], records[peer], fixture, "confirm"), text=True)
            require(checked.strip() == "15 signatures passed", "Missing peer checks")
            identity = {k: rec[k] for k in ("repo", "archive", "worker_sha256", "commit",
                                             "origin", "headers_sha256", "dispatch_request", "dispatch") if k in rec}
            report[side] = dict(**identity, verified_by=peer, answers=len(rows),
                                fresh_signatures=len(payload), peer_positive_checks=len(payload),
                                peer_changed_digest_rejections=len(payload))
    verify_receipt(report, records)
    return report


def exchange(build,output):
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"{output} already exists. Inspect the saved check or choose a fresh --output.")
    meta=json.loads((build/"build.json").read_bytes())
    curve = pair_curve(meta)
    rows=read_vectors(curve)
    if has_fastp(meta):
        save(output, exchange_workers(build, curve, rows))
        return
    report=dict(curve=curve.name,corpus=curve.corpus,reference=digest(Path(__file__)),probe_source=digest(ROOT/"native/exchange.c"),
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
                    verify(curve, public,h if j<2 else mh,signature)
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
