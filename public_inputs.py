"""Resolve public review names to the same pinned specs used by plan."""
import re
import subprocess

from sources import env

ORIGINS = {
    "aws-lc": "https://github.com/aws/aws-lc.git",
    "s2n-bignum": "https://github.com/awslabs/s2n-bignum.git",
    "boringssl": "https://boringssl.googlesource.com/boringssl",
}


def review(value):
    pr = re.fullmatch(r"(aws-lc|s2n-bignum)#([1-9][0-9]*)", value)
    if pr:
        repo, number = pr.groups()
        return repo, f"refs/pull/{number}/head"
    cl = re.fullmatch(r"boringssl:([1-9][0-9]*)/([1-9][0-9]*)", value)
    if cl:
        number, patchset = cl.groups()
        shard = number.zfill(2)[-2:]
        return "boringssl", f"refs/changes/{shard}/{number}/{patchset}"
    return None


def lookup(url, ref):
    try:
        result = subprocess.run(["git","ls-remote","--refs","--exit-code",url,ref],
                                env=dict(env(), GIT_ALLOW_PROTOCOL="https"),
                                check=True, capture_output=True, text=True, timeout=45)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Cannot resolve {ref} at {url}. Check the review number, "
                         "patch set and network or use a local checkout.") from exc
    fields = result.stdout.split()
    if len(fields)!=2 or fields[1]!=ref or not re.fullmatch("[a-f0-9]{40}",fields[0]):
        raise ValueError(f"Expected one exact match for {ref}")
    return fields[0]


def resolve(value, fetch):
    selection = review(value)
    if not selection:
        repo, _, ref = value.partition("@")
        if repo not in ORIGINS or not re.fullmatch("main|[a-f0-9]{40}", ref):
            return None
        selection = repo, "refs/heads/main" if ref=="main" else ref
    if not fetch:
        raise ValueError(f"Public input {value} needs --fetch. Use ./DIR@REF for a local checkout.")
    repo, ref = selection
    url = ORIGINS[repo]
    sha = lookup(url, ref) if ref.startswith("refs/") else ref
    return dict(repo=repo, url=url, ref=ref, expected=sha)
