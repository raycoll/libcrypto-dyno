"""User-supplied static archives. Never infer a source pin or compiler flags."""
import hashlib
from providers import identify_headers
import shutil

from campaign import digest


def header_digest(include):
    tree = hashlib.sha256()
    for header in sorted((include / "openssl").rglob("*")):
        if header.is_symlink():
            raise ValueError(f"Supply a self-contained header tree without symlinks: {header}")
        if header.is_file():
            tree.update(header.relative_to(include).as_posix().encode() + b"\0")
            tree.update(bytes.fromhex(digest(header)))
    return tree.hexdigest()


def inspect(archive, include):
    with archive.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise ValueError(f"Expected a regular static archive at {archive} for this machine with matching headers. "
                             "Shared, thin and universal files are unsupported.")
    repo = identify_headers(include)
    required = ["bn", "evp", "sha", "ec", "ecdh", "ecdsa", "err"]
    if repo == "libressl":
        required.extend(["opensslv", "obj_mac"])
    elif repo == "openssl":
        required.extend(["opensslv", "obj_mac", "configuration"])
    else:
        required.extend(["bytestring", "hpke", "ec_key", "nid"])
    for name in required:
        if not (include / "openssl" / (name + ".h")).is_file():
            raise ValueError(f"Missing openssl/{name}.h in {include}")
    return dict(origin="supplied", repo=repo, archive=digest(archive),
                headers_sha256=header_digest(include), profile="unknown")


def stage_archive(dest, paths, expected):
    dest.mkdir()
    archive, include = dest / "libcrypto.a", dest / "include"
    shutil.copyfile(paths[0], archive)
    shutil.copytree(paths[1] / "openssl", include / "openssl", symlinks=True)
    if inspect(archive, include) != expected:
        raise ValueError("Supplied archive or headers changed after selection")
    return dict(expected)
