"""Local paths and file identity shared by the reader and collector."""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "native/public-v2.txt"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
