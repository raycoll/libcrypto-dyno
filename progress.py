"""One private JSONL event log per compare or run invocation."""
import json
import sys
import time

_stream = None
_start = None
_operation = None


def start(path, operation):
    global _stream, _start, _operation
    _stream = path.open("x", encoding="utf-8")
    _start = time.monotonic()
    _operation = operation
    emit("started")


def emit(event, **fields):
    global _stream
    if _stream is None:
        return
    row = dict(schema_version=1, operation=_operation, event=event,
               elapsed_ms=int((time.monotonic()-_start)*1000), **fields)
    try:
        print(json.dumps(row), file=_stream, flush=True)
        if event in {"completed","failed"}:
            _stream.close()
            _stream = None
    except OSError as exc:
        # The process exit and capture manifest remain authoritative.
        _stream = None
        print(f"Progress log incomplete: {exc}", file=sys.stderr)
