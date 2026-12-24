"""Bound the wait for the measurement lock and a quiet host."""
import fcntl
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time


class HostBusy(Exception):
    series = None


class LockAccessError(ValueError):
    """The lock file could not be opened, independent of contention."""


def measurement_lock(*, before_build=False):
    override = os.environ.get("P384_DYNO_MEASUREMENT_LOCK")
    path = Path(override) if override is not None else Path.home() / ".p384-dyno-measurement.lock"
    try:
        return path.open("a")
    except OSError as exc:
        stage = "No build started." if before_build else "Measurement did not start."
        raise LockAccessError(
            f"Cannot open {path} for writing ({exc.strerror}). {stage} "
            "Set P384_DYNO_MEASUREMENT_LOCK to the same writable absolute path "
            "for all Dyno runs on this host."
        ) from exc


def check_lock_access():
    # Release the descriptor immediately. Only the measurement takes the lock.
    measurement_lock(before_build=True).close()


def thermal_limit(text):
    for key, value in re.findall(
            r"(CPU_Speed_Limit|CPU_Scheduler_Limit|Thermal_Level|Performance_Level)\s*=\s*(\d+)", text):
        if (key.endswith("_Limit") and int(value) < 100) or (key.endswith("_Level") and int(value) > 0):
            return f"thermal or performance constraint ({key}={value})"
    return ""


def reason(host, load, thermal):
    limit = 8 if host.get("machdep.cpu.brand_string") == "Apple M5 Max" else host["logical"]
    if not math.isfinite(load) or load < 0 or not limit:
        return "host load unavailable"
    if load >= limit:
        return f"one-minute load {load:.2f} must be below {limit}"
    return thermal_limit(thermal)


def acquire(lock, host, seconds):
    deadline = time.monotonic() + seconds
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            problem = "another measurement holds the lock"
        else:
            thermal = ""
            if host["os"] == "Darwin":
                thermal = subprocess.check_output(["pmset", "-g", "therm"], text=True)
            load = os.getloadavg()[0]
            problem = reason(host, load, thermal)
            if not problem:
                return load
            fcntl.flock(lock, fcntl.LOCK_UN)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise HostBusy(problem)
        delay = min(10, remaining)
        print(f"Waiting {delay:.1f}s. {problem}. No timing started.", file=sys.stderr, flush=True)
        time.sleep(delay)
