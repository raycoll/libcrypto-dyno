"""Bound the wait for the measurement lock and a quiet host."""
import fcntl
import math
import os
import re
import subprocess
import sys
import time


class HostBusy(Exception):
    series = None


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
