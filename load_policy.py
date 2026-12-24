"""One-minute load is host-wide, even when a worker is pinned to one CPU."""


def policy(host):
    logical = host.get("logical")
    if type(logical) is not int or logical <= 0:
        raise ValueError("Host logical CPU count unavailable")
    return {"metric": "load1", "limit": logical}


def check_policy(registration):
    version = registration["version"]
    if version == 2 and "load_policy" not in registration:
        return
    if version != 3 or registration.get("load_policy") != policy(registration["host"]):
        raise ValueError("Invalid capture version or load policy")


def high_load(registration, peak):
    if registration["version"] == 2:
        # v2 only applied this exclusion to one CPU model. Preserve old decisions.
        return (registration.get("host", {}).get("machdep.cpu.brand_string") == "Apple M5 Max"
                and peak >= 18)
    return peak >= registration["load_policy"]["limit"]
