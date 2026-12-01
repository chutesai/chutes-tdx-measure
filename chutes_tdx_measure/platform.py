"""
- ``chutes.cvm-platform-data.v2``: per machine type, the RTMR0 template and one entry per Google
  TDX firmware build (``builds``: ``{uefi_sha384, cfv_sha384, mrtd, rtmr0, captured_at}``, oldest
  endorsement first). Every build's RTMR0 is the template folded at its CFV. ``captured_at`` is the
  time a capture of that machine type on that build measured its MRTD and RTMR0, or null where
  they come from Google's binary of the build (MRTD and CFV) and the template (RTMR0). ``predict``
  gives an exact entry for each build and the firmware-following entry (the template);
- ``chutes.cvm-platform.v1``: the platform entry of Chutes' signed catalog: project numbers,
  regions, machine types and firmware floor; ``verify-quote --platform`` pins the platform row and
  the floor to it.
"""

from __future__ import annotations

import datetime as dt
import json
import re

from chutes_tdx_measure.match import fold

_HEX96 = re.compile(r"[0-9a-f]{96}")
_GCE_ID = re.compile(r"[1-9][0-9]{0,19}")
_REGION = re.compile(r"[a-z]+(-[a-z]+)+[0-9]+")
_MACHINE = re.compile(r"[a-z][a-z0-9-]{0,62}")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def _closed(value, keys, name):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"{name} is exactly {sorted(keys)}")
    return value


def _hex96(value, name):
    if not isinstance(value, str) or _HEX96.fullmatch(value) is None:
        raise ValueError(f"{name} is 96 lower-case hex")
    return value


def check_template(t, name="rtmr0_template"):
    _closed(t, {"before_cfv", "after_cfv"}, name)
    _hex96(t["before_cfv"], name + ".before_cfv")
    if not isinstance(t["after_cfv"], list) or not 1 <= len(t["after_cfv"]) <= 32:
        raise ValueError(name + ".after_cfv has 1..32 entries")
    for item in t["after_cfv"]:
        _hex96(item, name + ".after_cfv[]")
    return t


def _utc(value, name):
    if not isinstance(value, str) or _UTC.fullmatch(value) is None:
        raise ValueError(name + " is YYYY-MM-DDTHH:MM:SSZ")
    dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return value


def parse_platform_data(raw: bytes) -> dict:
    doc = json.loads(raw)
    _closed(doc, {"schema", "source", "settings", "machine_types"}, "platform data")
    if doc["schema"] != "chutes.cvm-platform-data.v2":
        raise ValueError("schema is chutes.cvm-platform-data.v2")
    _closed(doc["settings"], {"secure_boot", "vtpm", "integrity_monitoring", "disks"}, "settings")
    if not isinstance(doc["machine_types"], dict) or not doc["machine_types"]:
        raise ValueError("machine_types names at least one machine type")
    for machine, entry in doc["machine_types"].items():
        if _MACHINE.fullmatch(machine) is None:
            raise ValueError(f"machine type {machine!r}")
        _closed(entry, {"rtmr0_template", "builds"}, machine)
        template = check_template(entry["rtmr0_template"], machine + ".rtmr0_template")
        builds = entry["builds"]
        if not isinstance(builds, list) or not 1 <= len(builds) <= 16:
            raise ValueError(machine + ".builds has 1..16 entries")
        for build in builds:
            _closed(build, {"uefi_sha384", "cfv_sha384", "mrtd", "rtmr0", "captured_at"}, machine + ".builds[]")
            for key in ("uefi_sha384", "cfv_sha384", "mrtd", "rtmr0"):
                _hex96(build[key], f"{machine}.builds[].{key}")
            if build["captured_at"] is not None:
                _utc(build["captured_at"], machine + ".builds[].captured_at")
            if fold(template, build["cfv_sha384"]) != build["rtmr0"]:
                raise ValueError(f"{machine}: build {build['uefi_sha384'][:8]}'s rtmr0 is not the template folded at its CFV")
        for key in ("uefi_sha384", "mrtd"):
            if len({build[key] for build in builds}) != len(builds):
                raise ValueError(f"{machine}: each build has its own {key}")
        if all(build["captured_at"] is None for build in builds):
            raise ValueError(machine + ": the template comes from a capture, so at least one build has captured_at")
    return doc


def parse_platform(raw: bytes) -> dict:
    doc = json.loads(raw)
    _closed(doc, {"schema", "provider", "tee_type", "project_numbers", "regions", "machine_types", "firmware_floor"}, "platform")
    if doc["schema"] != "chutes.cvm-platform.v1" or doc["provider"] != "gcp" or doc["tee_type"] != "tdx":
        raise ValueError("a chutes.cvm-platform.v1 document for gcp tdx")
    for key, pattern, bound in (("project_numbers", _GCE_ID, 4), ("regions", _REGION, 16), ("machine_types", _MACHINE, 8)):
        items = doc[key]
        if (not isinstance(items, list) or not 1 <= len(items) <= bound or len(set(items)) != len(items)
                or not all(isinstance(i, str) and pattern.fullmatch(i) for i in items)):
            raise ValueError(f"{key}: 1..{bound} distinct values")
    return doc
