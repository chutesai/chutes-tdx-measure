"""
- ``chutes.cvm-platform-data.v3``: per machine type, the RTMR0 template, one entry per Google
  TDX firmware build (``builds``: ``{uefi_sha384, cfv_sha384, mrtd, rtmr0, captured_at}``, oldest
  endorsement first) and the host variants (``host_variants``). Every build's RTMR0 is the template
  folded at its CFV. ``captured_at`` is the time a capture of that machine type on that build
  measured its MRTD and RTMR0, or null where they come from Google's binary of the build (MRTD and
  CFV) and the template (RTMR0). A host variant (``{name, rtmr0_template, source}``) is a set of
  Google hosts that give the VM other ACPI tables: its template is the machine type's with the
  three ACPI DATA events replaced, and nothing else; ``source`` names the captures it comes from.
  ``predict`` gives an exact entry for each build, the firmware-following entry (the template) and
  a firmware-following entry for each host variant;
- ``chutes.cvm-platform.v1``: the platform entry of Chutes' signed catalog: project numbers,
  regions, machine types and firmware floor; ``verify-quote --platform`` pins the platform row and
  the floor to it.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re

from chutes_tdx_measure.match import fold

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX96 = re.compile(r"[0-9a-f]{96}")
_GCE_ID = re.compile(r"[1-9][0-9]{0,19}")
_REGION = re.compile(r"[a-z]+(-[a-z]+)+[0-9]+")
_ZONE = re.compile(r"[a-z]+(-[a-z]+)+[0-9]+-[a-z]")
_MACHINE = re.compile(r"[a-z][a-z0-9-]{0,62}")
_NAME = re.compile(r"[a-z][a-z0-9-]{0,62}")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# GCE's TDVF measures the host's ACPI tables into RTMR0 as three ACPI DATA events right after its
# separator event (the digest of four zero bytes): all a host variant moves.
ACPI_EVENTS = 3
SEPARATOR_SHA384 = hashlib.sha384(bytes(4)).hexdigest()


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


def _date(value, name):
    if not isinstance(value, str) or _DATE.fullmatch(value) is None:
        raise ValueError(name + " is YYYY-MM-DD")
    dt.datetime.strptime(value, "%Y-%m-%d")
    return value


def acpi_events(template: dict, name: str = "rtmr0_template") -> range:
    """The ``after_cfv`` indices of the three ACPI DATA events: those right after the one separator."""
    separators = [i for i, digest in enumerate(template["after_cfv"]) if digest == SEPARATOR_SHA384]
    if len(separators) != 1 or separators[0] + ACPI_EVENTS >= len(template["after_cfv"]):
        raise ValueError(name + " has one separator event, followed by the three ACPI DATA events")
    return range(separators[0] + 1, separators[0] + 1 + ACPI_EVENTS)


def _host_variant(variant, machine: str, template: dict, builds: list) -> dict:
    """A host variant: its template is the machine type's with the three ACPI DATA events replaced,
    and nothing else; its source names the captures, the build they ran (one of ``builds``) and
    their event log."""
    name = machine + ".host_variants[]"
    _closed(variant, {"name", "rtmr0_template", "source"}, name)
    if not isinstance(variant["name"], str) or _NAME.fullmatch(variant["name"]) is None:
        raise ValueError(name + ".name")
    name = f"{machine}.host_variants.{variant['name']}"
    own = check_template(variant["rtmr0_template"], name + ".rtmr0_template")
    acpi = acpi_events(template, machine + ".rtmr0_template")
    moved = [i for i, (a, b) in enumerate(zip(own["after_cfv"], template["after_cfv"])) if a != b]
    if (own["before_cfv"] != template["before_cfv"] or len(own["after_cfv"]) != len(template["after_cfv"])
            or not moved or any(i not in acpi for i in moved)):
        raise ValueError(name + ": the template differs from the machine type's in other than its ACPI DATA events")
    source = _closed(variant["source"], {"captures", "image", "uefi_sha384", "event_log_sha256", "profile"},
                     name + ".source")
    captures = source["captures"]
    if not isinstance(captures, list) or not 1 <= len(captures) <= 16:
        raise ValueError(name + ".source.captures has 1..16 entries")
    for capture in captures:
        _closed(capture, {"date", "zone", "boots"}, name + ".source.captures[]")
        _date(capture["date"], name + ".source.captures[].date")
        if not isinstance(capture["zone"], str) or _ZONE.fullmatch(capture["zone"]) is None:
            raise ValueError(name + ".source.captures[].zone")
        if type(capture["boots"]) is not int or not 1 <= capture["boots"] <= 1000:
            raise ValueError(name + ".source.captures[].boots is 1..1000")
    for key in ("image", "profile"):
        if not isinstance(source[key], str) or _NAME.fullmatch(source[key]) is None:
            raise ValueError(f"{name}.source.{key}")
    if not isinstance(source["event_log_sha256"], str) or _HEX64.fullmatch(source["event_log_sha256"]) is None:
        raise ValueError(name + ".source.event_log_sha256 is 64 lower-case hex")
    if source["uefi_sha384"] not in {build["uefi_sha384"] for build in builds}:
        raise ValueError(name + ".source.uefi_sha384 is one of the machine type's builds")
    return variant


def parse_platform_data(raw: bytes) -> dict:
    doc = json.loads(raw)
    _closed(doc, {"schema", "source", "settings", "machine_types"}, "platform data")
    if doc["schema"] != "chutes.cvm-platform-data.v3":
        raise ValueError("schema is chutes.cvm-platform-data.v3")
    _closed(doc["settings"], {"secure_boot", "vtpm", "integrity_monitoring", "disks"}, "settings")
    if not isinstance(doc["machine_types"], dict) or not doc["machine_types"]:
        raise ValueError("machine_types names at least one machine type")
    for machine, entry in doc["machine_types"].items():
        if _MACHINE.fullmatch(machine) is None:
            raise ValueError(f"machine type {machine!r}")
        _closed(entry, {"rtmr0_template", "builds", "host_variants"}, machine)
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
        variants = entry["host_variants"]
        if not isinstance(variants, list) or len(variants) > 4:
            raise ValueError(machine + ".host_variants has 0..4 entries")
        for variant in variants:
            _host_variant(variant, machine, template, builds)
        for key in ("name", "rtmr0_template"):
            if len({json.dumps(variant[key], sort_keys=True) for variant in variants}) != len(variants):
                raise ValueError(f"{machine}: each host variant has its own {key}")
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
