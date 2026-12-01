"""Google's GCE launch endorsements and a firmware index built from them.

On GCP SEV-SNP the hardware MEASUREMENT covers only Google's OVMF and the VMSAs, so a verifier
accepts any MEASUREMENT Google endorses for the shape's vCPU count. On GCP TDX the endorsements list
the MRTDs of each firmware build, and Google's published binary of the build gives its CFV. The
firmware index is a directory of Google's ``VMLaunchEndorsement`` documents
(``<uefi_sha384>.binarypb``) and TDX binaries (``<uefi_sha384>.fd``), every one re-verified under
Google's pinned GCE confidential-computing root each time the index loads; the index document is
``chutes.gce-firmware-index.v1``. A floor (``min_endorsed_at`` and an optional ``min_svn``) refuses
older endorsed firmware (``firmware_below_floor``).

From the Chutes client vms.chutes.ai provides (``chutes/entrypoint/owner_vm_firmware.py``), without
``firmware_dir``, ``_publish`` and ``refresh``, which need the rest of that client. The endorsement
verifier (``chutes_attest.gce_endorsement``, Google's pinned root included) and the TDVF CFV
derivation and RTMR0 template fold (``chutes_attest.gce_firmware``) are chutes-attest's, imported
from it; this file is the rest: the firmware index, the floor and the admission.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from dataclasses import dataclass
from typing import Optional

from chutes_attest import gce_endorsement, gce_firmware
from chutes_attest.gce_endorsement import (
    GCE_CC_TCB_ROOT_DER,
    GCE_FIRMWARE_SVN_CODE_FLOOR,
    GCE_UEFI_FAMILY_ID,
    MAX_ENDORSEMENT_BYTES,
    GceEndorsementError,
    VerifiedGceEndorsement,
    verify_launch_endorsement,
)
from chutes_attest.gce_firmware import evaluate_rtmr0_template

# The names of Google's storage objects, for the fetches in firmware.py.
gce_endorsement_object_name = gce_endorsement.gce_endorsement_object_name
gce_firmware_binary_object_name = gce_endorsement.gce_firmware_binary_object_name


class GceFirmwareBundleError(ValueError):
    """A firmware binary whose TDVF layout is refused (never indexed)."""


def derive_cfv_sha384(binary: bytes) -> str:
    """SHA-384 (lower-case hex) of the one TDVF section of type 1 (the CFV) of an OVMF binary:
    ``chutes_attest.gce_firmware.derive_cfv_sha384``, its refusal raised as ``GceFirmwareBundleError``."""
    try:
        return gce_firmware.derive_cfv_sha384(binary)
    except gce_firmware.GceFirmwareError as exc:
        raise GceFirmwareBundleError(str(exc)) from exc


# === The firmware index =========================================================================

import os  # noqa: E402
import stat  # noqa: E402
from pathlib import Path  # noqa: E402

GCE_FIRMWARE_INDEX_SCHEMA = "chutes.gce-firmware-index.v1"
GCE_TCB_INTEGRITY_BASE_URL = "https://storage.googleapis.com/gce_tcb_integrity/"
MAX_INDEX_BUILDS = 64
MAX_BINARY_BYTES = 4 * 1024 * 1024
FETCH_TIMEOUT_SECONDS = 30
_BUILD_FILE = re.compile(r"([0-9a-f]{96})\.(binarypb|fd)")


class FirmwareRefusal(ValueError):
    """A refusal of the GCP firmware value or of the firmware index, with its code:
    ``firmware_unendorsed``, ``firmware_vcpu_mismatch``, ``firmware_below_floor``,
    ``firmware_index_invalid`` or ``firmware_refresh_failed``."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"GCP firmware refused ({code}): {text}")


@dataclass(frozen=True)
class SnpBuild:
    """One verified build of the index (its SEV-SNP members)."""

    uefi_sha384: str
    endorsement_sha256: str
    endorsed_at: dt.datetime
    signer_not_after: dt.datetime
    svn: int
    # launch-VMSA (vCPU) count -> lower-case MEASUREMENT hex, GCE family, counts of at least 2
    measurements: tuple[tuple[int, str], ...]
    # The build's changelist number (0: none named), the key the firmware floor compares.
    cl_spec: int = 0


@dataclass(frozen=True)
class SnpAdmission:
    build: SnpBuild
    vcpus: int

    def display(self) -> str:
        """The build's display line."""
        return (
            f"Google firmware {self.build.uefi_sha384}, endorsed "
            f"{self.build.endorsed_at.strftime('%Y-%m-%d')}"
        )


@dataclass(frozen=True)
class TdxBuild:
    """One verified build of the index (its TDX members): the MRTDs Google endorses for any
    RAM size (``ram_gib`` 0) or one RAM size, never an early-accept entry, and the CFV derived from
    Google's binary of that build (None until the binary is in the index: never admitted then)."""

    uefi_sha384: str
    endorsement_sha256: str
    endorsed_at: dt.datetime
    signer_not_after: dt.datetime
    svn: int
    mrtds: tuple[tuple[int, str], ...]  # (ram_gib, lower-case MRTD hex)
    cfv_sha384: Optional[str]
    cl_spec: int = 0


@dataclass(frozen=True)
class TdxAdmission:
    build: TdxBuild
    mrtd: str

    def display(self) -> str:
        return (
            f"Google firmware {self.build.uefi_sha384}, endorsed "
            f"{self.build.endorsed_at.strftime('%Y-%m-%d')} (TDX MRTD {self.mrtd[:16]}…)"
        )


class OwnerFirmwareIndex:
    """The lookup index of the verified endorsements (immutable)."""

    def __init__(self, builds, root_sha256: str, tdx_builds=()):
        self.builds = tuple(sorted(builds, key=lambda build: build.uefi_sha384))
        self.tdx_builds = tuple(sorted(tdx_builds, key=lambda build: build.uefi_sha384))
        self.root_sha256 = root_sha256
        self.valid_until = min(
            (build.signer_not_after for build in (*self.builds, *self.tdx_builds)), default=None
        )
        self.sha256 = hashlib.sha256(self.canonical_bytes()).hexdigest()

    def admissions(self, measurement: str) -> tuple[SnpAdmission, ...]:
        value = str(measurement).lower()
        return tuple(
            SnpAdmission(build, vcpus)
            for build in self.builds
            for vcpus, item in build.measurements
            if item == value
        )

    def tdx_admissions(self, mrtd: str, ram_gib: Optional[int]) -> tuple[TdxAdmission, ...]:
        """Builds whose endorsement lists ``mrtd`` for any RAM size or for ``ram_gib``."""
        value = str(mrtd).lower()
        return tuple(
            TdxAdmission(build, value)
            for build in self.tdx_builds
            if any(item == value and gib in (0, ram_gib) for gib, item in build.mrtds)
        )

    def document(self) -> dict:
        """The index as a ``chutes.gce-firmware-index.v1`` document."""

        def iso(when):
            return when.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if when else None

        snp = {build.uefi_sha384: build for build in self.builds}
        tdx = {build.uefi_sha384: build for build in self.tdx_builds}
        documents = []
        for uefi in sorted(set(snp) | set(tdx)):
            first = snp.get(uefi) or tdx[uefi]
            documents.append({
                "uefi_sha384": uefi,
                "endorsement_sha256": first.endorsement_sha256,
                "signer_not_after": iso(first.signer_not_after),
                "snp": None if uefi not in snp else {
                    "svn": snp[uefi].svn,
                    "measurements": {str(vcpus): value for vcpus, value in snp[uefi].measurements},
                },
                "tdx": None if uefi not in tdx else {
                    "svn": tdx[uefi].svn,
                    "mrtds": [value for _, value in tdx[uefi].mrtds],
                },
                "cfv_sha384": tdx[uefi].cfv_sha384 if uefi in tdx else None,
            })
        return {
            "schema": GCE_FIRMWARE_INDEX_SCHEMA,
            "root_sha256": self.root_sha256,
            "valid_until": iso(self.valid_until),
            "builds": documents,
        }

    def canonical_bytes(self) -> bytes:
        import json

        return json.dumps(self.document(), sort_keys=True, separators=(",", ":")).encode("utf-8")


def _snp_build(verified: VerifiedGceEndorsement) -> Optional[SnpBuild]:
    snp = verified.snp
    if snp is None or snp.family_id != GCE_UEFI_FAMILY_ID:
        return None
    rows, seen = [], {}
    for vcpus, value in snp.measurements:
        if vcpus < 2:  # not a vCPU count: key 1 selects Google's SVSM value, key 0 none
            continue
        if value in seen:
            raise FirmwareRefusal(
                "firmware_index_invalid",
                f"build {verified.uefi_sha384} lists one measurement under two vCPU keys",
            )
        seen[value] = vcpus
        rows.append((vcpus, value))
    if not rows:
        return None
    return SnpBuild(
        uefi_sha384=verified.uefi_sha384,
        endorsement_sha256=verified.endorsement_sha256,
        endorsed_at=verified.timestamp,
        signer_not_after=verified.signer_not_after,
        svn=snp.svn,
        measurements=tuple(rows),
        cl_spec=verified.cl_spec,
    )


def _tdx_build(verified: VerifiedGceEndorsement, cfv_sha384: Optional[str]) -> Optional[TdxBuild]:
    tdx = verified.tdx
    if tdx is None:
        return None
    rows = []
    for entry in tdx.measurements:
        if entry.early_accept:  # an early-accept MRTD is never admitted
            continue
        row = (entry.ram_gib, entry.mrtd)
        if row in rows:
            raise FirmwareRefusal(
                "firmware_index_invalid", f"build {verified.uefi_sha384} lists one TDX MRTD twice"
            )
        rows.append(row)
    if not rows:
        return None
    return TdxBuild(
        uefi_sha384=verified.uefi_sha384,
        endorsement_sha256=verified.endorsement_sha256,
        endorsed_at=verified.timestamp,
        signer_not_after=verified.signer_not_after,
        svn=tdx.svn,
        mrtds=tuple(rows),
        cfv_sha384=cfv_sha384,
        cl_spec=verified.cl_spec,
    )


def _read_file(path: Path, bound: int) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise FirmwareRefusal("firmware_index_invalid", f"{path} is not your private regular file")
        blob = stream.read(bound + 1)
    if len(blob) > bound:
        raise FirmwareRefusal("firmware_index_invalid", f"{path} exceeds {bound} bytes")
    return blob


def _read_build(path: Path) -> bytes:
    return _read_file(path, MAX_ENDORSEMENT_BYTES)


def binary_cfv(binary: bytes, uefi_sha384: str) -> str:
    """The CFV of Google's binary of build ``uefi_sha384``: the binary must hash (SHA-384) to the
    endorsed digest; its TDVF layout then names exactly one CFV section."""
    if hashlib.sha384(binary).hexdigest() != uefi_sha384:
        raise FirmwareRefusal("firmware_index_invalid", f"the binary is not build {uefi_sha384[:16]}…")
    try:
        return derive_cfv_sha384(binary)
    except GceFirmwareBundleError as exc:
        raise FirmwareRefusal("firmware_index_invalid", f"build {uefi_sha384[:16]}…: {exc}") from None


def load_index(directory: Path, *, now: dt.datetime, trusted_root_der=None):
    """Verify every endorsement in the directory under Google's root at ``now`` and index them;
    a TDX build's CFV comes from its binary ``<uefi_sha384>.fd`` when present (it must hash to the
    name and have an endorsement). Any entry other than ``<uefi_sha384>.binarypb`` or ``.fd``, a
    symlink, a name that is not its endorsement's digest or an endorsement that does not verify
    refuses the whole index (``firmware_index_invalid``); an absent directory is an empty index."""
    try:
        entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
    except FileNotFoundError:
        entries = []
    endorsements, binaries = {}, {}
    for entry in entries:
        if entry.name.startswith(".") and entry.name.endswith(".tmp"):
            continue
        match = _BUILD_FILE.fullmatch(entry.name)
        if match is None or entry.is_symlink() or not entry.is_file(follow_symlinks=False):
            raise FirmwareRefusal(
                "firmware_index_invalid", f"unexpected entry {entry.name!r} in {directory}"
            )
        (endorsements if match.group(2) == "binarypb" else binaries)[match.group(1)] = Path(entry.path)
    if len(endorsements) > MAX_INDEX_BUILDS:
        raise FirmwareRefusal("firmware_index_invalid", f"more than {MAX_INDEX_BUILDS} builds")
    stray = sorted(set(binaries) - set(endorsements))
    if stray:
        raise FirmwareRefusal("firmware_index_invalid", f"the binary {stray[0][:16]}….fd has no endorsement")
    builds, tdx_builds = [], []
    for name, path in endorsements.items():
        try:
            verified = verify_launch_endorsement(_read_build(path), now=now, trusted_root_der=trusted_root_der)
        except GceEndorsementError as exc:
            raise FirmwareRefusal("firmware_index_invalid", f"{path.name}: {exc}") from None
        if verified.uefi_sha384 != name:
            raise FirmwareRefusal(
                "firmware_index_invalid", f"{path.name} is not named by its endorsement's digest"
            )
        build = _snp_build(verified)
        if build is not None:
            builds.append(build)
        cfv = binary_cfv(_read_file(binaries[name], MAX_BINARY_BYTES), name) if name in binaries else None
        tdx_build = _tdx_build(verified, cfv)
        if tdx_build is not None:
            tdx_builds.append(tdx_build)
    root = GCE_CC_TCB_ROOT_DER if trusted_root_der is None else bytes(trusted_root_der)
    return OwnerFirmwareIndex(builds, hashlib.sha256(root).hexdigest(), tdx_builds)


def parse_floor(gcp_block: dict) -> tuple[dt.datetime, int]:
    """A signed firmware floor: ``min_endorsed_at`` (RFC 3339, UTC) and the SVN floor (``min_svn``
    when given, never below the code floor)."""
    text = gcp_block.get("min_endorsed_at")
    if not isinstance(text, str):
        raise FirmwareRefusal("firmware_below_floor", "the signed release names no min_endorsed_at")
    try:
        when = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise FirmwareRefusal("firmware_below_floor", "the signed min_endorsed_at is not a time") from None
    if when.tzinfo is None:
        raise FirmwareRefusal("firmware_below_floor", "the signed min_endorsed_at has no time zone")
    min_svn = gcp_block.get("min_svn", GCE_FIRMWARE_SVN_CODE_FLOOR)
    if type(min_svn) is not int:
        raise FirmwareRefusal("firmware_below_floor", "the signed min_svn is not an integer")
    return when, max(min_svn, GCE_FIRMWARE_SVN_CODE_FLOOR)


def _require_current(index: OwnerFirmwareIndex, now) -> None:
    if index.valid_until is not None and now > index.valid_until:
        raise FirmwareRefusal(
            "firmware_index_invalid", "an endorsement signer of your index has expired; refresh it"
        )


def check_measurement(index: OwnerFirmwareIndex, measurement: str, vcpus: int, gcp_block: dict, *, now):
    """The admission of ``measurement`` for a ``vcpus`` shape under the signed floor, or a
    :class:`FirmwareRefusal` (``firmware_unendorsed``, ``firmware_vcpu_mismatch``,
    ``firmware_below_floor``)."""
    _require_current(index, now)
    found = index.admissions(measurement)
    if not found:
        raise FirmwareRefusal(
            "firmware_unendorsed",
            f"MEASUREMENT {str(measurement).lower()[:16]}… is not in your firmware index",
        )
    shaped = [admission for admission in found if admission.vcpus == vcpus]
    if not shaped:
        raise FirmwareRefusal(
            "firmware_vcpu_mismatch",
            f"Google endorses this MEASUREMENT for {sorted({a.vcpus for a in found})} vCPUs, not {vcpus}",
        )
    min_endorsed_at, min_svn = parse_floor(gcp_block)
    current = [
        admission
        for admission in shaped
        if admission.build.endorsed_at >= min_endorsed_at and admission.build.svn >= min_svn
    ]
    if not current:
        raise FirmwareRefusal(
            "firmware_below_floor",
            f"the endorsed firmware predates the release's floor ({gcp_block.get('min_endorsed_at')}, "
            f"SVN {min_svn})",
        )
    return max(current, key=lambda admission: admission.build.endorsed_at)


def check_mrtd(index: OwnerFirmwareIndex, mrtd: str, ram_gib: Optional[int], gcp_block: dict, *, now):
    """GCP TDX, the MRTD from the endorsed set: the builds admitting ``mrtd`` for this RAM
    size under the signed floor, newest first, each with its CFV; or ``firmware_unendorsed`` (no
    endorsement lists it, or no listing build's binary is in the index) or
    ``firmware_below_floor``."""
    _require_current(index, now)
    found = [admission for admission in index.tdx_admissions(mrtd, ram_gib)
             if admission.build.cfv_sha384 is not None]
    if not found:
        raise FirmwareRefusal(
            "firmware_unendorsed",
            f"TDX MRTD {str(mrtd).lower()[:16]}… is not in your firmware index (with its binary)",
        )
    min_endorsed_at, min_svn = parse_floor(gcp_block)
    current = [
        admission
        for admission in found
        if admission.build.endorsed_at >= min_endorsed_at and admission.build.svn >= min_svn
    ]
    if not current:
        raise FirmwareRefusal(
            "firmware_below_floor",
            f"the endorsed firmware predates the release's floor ({gcp_block.get('min_endorsed_at')}, "
            f"SVN {min_svn})",
        )
    return sorted(current, key=lambda admission: admission.build.endorsed_at, reverse=True)


@dataclass(frozen=True)
class Rtmr0Selection:
    """The admitted build and the RTMR0 values accepted on it: ``values[0]`` is the
    base template's, ``values[n]`` the n-th signed ACPI-variant alternative's, each at that
    build's CFV; ``matched`` is the index the observed RTMR0 equals, or None."""

    admission: TdxAdmission
    values: tuple
    matched: Optional[int]


def select_rtmr0(admissions, templates, observed_rtmr0: Optional[str]) -> Rtmr0Selection:
    """The admitted build and template whose value equals the observed RTMR0 (builds that share an
    MRTD differ in the CFV only; ``templates`` = [the base template, *its signed ACPI-variant
    alternatives]), else the newest build with no match: the verifier's exact RTMR0 compare then
    decides. Values are exact, one per signed template: no pattern."""
    observed = str(observed_rtmr0 or "").upper()
    selections = []
    for admission in admissions:
        values = tuple(evaluate_rtmr0_template(template, admission.build.cfv_sha384) for template in templates)
        matched = values.index(observed) if observed in values else None
        selections.append(Rtmr0Selection(admission, values, matched))
    return next((item for item in selections if item.matched is not None), selections[0])


def _download(url: str, max_bytes: int) -> bytes:  # pragma: no cover - network; tests inject
    from urllib.request import HTTPRedirectHandler, Request, build_opener

    class _NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise FirmwareRefusal("firmware_refresh_failed", "redirects are refused")

    opener = build_opener(_NoRedirect)
    with opener.open(Request(url, method="GET"), timeout=FETCH_TIMEOUT_SECONDS) as response:
        data = response.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise FirmwareRefusal("firmware_refresh_failed", f"{url} exceeds {max_bytes} bytes")
    return data
