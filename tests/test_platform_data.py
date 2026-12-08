"""The shipped platform data (platform-data/gcp-tdx.json): for each machine type, an entry for every
Google TDX firmware build at or above Chutes' floor, and `predict` with it gives an exact entry for
each build and the firmware-following entry."""

import json
from pathlib import Path

import pytest

from chutes_tdx_measure import cli, match, platform
from chutes_tdx_measure.vendor import owner_vm_firmware as fw
from test_predict import UKI_259, make_disk, make_fat16

SHIPPED = Path(__file__).resolve().parents[1] / "platform-data" / "gcp-tdx.json"

# Google's TDX builds, oldest endorsement first: the build (sha384 of its binary), the MRTD its
# endorsement lists (which the binary's TDVF metadata gives too) and the CFV taken from the binary.
BUILDS = [
    {"uefi_sha384": "624ac419f063f0d17a261e6ba512174cd174194ffd06e72531dce3514ec7e148aa876331b95dfa20cd4341004b280fb1",
     "mrtd": "f21e6b48743fe14c2d090078ca1197f09ae4c99438677f2c79901ef80e2aeefe2f9a7eb6e3eb3b5047c4f1511731e5d3",
     "cfv_sha384": "98f78a03fdbd6f31e54b65dd0518b9a043b05c700339efb71ffae8335d6d1e60395dc5b0c719d5c1ccb41af64fd88849"},
    {"uefi_sha384": "abd40f8b110602404abcf39cbf215fc0897587c92194f4d7b692754d5459ae112265df306e7f08b32657cdf5a28b96d8",
     "mrtd": "85aefc5d443857c9df7fdcb2a52819268aaa5f094a40601fad6d525d18651c005fe23f4efb9c10d02e3fa27edf147b7b",
     "cfv_sha384": "b054c5f393e176aed46a4ada530fedf6fd4c7159c98b805153e408e294a33325d625d9a685829d1612e95b4c33a5a9c9"},
    {"uefi_sha384": "0ab78da00e5151d57f7c06be9f39c9f3bb6727fc91ff98db84c8436daf89b34b8046cff496954428fea880eecf9af9fa",
     "mrtd": "8fd75eca6224a7adfb22d3c65d41cd0e8ba0e5d9a67d97f084fafa9aa2c1eff61829137cfd58e7e3cdaa7602c58912c5",
     "cfv_sha384": "ff46b9e8ffb8ef8657e2004db29aba1364edcb33beddf4ac43fd6eb938019473aa887f83b28bae688fa796031bafdeb7"},
    {"uefi_sha384": "3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3",
     "mrtd": "7f1769ec253b5b99541974edc4f3cf1af0c35aba43ebeb4e4962d78a73ec46e3833960c98b6d5906e89ed63fb687ba20",
     "cfv_sha384": "d972b290aa49524ead50a9787b48f0014ae27b56d84bb2140d0cf7accf040b5f8c63efdf3f088a71b673e0300fdd53da"},
]

# What each machine type's test boots measured (their quotes' MRTD and RTMR0) and the build they ran.
CAPTURED = {
    "c3-standard-4": {BUILDS[0]["uefi_sha384"]: "48ab35e114e8a9fc0e8c35ab171c457c36d40ae5f040c738e51cc4ba6cdf7c371a7d877ff3f12e2af3fd8745682f9693"},
    "c3-standard-8": {BUILDS[0]["uefi_sha384"]: "2377fd2a773a1b859e97c82736680ce66ffe56bd09702ce20e0180b0f8a3278a2d521236c53355dca644b6055bc8a626"},
}

# Every build's RTMR0 per machine type: the captured value, or the template folded at the build's CFV.
RTMR0 = {
    "c3-standard-4": ["48ab35e114e8a9fc0e8c35ab171c457c36d40ae5f040c738e51cc4ba6cdf7c371a7d877ff3f12e2af3fd8745682f9693",
                      "60e2902c6c9af21a15b8ab278255f251be61c37dc44f9510832d411888817dfaa44e1263701c00a4a50b46434e417bac",
                      "f3902edb63a21382f38d157e4b2c1e5b0758c4b6df84d0fa26be645a0b218773b21e30faed25f3184785f557d58de5aa",
                      "54f6c4b65fc8752c550abed4ff62b78f819506aea4d2a6d363614d968d8dcfba163e782087d7745c30459040511aea53"],
    "c3-standard-8": ["2377fd2a773a1b859e97c82736680ce66ffe56bd09702ce20e0180b0f8a3278a2d521236c53355dca644b6055bc8a626",
                      "d5e75aee3b38b578cabbb8dec73e097fdd99f872a9c7adbe7aa4f3e02bc4c29ad3db5add5a25c22827b8f10941902410",
                      "596da3c56efb444d91f4a3bac251504125aa118ddba5dcc5fd8e0fa25f67c9f0c32daf8d47017a9fc9a4f5d50bdf6ce3",
                      "1857706f4234da9235a1dd71e47aed9bad5ea0dcbcc1274fec4274e70f81de65ff4e002ef42052911cf2057465edc806"],
}


def _doc():
    return platform.parse_platform_data(SHIPPED.read_bytes())


def test_the_shipped_file_lists_every_build_for_each_machine_type():
    doc = _doc()
    assert sorted(doc["machine_types"]) == sorted(CAPTURED)
    assert doc["settings"] == {"secure_boot": False, "vtpm": True, "integrity_monitoring": True, "disks": 1}
    for machine_type, row in doc["machine_types"].items():
        assert [{k: b[k] for k in ("uefi_sha384", "mrtd", "cfv_sha384")} for b in row["builds"]] == BUILDS
        assert [b["rtmr0"] for b in row["builds"]] == RTMR0[machine_type]
        captured = {b["uefi_sha384"]: b["rtmr0"] for b in row["builds"] if b["captured_at"] is not None}
        assert captured == CAPTURED[machine_type]


@pytest.mark.parametrize("machine_type", sorted(CAPTURED))
def test_every_build_s_rtmr0_is_the_template_folded_at_its_cfv(machine_type):
    row = _doc()["machine_types"][machine_type]
    for build in row["builds"]:
        assert match.fold(row["rtmr0_template"], build["cfv_sha384"]) == build["rtmr0"]
        assert fw.evaluate_rtmr0_template(row["rtmr0_template"], build["cfv_sha384"]).lower() == build["rtmr0"]


@pytest.fixture(scope="module")
def disk(tmp_path_factory):
    path = tmp_path_factory.mktemp("disk") / "disk.raw"
    path.write_bytes(make_disk(make_fat16({"EFI/BOOT/BOOTX64.EFI": UKI_259})))
    return path


@pytest.mark.parametrize("machine_type", sorted(CAPTURED))
def test_predict_gives_an_exact_entry_for_every_build_and_the_firmware_following_entry(machine_type, disk, tmp_path):
    out = tmp_path / "prediction.json"
    assert cli.main(["predict", "--archive", str(disk), "--platform-data", str(SHIPPED),
                     "--machine-type", machine_type, "-o", str(out)]) == 0
    prediction = json.loads(out.read_bytes())
    *exact, following = prediction["entries"]
    assert [(e["machine_type"], e["mrtd"], e["rtmr0"]) for e in exact] == [
        (machine_type, b["mrtd"], r) for b, r in zip(BUILDS, RTMR0[machine_type])]
    assert [(e["uefi_sha384"], e["captured_at"] is not None) for e in prediction["exact"]] == [
        (b["uefi_sha384"], b["uefi_sha384"] in CAPTURED[machine_type]) for b in BUILDS]
    # The firmware-following entry: its template folded at each build's CFV is that build's RTMR0.
    assert following["machine_type"] == machine_type and following["mrtd"] == "gce-endorsed"
    assert [match.fold(following["rtmr0_template"], b["cfv_sha384"]) for b in BUILDS] == RTMR0[machine_type]
    assert all(e["rtmr1"] == following["rtmr1"] and e["rtmr2"] == following["rtmr2"] for e in exact)


def _edited(edit):
    doc = json.loads(SHIPPED.read_bytes())
    edit(doc)
    return json.dumps(doc).encode()


def _build(doc, index, machine_type="c3-standard-8"):
    return doc["machine_types"][machine_type]["builds"][index]


@pytest.mark.parametrize("edit", [
    lambda d: d.update(schema="chutes.cvm-platform-data.v1"),
    lambda d: d["machine_types"]["c3-standard-8"].update(captured_at="2026-11-29T00:00:00Z"),
    lambda d: _build(d, 0).pop("captured_at"),
    lambda d: _build(d, 0).update(captured_at="2026-11-29"),
    lambda d: _build(d, 0).update(captured_at="2026-13-29T00:00:00Z"),
    lambda d: [b.update(captured_at=None) for b in d["machine_types"]["c3-standard-8"]["builds"]],
    lambda d: _build(d, 1).update(rtmr0=_build(d, 0)["rtmr0"]),
    lambda d: _build(d, 2).update(cfv_sha384=_build(d, 1)["cfv_sha384"]),
    lambda d: _build(d, 2).update(mrtd=_build(d, 1)["mrtd"]),
    lambda d: d["machine_types"]["c3-standard-8"]["builds"].append(dict(_build(d, 3))),
    lambda d: d["machine_types"]["c3-standard-8"].update(builds=[]),
    lambda d: _build(d, 3).update(endorsed_at="2026-10-16T22:14:59Z"),
])
def test_a_build_entry_is_refused_unless_it_is_well_formed_and_folds(edit):
    with pytest.raises(ValueError):
        platform.parse_platform_data(_edited(edit))
