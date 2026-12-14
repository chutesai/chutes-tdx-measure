"""The shipped platform data (platform-data/gcp-tdx.json): for each machine type, an entry for every
Google TDX firmware build at or above Chutes' floor and its host variants, and `predict` with it gives
an exact entry for each build, the firmware-following entry and one for each host variant."""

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


# The acpi4 hosts give the VM other ACPI tables (three ACPI DATA events of RTMR0). The RTMR0 of this
# repository's layout on such a host with build 0ab78da0: each machine type's acpi4 template folded
# at that build's CFV.
ACPI4_RTMR0_0AB78DA0 = {
    "c3-standard-4": "c203fa63240082a48473c0f64f16d18837d709429fc656c387f37788564adbf865bf7526ee2bbaeea9db225a92d660b8",
    "c3-standard-8": "b5e6e113adfb7fa27c0d9883774460ffc61f234e416bb9be6f489b860c301726f7047a79e50d7d30ebe04d641ae9a703",
}

# Captures of Google's stock image ubuntu-2404-noble-amd64-v20260918 (shim and GRUB, the image's own
# dbx and boot options, one disk), per machine type: the RTMR0 template from the event log of a boot
# on a host with the standard tables (build 624ac419), the RTMR0 its quote gave, and the RTMR0 the
# quote of a boot on an acpi4 host gave (build 0ab78da0), with each event log's sha256.
STOCK = {
    "c3-standard-4": {
        "standard_event_log_sha256": "53b5d8128a68513419462aba193257b48a5c728b0e1cc6f12deb8f4ff7c69ff7",
        "standard_rtmr0": "335dbfbd4e19e3acd87a9babecd18475fa2662218f28fc538121596f914da94d4151383978c124b2f9d9fb465a127133",
        "standard_template": {
            "before_cfv": "cb90fbecea8c58ec48a1a9507ef71ce38a4692ae58aa77c4073328cfc1fb0e46be2a4dcd0c0849d92403b46fccc33fb6",
            "after_cfv": [
                "cfa4e2c606f572627bf06d5669cc2ab1128358d27b45bc63ee9ea56ec109cfafb7194006f847a6a74b5eaed6b73332ec",
                "a763553c9606770cd3a5e607f8e0c1ef01cdf2555af753fa3a1f6afe43eb7b2a0af4a6f80fd8e4dd10459668f3b011e0",
                "fd111537e6c0f7ca64fd189ee784cde86214e8495dbc36cd0ccbb5006377d250ab352fe05378bac5a81fa3132c58851e",
                "0968b4cf1dde5df9983f718588e67eca142ba481ba1e517e97c701e740641027ad891a7e9da539cae4e17df0a9d22322",
                "0a4f1f256f608a36dc75e25cc15533463d0cfcdfd6160f06f9f4cec7d0c4b53540b298077c028370bbf2fa93d25017a0",
                "394341b7182cd227c5c6b07ef8000cdfd86136c4292b8e576573ad7ed9ae41019f5818b4b971c9effc60e1ad9f1289f0",
                "ee0cc4f8fa34d548c7bad109ad5da7a7469c6a84967b919120b63bdfd9a50def29f37e0b7f0d40110304c70f1615998f",
                "957129f88ef987bf483b2fd0b8b7fab43b5477e394a683f74fbf662217e8fa2279c2fed9b877ccea0c9b9be916b55cca",
                "70cb7693cd1bee8a9870f8ab7b049e06960196c7f3c1a486b771d8205446ede22d45b7bcc3bbc0e9ec44b5eb7df3b84d",
                "7d89f01e0a18c425ef834051c46df703ada56d44d6f990dcf66ba5ae61b7e5574ff5a67efff0774791f4332b2a7c2961",
                "ce70cd173b13e66c5ab32fa51d2220d563ceb972dcf3c841030416fdf831a9c234b51d6f1122be49762b5f975f7a7b35",
                "a25333c7aec2e0993034938c7f11893b3c2bcaf67e88c342a3d586f6f7fae2c6a1247a9ed86988080a6d4be497d4fbb6",
                "23ada07f5261f12f34a0bd8e46760962d6b4d576a416f1fea1c64bc656b1d28eacf7047ae6e967c58fd2a98bfa74c298",
                "f143e2948d63fcd3442e841bb36a7e180871f0a8946541961fe9d12e70d0727874600956264dba531e2edd8729c5eb38",
            ],
        },
        "acpi4_event_log_sha256": "b34847fb1c02d402c114a212de3749b261e4c84a6a463557d33d68db7436b4a2",
        "acpi4_rtmr0": "99aba8ec1b35add04b4c23a484820c72cc1a5f835119018353885193854b9b4f243cbc1b9d0689827eeb7997a17a1ce1",
    },
    "c3-standard-8": {
        "standard_event_log_sha256": "96869303abf486389284b727a4ab488b4d39eaf37afcb64ee14c20df51a58f82",
        "standard_rtmr0": "d90f7cd0de2d9f71b926a7d1ee481b457e9e7ec9e4c2a4da4befd67ecaf6591ebef0ec34e9cf109501623e563a5ffeb7",
        "standard_template": {
            "before_cfv": "b541342b9a7d75f4089cc95157924828af160fb59efc2ad70336b9678dae96c099275140280215c430b7380c37b6b203",
            "after_cfv": [
                "cfa4e2c606f572627bf06d5669cc2ab1128358d27b45bc63ee9ea56ec109cfafb7194006f847a6a74b5eaed6b73332ec",
                "a763553c9606770cd3a5e607f8e0c1ef01cdf2555af753fa3a1f6afe43eb7b2a0af4a6f80fd8e4dd10459668f3b011e0",
                "fd111537e6c0f7ca64fd189ee784cde86214e8495dbc36cd0ccbb5006377d250ab352fe05378bac5a81fa3132c58851e",
                "0968b4cf1dde5df9983f718588e67eca142ba481ba1e517e97c701e740641027ad891a7e9da539cae4e17df0a9d22322",
                "0a4f1f256f608a36dc75e25cc15533463d0cfcdfd6160f06f9f4cec7d0c4b53540b298077c028370bbf2fa93d25017a0",
                "394341b7182cd227c5c6b07ef8000cdfd86136c4292b8e576573ad7ed9ae41019f5818b4b971c9effc60e1ad9f1289f0",
                "e828c43ec73e8bf887cd888d218257b453918c2dea7fba9c76344346d55c94f70a927ed0b342ba39bb88bdfae7226117",
                "4b7f3aadcf86c3b58eb55c5a30026cdfc89db04af2b33e3e3e063c117d08b7af34cac43038da500718d89d09d81ee418",
                "b3eaba03d9fc5a068e3bd3a88a4840642d65a10df4017eb6dff01e3ee469e7acd587839cc94b29a180bca1a13e6b9cfd",
                "7d89f01e0a18c425ef834051c46df703ada56d44d6f990dcf66ba5ae61b7e5574ff5a67efff0774791f4332b2a7c2961",
                "ce70cd173b13e66c5ab32fa51d2220d563ceb972dcf3c841030416fdf831a9c234b51d6f1122be49762b5f975f7a7b35",
                "a25333c7aec2e0993034938c7f11893b3c2bcaf67e88c342a3d586f6f7fae2c6a1247a9ed86988080a6d4be497d4fbb6",
                "23ada07f5261f12f34a0bd8e46760962d6b4d576a416f1fea1c64bc656b1d28eacf7047ae6e967c58fd2a98bfa74c298",
                "f143e2948d63fcd3442e841bb36a7e180871f0a8946541961fe9d12e70d0727874600956264dba531e2edd8729c5eb38",
            ],
        },
        "acpi4_event_log_sha256": "22ad91ee0b3c8488b316901c9c398b8737abdbde51362b61a4b94e95c8141e39",
        "acpi4_rtmr0": "f3c7c234ccd2b2f1ef0244b568116ef2e412950252079f859f4b248a60eca70ae4814138f5ea778eb568d4a380a8d28c",
    },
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
        assert [v["name"] for v in row["host_variants"]] == ["acpi4"]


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
def test_the_acpi4_template_moves_only_the_acpi_data_events(machine_type):
    row = _doc()["machine_types"][machine_type]
    (variant,) = row["host_variants"]
    standard, acpi4 = row["rtmr0_template"], variant["rtmr0_template"]
    acpi = platform.acpi_events(standard)
    assert list(acpi) == [6, 7, 8] and standard["after_cfv"][5] == platform.SEPARATOR_SHA384
    assert acpi4["before_cfv"] == standard["before_cfv"]
    assert [i for i, (a, b) in enumerate(zip(acpi4["after_cfv"], standard["after_cfv"])) if a != b] == [6, 7, 8]
    # Build 0ab78da0 (the build the acpi4 captures ran) on an acpi4 host, as the validator folds it.
    assert match.fold(acpi4, BUILDS[2]["cfv_sha384"]) == ACPI4_RTMR0_0AB78DA0[machine_type]
    assert fw.evaluate_rtmr0_template(acpi4, BUILDS[2]["cfv_sha384"]).lower() == ACPI4_RTMR0_0AB78DA0[machine_type]
    assert ACPI4_RTMR0_0AB78DA0[machine_type] != RTMR0[machine_type][2]


@pytest.mark.parametrize("machine_type", sorted(STOCK))
def test_the_acpi4_template_reproduces_the_stock_captures(machine_type):
    """The stock image's layout differs from this repository's outside the ACPI DATA events (dbx, the
    boot options, shim's SbatLevel). Its standard capture's template with the acpi4 variant's ACPI
    DATA events, folded at build 0ab78da0's CFV, is what the acpi4 host's quote gave."""
    row = _doc()["machine_types"][machine_type]
    (variant,) = row["host_variants"]
    stock = STOCK[machine_type]
    template = stock["standard_template"]
    acpi = platform.acpi_events(template)
    assert match.fold(template, BUILDS[0]["cfv_sha384"]) == stock["standard_rtmr0"]
    assert [template["after_cfv"][i] for i in acpi] == [row["rtmr0_template"]["after_cfv"][i] for i in acpi]
    after = list(template["after_cfv"])
    for i in acpi:
        after[i] = variant["rtmr0_template"]["after_cfv"][i]
    rebuilt = {"before_cfv": template["before_cfv"], "after_cfv": after}
    assert match.fold(rebuilt, BUILDS[2]["cfv_sha384"]) == stock["acpi4_rtmr0"]
    assert variant["source"]["event_log_sha256"] == stock["acpi4_event_log_sha256"]
    assert variant["source"]["uefi_sha384"] == BUILDS[2]["uefi_sha384"]
    assert variant["source"]["image"] == "ubuntu-2404-noble-amd64-v20260918"
    assert variant["source"]["profile"] == f"tdx-{machine_type}-acpi4"


def test_the_acpi4_captures_name_their_zones_and_dates():
    rows = _doc()["machine_types"]
    assert rows["c3-standard-4"]["host_variants"][0]["source"]["captures"] == [
        {"date": "2026-12-11", "zone": "us-central1-a", "boots": 6},
        {"date": "2026-12-11", "zone": "us-central1-c", "boots": 3}]
    assert rows["c3-standard-8"]["host_variants"][0]["source"]["captures"] == [
        {"date": "2026-12-11", "zone": "us-central1-c", "boots": 3},
        {"date": "2026-12-12", "zone": "us-central1-a", "boots": 2}]


@pytest.mark.parametrize("machine_type", sorted(CAPTURED))
def test_predict_gives_an_exact_entry_for_every_build_and_the_firmware_following_entries(machine_type, disk, tmp_path):
    out = tmp_path / "prediction.json"
    assert cli.main(["predict", "--archive", str(disk), "--platform-data", str(SHIPPED),
                     "--machine-type", machine_type, "-o", str(out)]) == 0
    prediction = json.loads(out.read_bytes())
    *exact, following, acpi4 = prediction["entries"]
    assert [(e["machine_type"], e["mrtd"], e["rtmr0"]) for e in exact] == [
        (machine_type, b["mrtd"], r) for b, r in zip(BUILDS, RTMR0[machine_type])]
    assert [(e["uefi_sha384"], e["captured_at"] is not None) for e in prediction["exact"]] == [
        (b["uefi_sha384"], b["uefi_sha384"] in CAPTURED[machine_type]) for b in BUILDS]
    # The firmware-following entry: its template folded at each build's CFV is that build's RTMR0.
    assert following["machine_type"] == machine_type and following["mrtd"] == "gce-endorsed"
    assert [match.fold(following["rtmr0_template"], b["cfv_sha384"]) for b in BUILDS] == RTMR0[machine_type]
    assert all(e["rtmr1"] == following["rtmr1"] and e["rtmr2"] == following["rtmr2"] for e in exact)
    # The acpi4 hosts' entry: firmware-following, the variant's template, the same RTMR1 to RTMR3.
    variant = _doc()["machine_types"][machine_type]["host_variants"][0]
    assert prediction["host_variants"] == [{"name": "acpi4", "rtmr0_template": variant["rtmr0_template"]}]
    assert acpi4 == {**following, "rtmr0_template": variant["rtmr0_template"]}
    assert match.fold(acpi4["rtmr0_template"], BUILDS[2]["cfv_sha384"]) == ACPI4_RTMR0_0AB78DA0[machine_type]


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


def _variant(doc, machine_type="c3-standard-8"):
    return doc["machine_types"][machine_type]["host_variants"][0]


def _set_after(doc, index, digest="ab" * 48):
    _variant(doc)["rtmr0_template"]["after_cfv"][index] = digest


@pytest.mark.parametrize("edit", [
    lambda d: d["machine_types"]["c3-standard-8"].pop("host_variants"),
    lambda d: d["machine_types"]["c3-standard-8"].update(host_variants={}),
    lambda d: d["machine_types"]["c3-standard-8"]["host_variants"].extend([_variant(d)] * 4),
    lambda d: _variant(d).update(stock=True),
    lambda d: _variant(d).update(name="ACPI4"),
    # the template moves an event other than the three ACPI DATA events, or none of them
    lambda d: _set_after(d, 4),
    lambda d: _set_after(d, 5),
    lambda d: _set_after(d, 9),
    lambda d: _variant(d).update(rtmr0_template=dict(d["machine_types"]["c3-standard-8"]["rtmr0_template"])),
    lambda d: _variant(d)["rtmr0_template"].update(before_cfv="ab" * 48),
    lambda d: _variant(d)["rtmr0_template"]["after_cfv"].append("ab" * 48),
    lambda d: _variant(d)["rtmr0_template"]["after_cfv"].pop(),
    # two variants with one name, or one template
    lambda d: d["machine_types"]["c3-standard-8"]["host_variants"].append(
        {**_variant(d), "rtmr0_template": {**_variant(d)["rtmr0_template"],
                                           "after_cfv": _variant(d)["rtmr0_template"]["after_cfv"][:6] + ["ab" * 48]
                                           + _variant(d)["rtmr0_template"]["after_cfv"][7:]}}),
    lambda d: d["machine_types"]["c3-standard-8"]["host_variants"].append({**_variant(d), "name": "acpi5"}),
    # the source
    lambda d: _variant(d)["source"].pop("profile"),
    lambda d: _variant(d)["source"].update(uefi_sha384="ab" * 48),
    lambda d: _variant(d)["source"].update(event_log_sha256="ab" * 48),
    lambda d: _variant(d)["source"].update(event_log_sha256=int("1" * 64)),
    lambda d: _variant(d)["source"].update(captures=[]),
    lambda d: _variant(d)["source"]["captures"][0].update(date="2026-12-32"),
    lambda d: _variant(d)["source"]["captures"][0].update(zone="us-central1"),
    lambda d: _variant(d)["source"]["captures"][0].update(boots=0),
    lambda d: _variant(d)["source"]["captures"][0].update(boots=True),
    lambda d: _variant(d)["source"].update(image="Ubuntu 24.04"),
])
def test_a_host_variant_is_refused_unless_it_moves_only_the_acpi_data_events(edit):
    with pytest.raises(ValueError):
        platform.parse_platform_data(_edited(edit))


@pytest.mark.parametrize("edit", [
    lambda d: d["machine_types"]["c3-standard-8"].update(host_variants=[]),
    lambda d: _set_after(d, 7),  # one ACPI DATA event of the three
])
def test_a_host_variant_list_may_be_empty_and_a_variant_may_move_any_of_its_acpi_data_events(edit):
    platform.parse_platform_data(_edited(edit))
