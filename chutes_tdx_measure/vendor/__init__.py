"""Copies of Chutes modules this package reuses that are not published elsewhere. PINS.json names the
source of each and pins its sha256 (tests/test_vendor.py checks them):

- ``gcp_prediction.py``: Chutes' model of what a GCP confidential VM measures (Authenticode, the
  GPT event, the TDX RTMR1 events), from Chutes' GCP guest image tools;
- ``owner_vm_firmware.py``: the firmware index, floor and admission of Google's GCE launch
  endorsements, from the Chutes client. It imports the endorsement verifier and the TDVF CFV
  derivation and RTMR0 template fold from chutes-attest.

chutes-attest itself is a dependency (pyproject.toml, requirements.lock), not a copy.

A code change here is a new copy and a new pin."""
