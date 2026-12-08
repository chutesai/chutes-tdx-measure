# Building and testing chutes-tdx-measure

## Install

Python 3.10 to 3.12 (the interpreters dcap-qvl 0.5.3 ships wheels for):

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.lock   # chutes-attest, cryptography, dcap-qvl 0.5.3, httpx, ...
pip install --no-deps .
chutes-tdx-measure version
```

### chutes-attest

The quote verification (`chutes_attest.tdx_verify`, `tdx_policy`, `quote`, `rtmr_replay`,
`intel_root`), Google's provenance check (`gcp_tdx_provenance`), the GCE endorsement verifier
(`gce_endorsement`) and the TDVF CFV derivation and RTMR0 template fold (`gce_firmware`) are
[chutesai/chutes-attest](https://github.com/chutesai/chutes-attest)'s (PolyForm Shield 1.0.0), a
dependency pinned to one commit, `68b8c85979fdb11b3ae6ed6123fee9a864116ed2` (tag v0.8.5):

- `pyproject.toml` names it as `chutes-attest @ git+https://github.com/chutesai/chutes-attest@<commit>`;
- `requirements.lock` pins GitHub's archive of the same commit,
  `https://github.com/chutesai/chutes-attest/archive/<commit>.tar.gz`, with its sha256, because
  pip's hash mode cannot hash a git checkout. pip checks that sha256 and builds the package from the
  archive (its build backend, poetry-core, comes from PyPI);
- `tests/test_attest_pin.py` checks that both name the same commit and that the installed
  chutes-attest is that archive (or that commit, when installed from git);
- `make attest-archive` (CI runs it; it needs the network) downloads the archive and checks its
  sha256, the commit id `git archive` wrote into it (`git get-tar-commit-id`) and its files
  against a clone of the commit. With the archive at hand, the first two checks need no network.

`collateral.py` is this package's wrapper around chutes-attest's verifier: the fetch and freshness
steps of `verify_tdx_quote_bytes`, then its own check that Intel's TCB signing certificate signed
the TCB Info and the QE Identity (so a refusal names the document and its signer), then
`verify_tdx_quote_with_collateral` over the collateral it judged, which repeats chutes-attest's own
signer check. `chutes_tdx_measure/vendor/owner_vm_firmware.py` calls chutes-attest's
`derive_cfv_sha384` and raises its refusal as its own `GceFirmwareBundleError`. To move to another chutes-attest commit,
change the commit in `pyproject.toml`, run `make lock`, then `make test` and `make attest-archive`.

## Test

The tests use no network: Intel's collateral service and Google's bucket and registry are injected,
and Google's endorsements and the collateral's signer chains come from test PKIs.

```sh
pip install --require-hashes -r requirements-test.lock   # pytest, pinned with hashes
make test       # the vectors, verify-quote's rows, firmware admission and floor, the collateral
                # signer rule, capture, predict on a synthetic disk, the command line
make vectors    # spec/vectors against SHA256SUMS
make mutants    # every mutant in mutants/mutants.json must fail the tests
```

`spec/vectors/` holds the cases this tool is tested against: `measurements.json` (17 document cases,
17 match cases, 4 key proofs), `rtmr0_template.json`, `quote.json` and `reportdata.json`.
`reportdata.json` has the same cases as `spec/vectors/reportdata.json` in
[chutesai/chutes-vm-endpoint-gate](https://github.com/chutesai/chutes-vm-endpoint-gate), and the Chutes gateway's
checks are tested against the cases of `measurements.json`, `rtmr0_template.json` and
`reportdata.json`.

`make lock` regenerates `requirements.lock` (chutes-attest's archive at the commit `pyproject.toml`
names, and every dependency) and `requirements-test.lock` with uv (Python 3.12, no annotations).

## Platform predictor

`tdx-measure` builds and tests on its own, in a digest-pinned Rust image:

```sh
make -C platform-predictor test
make -C platform-predictor repro   # two builds, the same sha256
make -C platform-predictor build
```

[platform-predictor/BUILD.md](platform-predictor/BUILD.md) has the details.
