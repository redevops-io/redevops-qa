# redevops-qa

QA runner that executes versioned test specifications against a target, checks
immutable assertions deterministically, and keeps reproducible evidence.

**Scope first, from the opening screen (audit item P0-4):** `demo` and the bundled plans **run only against the bundled fixture app** (`packages/qa-fixture-app`). `run` also accepts exactly **one kind of external target**
(P2-1, [docs/P2_1_EXTERNAL_TARGET_DESIGN.md](docs/P2_1_EXTERNAL_TARGET_DESIGN.md)): an Edge Sentinel started in its own read-only fixture mode (`EDGE_SENTINEL_DEMO=1`) on `http://127.0.0.1:<port>`, tested by the
Playwright lane through the egress gateway. The runner refuses it unless the target's `/health` reports `demo.enabled=true`; it accepts no credential reference, no write, no other host and no other application. Such a run's
level is capped at CORROBORATED (exit status 8) because nothing independent backs its assertions; it is never VERIFIED. Do not describe this as general-purpose QA support.
Since 0.6.5 the same kind of target has a second journey, for checking that a fix at the edge took effect: an Edge Sentinel that is **not** in fixture mode and has switched on its own read-only
enforcement page (`SENTINEL_ENFORCEMENT_PROBE=1`; `/health` reports `enforcement_probe.enabled=true`). The plan with id `edge-sentinel-enforcement-readonly` may open `GET /enforcement/<documentation address>`
of that loopback origin and nothing else (`ENFORCEMENT_PLAN_OUT_OF_SCOPE` otherwise); it writes nothing, takes no credential and has the same CORROBORATED ceiling.
Supported platforms: CPython 3.12 on Linux x86_64 (the fixture-app CI also runs 3.11) and, since 0.6.6, on Linux arm64 — each with its own bundle, wheel lock and browser pin, and the
same lanes run natively in CI (`.github/workflows/arm64.yml`). Emulation (an amd64 image on an arm64 host) is not a supported way to run a lane. macOS and Windows are not claimed,
the real-device Android lane has run only by hand on one emulator, and there is no iOS evidence.

**Status: pre-release.** The one release is `v0.6.2` (the standalone container image, see below); no package is published to PyPI, and the bundle and the checkout are built from source. It is built
against pinned *releases* of its dependencies, [`runtime-contracts`](https://github.com/redevops-io/runtime-contracts) (`v0.3.15` and `v0.3.16`) and
[`agent-harness`](https://github.com/redevops-io/agent-harness) (`v0.2.0`), recorded with their digests in [pins.toml](pins.toml); it does not vendor them.

**Licence:** source-available, not open source: AGPL-3.0-or-later as modified by the Commons Clause, the same terms as the other ReDevOps runtime
packages. See [LICENSE.md](LICENSE.md).

## What runs in CI today
The push and pull-request workflow runs the offline test suites, the `qa/v1` conformance suite against both pinned contract states, and jobs that exercise a real
engine: Playwright with Chromium, Selenium with Chrome, Robot Framework, and the Appium server with the UiAutomator2 driver (no device). The `redevops-qa` command
is run end to end with real Chromium and Robot Framework together (`runner-e2e`), and the public demo (`demo` jobs) runs it three times from the installed bundle against the
fixture app: with no defect (verified), with a seeded discount defect (the Robot lane fails) and with a seeded settings defect (the Playwright lane fails); each evidence bundle is
kept as a workflow artifact and re-verified in a second job. The real-device Android lane is a separate manual workflow, because hosted runners have no emulator: it passed locally on
one Android 17 emulator and has never run in CI. There is no iOS evidence; the iOS adapter reports `UNAVAILABLE`. An engine's own PASS is a framework result, not an independent
verdict. Details per package are in the READMEs below; vulnerability reporting is in [SECURITY.md](SECURITY.md).

## Install and run

From a pinned bundle (CPython 3.12 on Linux x86_64 or Linux arm64, one bundle per platform; nothing is published, so you build it from a checkout or take the archive of a workflow run): the steps, the checks the install makes
and what it does not check are in [bundle/README.md](bundle/README.md); `python tools/build_bundle.py build --out DIR` builds it (`--platform linux-arm64` for the arm64 bundle). The installer profile `local-python-qa`
([docs/QA_INSTALL_PROFILES.md](docs/QA_INSTALL_PROFILES.md)) lists the same steps as data and is run by CI. A real run, with its output, is in [docs/QA_DEMO.md](docs/QA_DEMO.md).
Chromium is downloaded by the bundle's separate browser step and checked against `bundle/browser.lock.json`: the sha256 of the three archives before they are unpacked, then every file and mode of the unpacked tree (in a bundle installation `doctor` and `run` repeat the tree check; a source checkout has no pin and no check); the operating system libraries and the availability of the download host are outside that check. macOS and Windows are not claimed.

## Standalone container (single host or Kubernetes)

An image of the command and its small authenticated HTTP service, with a Compose file and Kustomize manifests, is described in [docs/standalone/README.md](docs/standalone/README.md): what runs in it
(the Playwright Chromium and Robot Framework lanes on linux/amd64 and, from 0.6.6, on linux/arm64; up to 0.6.5 the arm64 image carried the evidence commands only), how to install it, authenticate, keep and back up results, and what it does not do.
The image is built by `.github/workflows/oci-release.yml` from a release tag. `v0.6.2` is published as `ghcr.io/redevops-io/redevops-qa:0.6.2` (index digest `sha256:fa99c66bd94e64a871200eb36f4c242fa839bddca4c626f701e8df036d620065`, built from commit `d86219f5c3053ecb1659ea80975132922bc08ebc`); its signature, attestation and install check are recorded in the documentation.

## Developer checkout (from a fresh clone, three commands)

A source checkout needs the two pinned upstreams fetched into `.pinned/` at their exact pinned commits before `pytest` can even collect
(`agent_harness` and `runtime_contracts` are imported from those paths, never installed; nothing else about them is hard-coded anywhere
but [pins.toml](pins.toml)). `tools/fetch_pins.py` does the fetch and the verification CI does — HEAD at the pinned commit, clean tree,
distribution and vector digests — over plain HTTPS with no token. Requires a CPython 3.12 on `PATH` (macOS and Windows are not claimed;
on a machine where 3.12 is not the default `python3`, point the first command at it):

<!-- bundle-commands: dev-checkout -->
```bash
python3.12 -m venv .venv && .venv/bin/python -m pip install -q "pytest>=8,<10" "pyyaml>=6,<7" "jsonschema==4.26.0"
.venv/bin/python tools/fetch_pins.py
.venv/bin/python -m pytest -q
```
A CI job (`dev-checkout` in `tests.yml`) runs exactly these three lines, extracted from this README by `tools/readme_block.py` — if the
README lies, CI says so. `.venv/` and `.pinned/` are gitignored; `git status` stays clean, as other CI jobs insist.

## Layout
Packages (under `packages/`): `qa-runner`, `qa-playwright`, `qa-evidence`, `qa-bridge`, `qa-egress`, `qa-adapter-kit`, `qa-selenium`, `qa-robot`, `qa-appium`, `qa-checks`, `qa-fixture-app`, `qa-service`, `qa-runtime-gate`.
Also in the repository: the pinned bundle (`bundle/`, `tools/build_bundle.py`), the tools of the CI checks (`tools/`), the licence matrix (`third_party/`), and examples that ship with the runner
(`packages/qa-runner/examples`), and the standalone container image with its Compose and Kubernetes (Kustomize) files (`deploy/standalone/`, described in [docs/standalone](docs/standalone/README.md)).
**Not in this repository:** `qa-api` and `qa-ui` as separate packages (the HTTP API and the browser interface are part of `qa-service`), a Helm chart, standalone examples and benchmarks; earlier text
named them, and none of them exists.

Configuration of the pinned upstream versions: [pins.toml](pins.toml). The contracts bridge is in
[packages/qa-bridge](packages/qa-bridge/README.md).
The browser adapter is in [packages/qa-playwright](packages/qa-playwright/README.md).
The egress gateway and the browser launch configuration are in [packages/qa-egress](packages/qa-egress/README.md).
The licence matrix for optional adapter frameworks is in [third_party](third_party/README.md).
The shared adapter protocol, models and supervisor are in [packages/qa-adapter-kit](packages/qa-adapter-kit/README.md).
The Selenium adapters are in [packages/qa-selenium](packages/qa-selenium/README.md).
The Robot Framework adapter is in [packages/qa-robot](packages/qa-robot/README.md).
The Appium adapters are in [packages/qa-appium](packages/qa-appium/README.md).
The portable evidence bundle (layout, run-report schema, offline verifier, reader) is in [packages/qa-evidence](packages/qa-evidence/README.md).
The authenticated HTTP service and browser interface around the command (named local users, targets, profiles, estimates, runs with approval and progress events, evidence and independent verification; the external target of P2-1 is registered and estimated but not run yet) is in [packages/qa-service](packages/qa-service/README.md).
The release gate for the runtime releases (a released Context Runtime installed by tag, commit and tree digest, driven through a downstream application with real model inference, an independent oracle, declared coverage and negative controls; it tests the runtime, not a web target) is in [packages/qa-runtime-gate](packages/qa-runtime-gate/README.md).
The deterministic fixture web app with seeded defects, the target of the end-to-end tests, is in [packages/qa-fixture-app](packages/qa-fixture-app/README.md).
The `redevops-qa` command (`doctor`, `freeze`, `run`, `verify`, `report`, `inspect`, `pack`, `demo`; Playwright Chromium and Robot Framework lanes) is in [packages/qa-runner](packages/qa-runner/README.md); its section "What verification does and does not prove" says what `verify` shows and what unkeyed hashes cannot, and its section "Egress matrix by engine" says what limits the network traffic of the browser lane and of the Robot lane, what the experiments measured, and what is not stopped.
The engine capability manifest (what each engine has been shown to do, with its evidence) is [qa-capabilities.json](qa-capabilities.json)
with its schema in [schemas](schemas/qa-capabilities.schema.json); the generated matrix is [docs/QA_CAPABILITIES.md](docs/QA_CAPABILITIES.md).
`python tools/check_capabilities.py` checks it (schema, pins, evidence, agreement with the adapters, freshness against `main`).
The install profiles (exact pins, prerequisites per host, smoke commands, evidence, uninstall, and which profile is verified by which CI job) are
[qa-install-profiles.json](qa-install-profiles.json), rendered in [docs/QA_INSTALL_PROFILES.md](docs/QA_INSTALL_PROFILES.md); the configuration
generator the installer page is built from is `tools/qa_install_config.py`, specified by `tests/vectors/install-config-vectors.json`.
