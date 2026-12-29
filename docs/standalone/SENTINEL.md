# Qualify a standalone Edge Sentinel image locally

Use a trusted Docker host with Compose v2, Bash and OpenSSL. Preload the
release-approved QA and standalone Sentinel images for the host architecture.
Set QA_FIXTURE_IMAGE and SENTINEL_FIXTURE_IMAGE to their immutable
`repository@sha256:…` references. Check their revisions against the intended
release before running. QA must ship the external browser plans and its browser
bundle (arm64 requires at least 0.6.6).

From the QA repository root, choose a private evidence directory and new run names.

```sh
umask 077
mkdir -p "$HOME/qa-qualification"
deploy/standalone/sentinel-fixture.sh "$HOME/qa-qualification/fixture" fixture
deploy/standalone/sentinel-fixture.sh "$HOME/qa-qualification/no-source" enforcement-unavailable
```

The helper starts two disposable containers sharing a loopback-only namespace.
No host ports, host data mounts, production credentials or remote image pulls
are needed. Sentinel listens at the exact shipped origin http://127.0.0.1:8203.
Its block switch is off. The QA service must become healthy. The helper invokes
the bundled CLI in the QA container with a clean environment. This exercises
the actual Sentinel app and QA browser runner. Service registration, login,
target approvals, UI dispatch and live effectiveness remain separate checks.
Use the service's existing approved target and profile for operator runs.

* Fixture mode requires Sentinel demo mode and the shipped health URL assertion.
  A successful external run is CORROBORATED (exit 8).
* Enforcement-unavailable is a **negative control**. Demo mode is off, the probe
  is enabled and CrowdSec is explicitly disconnected in the isolated namespace.
  The shipped plan reads only the documentation address 203.0.113.7. Expect
  HTTP 503, one verified assertion and one failed assertion (exit 1).
  A successful helper exit means the negative control worked. The QA run failed.
  Never enable the probe on a live installation for this check.

The separate read-only API smoke expects anonymous info to return 401 and
the temporary service identity to return 200 in dry-run mode. It checks CSP
and static bytes, recording missing workflow assets or runtime source support
as unavailable on older versions. Check api-smoke.json against the release
requirements. These checks do not change the frozen plan or its outcome.

The helper preserves the image identities, health, frozen plan, request log,
run ID, CLI report, evidence tar and verification output in each new directory.
It checks the plan digest in a fresh network-disabled verifier container and
requires rejection with a deliberately mismatched digest. The verifier uses the
same QA image. Without an independently published manifest digest this checks
internal consistency only. Preserve the original files privately. No execution
receipt, enforcement, ban or verified remediation follows from either check.

On exit the helper removes its own Compose project. If interrupted by a hard
kill, identify the printed qa-sentinel project ID and remove only that pair
before retrying with new evidence paths.
