# gha-token-broker

Exchanges a GitHub Actions OIDC JWT for a short-lived,
allowlist-scoped ServiceAccount token — workload identity for CI
without a static, expiring cluster-credential secret.

The validation and allowlist logic is lifted from a
production-proven internal implementation of the same exchange
pattern, with one deliberate change: the mint step returns a
TokenRequest-bound ServiceAccount token instead of a service API key.

## Why

Static CI secrets are long-lived, over-privileged, expiring
bookkeeping (the current e2e token dies Dec 18). A broker gives every
run a fresh credential that is:

* **short-lived** — TTL 600s..4h, minted at job start, never stored
* **allowlist-scoped** — only enumerated repositories map to only
  enumerated ServiceAccounts
* **revocable at the policy layer** — delete one allowlist entry and
  one SA, nothing else to rotate
* **auditable** — every mint and denial is logged with the GHA run id

## How it works

```
GHA job (id-token: write)
  ├─ GET $ACTIONS_ID_TOKEN_REQUEST_URL&audience=$OIDC_AUDIENCE   (JWT, audience-bound)
  └─ POST https://gha-broker.ci-workload-identity.svc/token
        Authorization: Bearer <jwt>
        {"ttl_seconds": 14400}
              │
              ▼
      1. verify JWT  — JWKS/RS256, iss=token.actions.githubusercontent.com,
                       aud=<WORKLOAD_AUDIENCE>, exp/iat required, 30s leeway
      2. allowlist   — match on immutable numeric repository_id +
                       repository_owner_id, optional job_workflow_ref
                       (workflow file) and allowed_ref (branch) pins
      3. TokenRequest — for the entry's ServiceAccount, TTL bounded,
                        optionally audience-bound (TOKEN_AUDIENCES)
              │
              ▼
      {"access_token": "...", "token_type": "Bearer", "expires_in": 14400}
```

The audience is requested at JWT mint time, so the client must know it;
it reaches CI as a GitHub repo secret (`OIDC_AUDIENCE`) and never
appears in any public workflow text or image.

### The fork boundary

Fork PRs get no repo secrets (GitHub guarantees this), so they cannot
request the right audience and never reach step 1 successfully. This is
the same boundary GitHub's secret-withholding gave the static
credential this broker replaces,
plus two defense-in-depth layers: the allowlist's immutable repo ids,
and the optional workflow-file/branch pins. Check jobs never mint
anything regardless — PR-triggered code gets no cluster credentials at
all (the ARC trust gradient).

## Security model

* **The broker's entire cluster authority** is one mint Role per
  workload — `create serviceaccounts/token` with `resourceNames`
  holding exactly that workload's SA
  (`config/templates/workloads.yaml`, rendered from the `workloads`
  list supplied by the deploying Application's values — this repo's
  chart is deployment-agnostic). Single-entry by construction, so
  onboarding is purely additive; it cannot mint for anything else,
  read anything, or write anything.
* **Workload SAs hold only what the job needs** — their rights are
  declared in the same `workloads` list (e.g. the inference-e2e SA
  gets LWE CRUD + secret read in klape-dev, exactly what the static
  token held), so the entire chain — mint authority, workload
  identity, workload rights — is one reviewed artifact.
* **Fail-closed everywhere**: missing/malformed config secret → 503
  with healthy pods (never CrashLoop, never authorize); partial
  allowlist entries are dropped, never partially honored; TTL is
  range-checked, not clamped.
* **The issuer is a compile-time constant** (`token.actions.githubusercontent.com`)
  — the trust anchor is not configuration.
* **No token material in logs or errors**; responses are
  `Cache-Control: no-store`.

## Provenance (the identity validator standard)

The component deciding what gets trusted must itself be the most
provenance-clean component in the fleet. This repo deliberately
rejects the deployment idiom of its prior art
(ConfigMap-as-source, runtime `pip install`, mutable `:latest`
base) — that pattern leaves the
running code mutable cluster state and the trust anchor at PyPI-at-boot.

Instead:

* source in git → **ARC CI builds the image** (`.github/workflows/build.yml`,
  publish only on main merges — PR code never gets registry credentials)
* **hash-pinned dependencies**: the one security-critical dependency
  — cryptography, with its cffi/pycparser chain — comes as a
  **Red Hat-signed RPM, version-pinned with the release left open**
  (RH ships security backports as release bumps, so errata flow in
  on rebuild); every other
  dependency is exact-pinned with sha256s in `requirements.txt`,
  and the build's pip verifies every downloaded byte against them.
  PyPI is the transport, not the trust anchor — a tampered or
  mismatched artifact fails the build (verified empirically).
  Nothing is version-resolved at build time, and no binaries live
  in git
* **the trust chain for the hashes themselves is auditable end to
  end**: humans pick versions (the `.in` files),
  `scripts/refresh-hashes.py` — ~60 lines of stdlib, readable in one
  sitting — transcribes the digests PyPI publishes for exactly those
  versions, and review spot-checks the diff against
  `pypi.org/project/<name>/<version>/#files`. No lockfile tool sits
  between the registry's published digests and the committed pins
* **ArgoCD deploys the digest** (the deploying Application's values
  pin `image.digest`; the chart refuses to render without one —
  bump deliberately per release)

Boundary note: the *check* job installs dev dependencies (pytest,
ruff) from PyPI, hash-verified against the same committed files —
that path gates merges but never produces the deployed artifact,
and check pods run untrusted PR code with no cluster credentials
regardless.

## Configuration (out-of-band secret — never in this public repo)

```sh
kubectl -n ci-workload-identity create secret generic gha-broker-config \
  --from-literal=WORKLOAD_AUDIENCE='<audience>' \
  --from-literal=WORKLOAD_ALLOWLIST='[
    {"repository_id":"<repo-id>","repository_owner_id":"<owner-id>",
     "job_workflow_ref":"kylape/inference-e2e/.github/workflows/e2e.yml",
     "allowed_ref":"refs/heads/main",
     "service_account":"gha-kylape-inference-e2e",
     "service_account_namespace":"klape-dev"}]' \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n ci-workload-identity rollout restart deployment/gha-broker
```

Get the numeric ids with `gh api repos/kylape/inference-e2e --jq '{id, owner: .owner.id}'`.
Both pins are optional (omit to allow any workflow file / any ref).
Optional `TOKEN_AUDIENCES` (comma-separated) binds minted tokens to
explicit API audiences instead of the API server default.

Config is env-baked at pod start: after changing the secret, run the
rollout restart. A missing secret degrades the endpoint to 503 while
pods stay healthy.

## TLS

ClusterIP only — consumers are ARC runner pods in-cluster. The Service
carries the `service.beta.kubernetes.io/serving-cert-secret-name`
annotation; gunicorn terminates TLS with the issued cert.

Clients verify against the cluster's service-signing CA, which the
service-ca operator publishes as the `openshift-service-ca.crt`
ConfigMap in every namespace and keeps current across rotations
(~26 months). The CI platform's job-pod hook mounts that ConfigMap
read-only into every check job pod at
`/etc/openshift-service-ca/service-ca.crt` — the well-known path the
`gha-token` client reads. No CA copy lives in this repo, and CA
rotation propagates without a PR or rebuild (the operator updates the
ConfigMap; the next job mounts the refreshed bundle).

## Repo layout

* `app/` — the broker: `main.py` (routes), `oidc.py` (JWT
  verification), `allowlist.py` (fail-closed matching), `k8s.py`
  (TokenRequest)
* `tests/` — 62 tests: full status-path coverage, allowlist edge
  cases, alg-confusion, audit hygiene
* `requirements.in` / `requirements.txt` — the runtime lock: plain
  human-chosen pins, and the transcribed sha256s the build verifies
  against (`scripts/refresh-hashes.py` generates the latter from the
  former); cryptography is not here — it comes from the Red Hat RPM
  in the Dockerfile
* `requirements-dev.in` / `requirements-dev.txt` — the dev/check
  lock (pytest, ruff, and the cryptography version matching the RPM
  for test parity), same treatment
* `scripts/refresh-hashes.py` — the hash transcriber: ~60 lines of
  stdlib, the only thing that records trust anchors
* `config/` — helm chart, deployment-agnostic: broker
  namespace/Deployment/Service/SA defaults, plus the per-workload
  wiring templates (workload SA + rights + single-entry mint Role)
  rendered from the values the **deploying Application** supplies
  (image digest, rights presets, workloads list — environment
  policy lives in the deployment repo, not here)
* `.github/workflows/build.yml` — check (ruff + pytest) on PRs,
  buildah publish on main

## Development

Python 3.12 (the version the artifact runs):

```sh
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest
.venv/bin/python -m ruff check app/ tests/ scripts/
.venv/bin/python -m ruff format --check app/ tests/ scripts/
```

### Updating dependencies

Edit the `.in` file (versions are chosen by humans), then:

```sh
python3 scripts/refresh-hashes.py requirements.in requirements.txt
python3 scripts/refresh-hashes.py requirements-dev.in requirements-dev.txt
git add requirements*.in requirements*.txt   # one unit — never commit one without the other
```

A new transitive dependency fails the install loudly until a human
pins it — pip's `--require-hashes` refuses unlisted packages — so
the closure can never silently grow. Review ritual: spot-check the
changed packages' hashes against
`pypi.org/project/<name>/<version>/#files` before merging.

Rebasing the cryptography RPM to a new upstream version is a
three-place change, deliberately: the version in the Dockerfile, the
pin in `requirements-dev.in` (so dev/check test the same upstream
version the artifact runs), and re-running the transcriber. Security
backports within the pinned version need nothing — the release is
left open and the next rebuild picks them up.

## Onboarding another repo

Two deliberate acts in two places — the two-key design:

1. **RBAC** (what's possible): one `workloads` entry in the
   deploying Application's values (the deployment repo) —
   serviceAccount, namespace, and rights (a named preset from
   `rightsPresets`, inline rules for a one-off, or empty for
   identity-only) — plus
   the matching allowlist entry in the out-of-band
   `gha-broker-config` secret. A mismatch between the two fails
   closed at mint time.
2. **Consumer** (how it's used): `permissions: id-token: write` on
   the job, the audience via repo secret, mint once at job start
   via the `gha-token` client

## Rollback

The broker is additive — delete the ArgoCD Application and the
namespace wiring; consumers fall back to whatever credential they used
before (the static credential keeps working until the moment it is
deleted).

## Prior art and credit

The exchange design, the allowlist semantics (immutable numeric ids,
workflow/ref pins, fail-closed), the 503 degradation pattern, and the
resourceNames-pinned mint Role are all lifted from a
production-proven internal implementation of this pattern by our
infra team, with thanks. This repo hardens its deployment story
(git → CI → digest → ArgoCD) and retargets the mint from service API
keys to ServiceAccount tokens.
