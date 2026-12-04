"""Allowlist for the workload exchange.

Lifted from a production-proven internal implementation of the
workload-exchange pattern, adapted for cluster-credential minting:
entries key an authorized GitHub repository to the ServiceAccount
the broker may mint for.

Design invariants (all inherited from the proven prior art):

* Entries are keyed on IMMUTABLE numeric ``repository_id`` and
  ``repository_owner_id`` — renames and transfers cannot silently
  re-authorize a workload.
* ``job_workflow_ref`` (path before ``@``) optionally pins the exact
  workflow file; ``allowed_ref`` optionally pins the exact ref suffix.
  Empty string means "not enforced" for that pin.
* Fail-closed: an entry missing any required field is dropped, never
  partially honored. A missing or malformed allowlist yields an empty
  list and the endpoint reports "not configured" (503) rather than
  authorizing anything.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

# 253-char DNS subdomain (namespaces); 63-char DNS label (service accounts).
_DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
_DNS_SUBDOMAIN = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")


class AllowlistError(ValueError):
    """Raised by normalize_entry for structurally invalid entries."""


@dataclass(frozen=True)
class Entry:
    """One authorized workload: a GitHub repo pinned to one ServiceAccount."""

    repository_id: str
    repository_owner_id: str
    service_account: str
    service_account_namespace: str
    # Optional pins; "" = not enforced.
    job_workflow_ref: str = ""
    allowed_ref: str = ""


def _es(value: object) -> str:
    return str(value).strip() if value is not None else ""


def normalize_entry(data: dict) -> Entry | None:
    """Normalize one allowlist entry.

    Returns None when a required field is missing or malformed — a
    partial entry must never silently authorize.
    """
    repo_id = _es(data.get("repository_id"))
    owner_id = _es(data.get("repository_owner_id"))
    sa = _es(data.get("service_account"))
    sa_ns = _es(data.get("service_account_namespace"))
    if not (repo_id and owner_id and sa and sa_ns):
        return None
    if len(repo_id) > 20 or not repo_id.isdigit():
        return None
    if len(owner_id) > 20 or not owner_id.isdigit():
        return None
    if len(sa) > 63 or not _DNS_LABEL.match(sa):
        return None
    if len(sa_ns) > 253 or not _DNS_SUBDOMAIN.match(sa_ns):
        return None
    return Entry(
        repository_id=repo_id,
        repository_owner_id=owner_id,
        service_account=sa,
        service_account_namespace=sa_ns,
        job_workflow_ref=_es(data.get("job_workflow_ref")),
        allowed_ref=_es(data.get("allowed_ref")),
    )


def build_allowlist(raw: str) -> list[Entry]:
    """Parse the WORKLOAD_ALLOWLIST secret (JSON array, or one bare object).

    Anything unparsable or partially malformed yields an empty or
    reduced list — never a broader one.
    """
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    return [
        entry
        for entry in (normalize_entry(item) for item in data if isinstance(item, dict))
        if entry is not None
    ]


def match_entry(entries: list[Entry], claims: dict) -> Entry | None:
    """Find the first entry matching the verified JWT claims.

    Matches on the immutable numeric ids; an entry's optional
    job_workflow_ref / allowed_ref pins must also hold. None means
    "not authorized" — the caller must refuse.
    """

    def _s(value: object) -> str:
        return str(value) if value is not None else ""

    repo_id = _s(claims.get("repository_id"))
    owner_id = _s(claims.get("repository_owner_id"))
    jwref = _s(claims.get("job_workflow_ref"))
    jwref_path = jwref.split("@", 1)[0]
    jwref_suffix = jwref.split("@", 1)[1] if "@" in jwref else ""
    for entry in entries:
        if repo_id != entry.repository_id or owner_id != entry.repository_owner_id:
            continue
        if entry.job_workflow_ref and jwref_path != entry.job_workflow_ref:
            continue
        if entry.allowed_ref and jwref_suffix != entry.allowed_ref:
            continue
        return entry
    return None
