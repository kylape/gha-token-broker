"""Allowlist parsing and matching — the fail-closed core."""

from __future__ import annotations

import json

from app.allowlist import build_allowlist, match_entry, normalize_entry


def make_entry(**over):
    entry = {
        "repository_id": "111",
        "repository_owner_id": "222",
        "service_account": "sa-one",
        "service_account_namespace": "ns-one",
    }
    entry.update(over)
    return entry


def dump(entry):
    return json.dumps(entry)


def allow(*entries, extra=""):
    return build_allowlist("[" + ",".join(dump(e) for e in entries) + extra + "]")


class TestNormalize:
    def test_valid_minimal(self):
        e = normalize_entry(make_entry())
        assert e is not None
        assert e.service_account == "sa-one"
        assert e.job_workflow_ref == ""
        assert e.allowed_ref == ""

    def test_pins_optional(self):
        e = normalize_entry(
            make_entry(
                job_workflow_ref="o/r/.github/workflows/w.yml", allowed_ref="refs/heads/main"
            )
        )
        assert e.job_workflow_ref == "o/r/.github/workflows/w.yml"
        assert e.allowed_ref == "refs/heads/main"

    def test_partial_entry_never_authorizes(self):
        assert normalize_entry({"repository_id": "1"}) is None
        assert normalize_entry({"repository_id": "1", "repository_owner_id": "2"}) is None
        assert normalize_entry(make_entry(service_account="")) is None
        assert normalize_entry(make_entry(service_account_namespace="")) is None

    def test_ids_must_be_numeric(self):
        assert normalize_entry(make_entry(repository_id="kylape/inference-e2e")) is None
        assert normalize_entry(make_entry(repository_owner_id="kylape")) is None

    def test_sa_and_namespace_must_be_dns(self):
        # path tricks in the SA name must not survive
        assert normalize_entry(make_entry(service_account="sa/../../system")) is None
        assert normalize_entry(make_entry(service_account="System SA")) is None
        assert normalize_entry(make_entry(service_account_namespace="ns/one")) is None


class TestBuild:
    def test_empty(self):
        assert build_allowlist("") == []
        assert build_allowlist(None) == []

    def test_malformed_json(self):
        assert build_allowlist("{not json") == []

    def test_non_list_non_dict(self):
        assert build_allowlist('"just a string"') == []
        assert build_allowlist("42") == []

    def test_bare_object_accepted(self):
        raw = (
            '{"repository_id":"1","repository_owner_id":"2",'
            '"service_account":"sa","service_account_namespace":"ns"}'
        )
        assert len(build_allowlist(raw)) == 1

    def test_partial_entries_dropped_others_kept(self):
        entries = allow(make_entry(), extra=', {"repository_id": "9"}')
        assert len(entries) == 1
        assert entries[0].repository_id == "111"

    def test_non_dict_elements_skipped(self):
        assert len(allow(make_entry(), extra=', "junk", 7, null')) == 1


class TestMatch:
    def test_id_match(self):
        entries = allow(make_entry())
        e = match_entry(entries, {"repository_id": 111, "repository_owner_id": 222})
        assert e is not None  # claims may carry ints; entries are strings

    def test_wrong_repo_id_no_match(self):
        entries = allow(make_entry())
        assert match_entry(entries, {"repository_id": "999", "repository_owner_id": "222"}) is None

    def test_wrong_owner_id_no_match(self):
        # repo transferred to a new owner: the immutable owner id changes
        entries = allow(make_entry())
        assert match_entry(entries, {"repository_id": "111", "repository_owner_id": "999"}) is None

    def test_workflow_ref_pin_enforced(self):
        entries = allow(make_entry(job_workflow_ref="o/r/.github/workflows/w.yml"))
        claims = {"repository_id": "111", "repository_owner_id": "222"}
        assert (
            match_entry(entries, claims | {"job_workflow_ref": "o/r/other.yml@refs/heads/main"})
            is None
        )
        assert (
            match_entry(
                entries,
                claims | {"job_workflow_ref": "o/r/.github/workflows/w.yml@refs/heads/main"},
            )
            is not None
        )

    def test_allowed_ref_pin_enforced(self):
        entries = allow(make_entry(allowed_ref="refs/heads/main"))
        claims = {"repository_id": "111", "repository_owner_id": "222"}
        assert (
            match_entry(entries, claims | {"job_workflow_ref": "o/r/w.yml@refs/heads/evil"}) is None
        )
        assert (
            match_entry(entries, claims | {"job_workflow_ref": "o/r/w.yml@refs/heads/main"})
            is not None
        )

    def test_first_match_wins(self):
        entries = allow(make_entry(service_account="first"), make_entry(service_account="second"))
        e = match_entry(entries, {"repository_id": "111", "repository_owner_id": "222"})
        assert e.service_account == "first"

    def test_missing_claims_no_match(self):
        assert match_entry(allow(make_entry()), {}) is None
