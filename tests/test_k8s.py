"""TokenRequest minting — HTTP plumbing against a mocked kube API."""

from __future__ import annotations

import datetime

import pytest

import app.k8s as k8s
from app.k8s import MintError, TokenMinter

NOW = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.UTC)


def _ts(seconds_from_now: int) -> str:
    return (NOW + datetime.timedelta(seconds=seconds_from_now)).isoformat().replace("+00:00", "Z")


class FakeResponse:
    def __init__(self, status_code=201, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


@pytest.fixture
def minter(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("broker-own-token")
    return TokenMinter(
        api_host="apiserver.example",
        api_port="443",
        token_path=str(token_file),
        ca_path="/dev/null",
        timeout=1,
    )


@pytest.fixture
def freeze_now(monkeypatch):
    class FakeDateTime(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW if tz is None else NOW.astimezone(tz)

    monkeypatch.setattr(k8s.datetime, "datetime", FakeDateTime)


class TestMint:
    def test_success(self, minter, monkeypatch, freeze_now):
        captured = {}

        def fake_post(url, **kw):
            captured["url"] = url
            captured["json"] = kw["json"]
            captured["headers"] = kw["headers"]
            return FakeResponse(
                payload={"status": {"token": "minted-sa-token", "expirationTimestamp": _ts(14400)}}
            )

        monkeypatch.setattr(k8s.requests, "post", fake_post)
        token, expires_in = minter.mint("sa-one", "ns-one", 14400)
        assert token == "minted-sa-token"
        assert expires_in == 14400
        assert captured["url"].endswith("/api/v1/namespaces/ns-one/serviceaccounts/sa-one/token")
        assert captured["headers"]["Authorization"] == "Bearer broker-own-token"
        spec = captured["json"]["spec"]
        assert spec["expirationSeconds"] == 14400
        assert "audiences" not in spec  # default audiences when unset

    def test_explicit_audiences_passed(self, minter, monkeypatch):
        captured = {}

        def fake_post(url, **kw):
            captured["json"] = kw["json"]
            return FakeResponse(payload={"status": {"token": "t", "expirationTimestamp": _ts(600)}})

        monkeypatch.setattr(k8s.requests, "post", fake_post)
        minter.mint("sa-one", "ns-one", 600, audiences=["https://kubernetes.default.svc"])
        assert captured["json"]["spec"]["audiences"] == ["https://kubernetes.default.svc"]

    def test_rbac_denial_raises_mint_error(self, minter, monkeypatch):
        monkeypatch.setattr(k8s.requests, "post", lambda url, **kw: FakeResponse(status_code=403))
        with pytest.raises(MintError):
            minter.mint("sa-one", "ns-one", 600)

    def test_network_failure_raises_mint_error(self, minter, monkeypatch):
        import requests

        def boom(*a, **kw):
            raise requests.ConnectionError("api down")

        monkeypatch.setattr(k8s.requests, "post", boom)
        with pytest.raises(MintError):
            minter.mint("sa-one", "ns-one", 600)

    def test_malformed_response_raises(self, minter, monkeypatch):
        monkeypatch.setattr(
            k8s.requests, "post", lambda url, **kw: FakeResponse(payload={"status": {}})
        )
        with pytest.raises(MintError):
            minter.mint("sa-one", "ns-one", 600)

    def test_no_token_string_raises(self, minter, monkeypatch):
        payload = {"status": {"token": "", "expirationTimestamp": _ts(600)}}
        monkeypatch.setattr(k8s.requests, "post", lambda url, **kw: FakeResponse(payload=payload))
        with pytest.raises(MintError):
            minter.mint("sa-one", "ns-one", 600)


class TestSecondsUntil:
    def test_parses_rfc3339_z(self, freeze_now):
        assert k8s._seconds_until(_ts(900), 0) == 900

    def test_garbage_falls_back(self, freeze_now):
        assert k8s._seconds_until("not-a-timestamp", 1234) == 1234

    def test_empty_falls_back(self, freeze_now):
        assert k8s._seconds_until("", 42) == 42

    def test_past_clamps_to_zero(self, freeze_now):
        assert k8s._seconds_until(_ts(-500), 42) == 0
