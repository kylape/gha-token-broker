"""End-to-end route behavior: every status path, headers, audit hygiene."""

from __future__ import annotations

import logging
import time

from app.main import create_app
from app.oidc import InvalidToken, OidcUnavailable
from tests.conftest import ALLOWLIST_JSON, AUDIENCE

BASE_CLAIMS = {
    "iss": "https://token.actions.githubusercontent.com",
    "aud": AUDIENCE,
    "iat": 0,
    "exp": 0,
    "repository": "kylape/inference-e2e",
    "repository_id": "111",
    "repository_owner_id": "222",
    "job_workflow_ref": "kylape/inference-e2e/.github/workflows/e2e.yml@refs/heads/main",
    "run_id": "424242",
    "event_name": "workflow_dispatch",
}


class FakeVerifier:
    """Returns canned claims for the 'valid' token; raises for 'bad'/'down'."""

    def __init__(self, claims_overrides=None):
        self._overrides = claims_overrides or {}

    def verify(self, raw, audience):
        if raw == "bad":
            raise InvalidToken("nope")
        if raw == "down":
            raise OidcUnavailable("jwks unreachable")
        if raw == "valid":
            claims = dict(BASE_CLAIMS, iat=int(time.time()), exp=int(time.time()) + 300)
            claims.update(self._overrides)
            if claims["aud"] != audience:
                raise InvalidToken("audience mismatch")
            return claims
        raise InvalidToken("nope")


class FakeMinter:
    def __init__(self):
        self.calls = []

    def mint(self, sa, ns, ttl, audiences=None):
        self.calls.append((sa, ns, ttl, audiences))
        return "MINTED-SA-TOKEN-VALUE", ttl


def make_client(
    claims_overrides=None, minter=None, audience=AUDIENCE, allowlist_raw=ALLOWLIST_JSON
):
    minter = minter or FakeMinter()
    app = create_app(
        audience=audience,
        allowlist_raw=allowlist_raw,
        verifier=FakeVerifier(claims_overrides),
        minter=minter,
    )
    app.testing = True
    return app.test_client(), minter


def test_unconfigured_audience_returns_503():
    app = create_app(audience="", allowlist_raw=ALLOWLIST_JSON)
    app.testing = True
    resp = app.test_client().post("/token", json={"ttl_seconds": 600})
    assert resp.status_code == 503
    assert resp.json["error"] == "temporarily_unavailable"
    # JSON, never an HTML error page
    assert resp.content_type.startswith("application/json")


def test_unconfigured_allowlist_returns_503():
    app = create_app(audience=AUDIENCE, allowlist_raw="")
    app.testing = True
    assert app.test_client().post("/token", json={"ttl_seconds": 600}).status_code == 503


class TestAuth:
    def test_missing_bearer(self):
        client, _ = make_client()
        resp = client.post("/token", json={"ttl_seconds": 600})
        assert resp.status_code == 401
        assert resp.json["error"] == "invalid_token"

    def test_empty_bearer(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer "}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 401

    def test_bad_token(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer bad"}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 401

    def test_oidc_provider_down_is_503(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer down"}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 503
        assert resp.json["error"] == "temporarily_unavailable"

    def test_wrong_broker_audience_is_401(self):
        # A token minted for some other audience fails verification here.
        client, _ = make_client(audience="some-other-broker")
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 401


class TestAuthorization:
    def test_unlisted_repo_forbidden(self):
        client, minter = make_client(claims_overrides={"repository_id": "999"})
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 403
        assert resp.json["error"] == "unauthorized_workload"
        assert minter.calls == []

    def test_workflow_ref_pin_enforced(self):
        evil_workflow = "kylape/inference-e2e/.github/workflows/evil.yml@refs/heads/main"
        client, _ = make_client(claims_overrides={"job_workflow_ref": evil_workflow})
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 403

    def test_branch_pin_enforced(self):
        evil_branch = "kylape/inference-e2e/.github/workflows/e2e.yml@refs/heads/evil"
        client, _ = make_client(claims_overrides={"job_workflow_ref": evil_branch})
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 403


class TestTtl:
    def test_missing_ttl(self):
        client, _ = make_client()
        resp = client.post("/token", headers={"Authorization": "Bearer valid"}, json={})
        assert resp.status_code == 400
        assert resp.json["error"] == "invalid_request"

    def test_bool_ttl(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": True}
        )
        assert resp.status_code == 400

    def test_string_ttl(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": "600"}
        )
        assert resp.status_code == 400

    def test_below_floor(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 60}
        )
        assert resp.status_code == 400
        assert "ttl_seconds must be" in resp.json["error_description"]

    def test_above_ceiling(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 99999}
        )
        assert resp.status_code == 400

    def test_bad_body_json(self):
        client, _ = make_client()
        resp = client.post(
            "/token",
            headers={"Authorization": "Bearer valid", "Content-Type": "application/json"},
            data="{nope",
        )
        assert resp.status_code == 400


class TestSuccess:
    def test_happy_path(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 14400}
        )
        assert resp.status_code == 200
        body = resp.json
        assert body["access_token"] == "MINTED-SA-TOKEN-VALUE"
        assert body["token_type"] == "Bearer"
        assert body["expires_in"] == 14400
        assert set(body) == {"access_token", "token_type", "expires_in"}

    def test_no_store_headers(self):
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
        )
        assert resp.headers["Cache-Control"] == "no-store"
        assert resp.headers["Pragma"] == "no-cache"

    def test_error_responses_also_no_store(self):
        client, _ = make_client()
        resp = client.post("/token", json={})
        assert resp.headers["Cache-Control"] == "no-store"

    def test_minted_sa_comes_from_allowlist_entry(self):
        client, minter = make_client()
        client.post("/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600})
        assert minter.calls == [("gha-kylape-inference-e2e", "klape-dev", 600, None)]

    def test_token_audiences_forwarded(self):
        client, minter = make_client()
        app = create_app(
            audience=AUDIENCE,
            allowlist_raw=ALLOWLIST_JSON,
            verifier=FakeVerifier(),
            minter=minter,
            token_audiences=["https://kubernetes.default.svc"],
        )
        app.testing = True
        app.test_client().post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
        )
        assert minter.calls[0][3] == ["https://kubernetes.default.svc"]


class TestAuditLog:
    def test_mint_line_correlates_run_without_token_material(self, caplog):
        client, _ = make_client()
        with caplog.at_level(logging.INFO, logger="gha-token-broker"):
            client.post(
                "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
            )
        assert "MINTED" in caplog.text
        assert "gha-kylape-inference-e2e" in caplog.text
        assert "424242" in caplog.text
        assert "MINTED-SA-TOKEN-VALUE" not in caplog.text
        assert "Bearer valid" not in caplog.text

    def test_denial_is_audited(self, caplog):
        client, _ = make_client(claims_overrides={"repository_id": "999"})
        with caplog.at_level(logging.INFO, logger="gha-token-broker"):
            resp = client.post(
                "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
            )
        assert resp.status_code == 403
        assert "DENIED" in caplog.text


def test_healthz():
    client, _ = make_client()
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.text == "ok"


class TestErrorContract:
    def test_unknown_route_is_json_not_html(self):
        client, _ = make_client()
        resp = client.get("/nope")
        assert resp.status_code == 404
        assert resp.json["error"] == "not_found"
        assert resp.content_type.startswith("application/json")

    def test_unhandled_exception_is_json_not_html(self):
        # Found live in Phase 5: a malformed JWT escaped the verifier
        # as an unhandled exception and Flask answered with an HTML
        # 500 page, violating the error contract. Whatever escapes
        # now must render as JSON.
        class ExplodingVerifier:
            def verify(self, raw, audience):
                raise RuntimeError("boom")

        app = create_app(
            audience=AUDIENCE,
            allowlist_raw=ALLOWLIST_JSON,
            verifier=ExplodingVerifier(),
            minter=FakeMinter(),
        )
        app.testing = False
        app.config["PROPAGATE_EXCEPTIONS"] = False
        resp = app.test_client().post(
            "/token", headers={"Authorization": "Bearer valid"}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 500
        assert resp.json["error"] == "internal_error"
        assert resp.content_type.startswith("application/json")

    def test_bad_bearer_is_401_not_500(self):
        # The exact live probe that found the bug: a non-JWT bearer
        # must be a JSON 401, never an HTML 500.
        client, _ = make_client()
        resp = client.post(
            "/token", headers={"Authorization": "Bearer not-a-jwt"}, json={"ttl_seconds": 600}
        )
        assert resp.status_code == 401
        assert resp.json["error"] == "invalid_token"
