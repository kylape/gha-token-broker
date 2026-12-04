"""Shared fixtures: an RSA key, a JWT signer, baseline claims, fakes."""

from __future__ import annotations

import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://token.actions.githubusercontent.com"
AUDIENCE = "test-broker-audience"

ALLOWLIST_JSON = """[
  {
    "repository_id": "111",
    "repository_owner_id": "222",
    "service_account": "gha-kylape-inference-e2e",
    "service_account_namespace": "klape-dev",
    "job_workflow_ref": "kylape/inference-e2e/.github/workflows/e2e.yml",
    "allowed_ref": "refs/heads/main"
  },
  {
    "repository_id": "333",
    "repository_owner_id": "444",
    "service_account": "gha-kylape-gha-token-broker",
    "service_account_namespace": "klape-dev"
  }
]"""


@pytest.fixture(scope="session")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def sign_token(rsa_key):
    """Sign arbitrary claims with the test RSA key (RS256)."""

    def _sign(claims: dict, algorithm: str = "RS256", kid: str | None = "test-key-1") -> str:
        headers = {"kid": kid} if kid else {}
        return jwt.encode(claims, rsa_key, algorithm=algorithm, headers=headers)

    return _sign


@pytest.fixture
def claims():
    """Baseline verified-token claims matching ALLOWLIST_JSON entry 0."""

    def _claims(**overrides) -> dict:
        now = int(time.time())
        base = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "repository": "kylape/inference-e2e",
            "repository_id": "111",
            "repository_owner_id": "222",
            "job_workflow_ref": "kylape/inference-e2e/.github/workflows/e2e.yml@refs/heads/main",
            "run_id": "424242",
            "event_name": "workflow_dispatch",
        }
        base.update(overrides)
        return base

    return _claims
