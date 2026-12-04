"""OIDC verification — real PyJWT validation against a static test key."""

from __future__ import annotations

import json
import time

import pytest

from app.oidc import GH_OIDC_ISSUER, GitHubOidcVerifier, InvalidToken, OidcUnavailable
from tests.conftest import AUDIENCE


class StaticKeyVerifier(GitHubOidcVerifier):
    """Skips JWKS lookup; everything else (alg/iss/aud/exp/iat) is the real path."""

    def __init__(self, key):
        super().__init__()
        self._key = key

    def _signing_key(self, raw_token):
        return self._key


@pytest.fixture
def verifier(rsa_key):
    # PyJWT verifies with the public key (JWKS carries public material
    # only); the signer holds the private key.
    return StaticKeyVerifier(rsa_key.public_key())


class TestVerify:
    def test_valid(self, verifier, sign_token, claims):
        raw = sign_token(claims())
        assert verifier.verify(raw, AUDIENCE)["repository_id"] == "111"

    def test_wrong_audience(self, verifier, sign_token, claims):
        raw = sign_token(claims(aud="some-other-audience"))
        with pytest.raises(InvalidToken):
            verifier.verify(raw, AUDIENCE)

    def test_wrong_issuer(self, verifier, sign_token, claims):
        raw = sign_token(claims(iss="https://evil.example.com"))
        with pytest.raises(InvalidToken):
            verifier.verify(raw, AUDIENCE)

    def test_expired(self, verifier, sign_token, claims):
        now = int(time.time())
        raw = sign_token(claims(exp=now - 3600, iat=now - 7200))
        with pytest.raises(InvalidToken):
            verifier.verify(raw, AUDIENCE)

    def test_leeway_tolerates_small_skew(self, verifier, sign_token, claims):
        now = int(time.time())
        raw = sign_token(claims(exp=now - 10))  # inside the 30s leeway
        assert verifier.verify(raw, AUDIENCE) is not None

    def test_missing_required_claim(self, verifier, sign_token, claims):
        c = claims()
        del c["iat"]
        with pytest.raises(InvalidToken):
            verifier.verify(sign_token(c), AUDIENCE)

    def test_nbf_in_future_rejected(self, verifier, sign_token, claims):
        now = int(time.time())
        raw = sign_token(claims(nbf=now + 600))
        with pytest.raises(InvalidToken):
            verifier.verify(raw, AUDIENCE)

    def test_alg_confusion_rejected(self, verifier, claims, rsa_key):
        # A hand-crafted JWT declaring alg=HS256, signed with the RSA
        # public key PEM as the HMAC secret (PyJWT itself refuses to
        # create such tokens, so build it by hand). The algorithms
        # allowlist is pinned to RS256 and must reject it.
        import base64
        import hashlib
        import hmac as hmac_mod

        from cryptography.hazmat.primitives import serialization

        def _b64(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        public_pem = rsa_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        header = _b64(b'{"alg":"HS256","typ":"JWT","kid":"test-key-1"}')
        c = claims()
        payload = _b64(json.dumps(c).encode())
        signing_input = f"{header}.{payload}".encode()
        signature = _b64(hmac_mod.new(public_pem, signing_input, hashlib.sha256).digest())
        raw = f"{header}.{payload}.{signature}"
        with pytest.raises(InvalidToken):
            verifier.verify(raw, AUDIENCE)


class TestDiscovery:
    def test_discovery_network_failure_is_503_class(self, monkeypatch):
        import requests

        def boom(*a, **kw):
            raise requests.ConnectionError("down")

        monkeypatch.setattr(requests, "get", boom)
        with pytest.raises(OidcUnavailable):
            GitHubOidcVerifier().verify("whatever", AUDIENCE)

    def test_issuer_is_the_github_constant(self):
        assert GH_OIDC_ISSUER == "https://token.actions.githubusercontent.com"

    def test_malformed_token_rejected_before_any_network(self):
        # A token without dot-separated segments fails JWT header
        # parsing LOCALLY — no discovery or JWKS fetch happens. PyJWT
        # raises a raw DecodeError there (an InvalidTokenError, NOT a
        # PyJWKClientError); the live 500 this guards against escaped
        # the typed except-chain and was found in Phase 5 validation.
        with pytest.raises(InvalidToken):
            GitHubOidcVerifier().verify("not-a-jwt", AUDIENCE)
