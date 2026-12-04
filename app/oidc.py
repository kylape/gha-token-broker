"""GitHub Actions OIDC JWT verification.

Lifted from a production-proven internal implementation of the
workload-exchange pattern: discovery
against the fixed GitHub issuer, PyJWKClient key lookup, RS256-only
decode with iss/aud/exp/iat required and a 30s leeway.

The issuer is a compile-time constant on purpose: it is the trust
anchor of this service, not configuration.
"""

from __future__ import annotations

import jwt
import requests
from jwt.exceptions import PyJWKClientConnectionError, PyJWKClientError

GH_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
_LEEWAY_SECONDS = 30


class OidcUnavailable(Exception):
    """The OIDC provider could not be reached — retry later (503)."""


class InvalidToken(Exception):
    """The bearer JWT failed verification (401)."""


class GitHubOidcVerifier:
    """Verify GitHub Actions OIDC JWTs against the live JWKS."""

    def __init__(self, issuer: str = GH_OIDC_ISSUER, timeout: int = 10) -> None:
        self._issuer = issuer
        self._timeout = timeout
        self._jwks_client: jwt.PyJWKClient | None = None

    def _client(self) -> jwt.PyJWKClient:
        if self._jwks_client is None:
            # One-time discovery; PyJWKClient caches signing keys and
            # refreshes on unknown kid by itself.
            try:
                discovery = requests.get(
                    f"{self._issuer}/.well-known/openid-configuration",
                    timeout=self._timeout,
                )
                discovery.raise_for_status()
                jwks_uri = discovery.json()["jwks_uri"]
            except requests.RequestException as exc:
                raise OidcUnavailable("oidc discovery failed") from exc
            except (KeyError, ValueError) as exc:
                raise OidcUnavailable("oidc discovery malformed") from exc
            self._jwks_client = jwt.PyJWKClient(jwks_uri)
        return self._jwks_client

    def _signing_key(self, raw_token: str):
        """Resolve the verification key for this JWT.

        Network failures surface as PyJWKClientConnectionError (urllib
        based, not requests) — mapped to 503. Everything else (unknown
        kid, malformed headers) is a bad token — 401.
        """
        return self._client().get_signing_key_from_jwt(raw_token).key

    def verify(self, raw_token: str, audience: str) -> dict:
        """Verify signature and standard claims; return the claim set."""
        try:
            key = self._signing_key(raw_token)
        except PyJWKClientConnectionError as exc:
            raise OidcUnavailable("oidc keys unavailable") from exc
        except (PyJWKClientError, jwt.InvalidTokenError) as exc:
            raise InvalidToken("unverifiable token") from exc
        try:
            return jwt.decode(
                raw_token,
                key,
                algorithms=["RS256"],
                audience=audience,
                issuer=self._issuer,
                options={"require": ["exp", "iat", "aud", "iss"]},
                leeway=_LEEWAY_SECONDS,
            )
        except jwt.InvalidTokenError as exc:
            raise InvalidToken("token failed validation") from exc
