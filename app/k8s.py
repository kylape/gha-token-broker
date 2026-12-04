"""ServiceAccount token minting via the TokenRequest API.

The broker authenticates to the cluster API with its own pod's
projected ServiceAccount token and requests a bounded, audience-bound
token for the ServiceAccount named by the matched allowlist entry. The
broker's authority to do this is exactly one Role (create
serviceaccounts/token, resourceNames-enumerated) per target namespace —
see config/overlays/*/klape-dev-wiring.yaml.
"""

from __future__ import annotations

import datetime
import os

import requests

SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"  # noqa: S105 - a path, not a secret
SA_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"


class MintError(Exception):
    """The TokenRequest failed — server-side problem (503)."""


def _seconds_until(timestamp: str, fallback: int) -> int:
    """Parse an RFC3339 timestamp into whole seconds from now."""
    if not timestamp:
        return fallback
    try:
        dt = datetime.datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
        return max(0, int(dt.timestamp() - datetime.datetime.now().timestamp()))
    except ValueError:
        return fallback


class TokenMinter:
    """Mint bounded ServiceAccount tokens via TokenRequest."""

    def __init__(
        self,
        api_host: str | None = None,
        api_port: str | None = None,
        token_path: str = SA_TOKEN_PATH,
        ca_path: str = SA_CA_PATH,
        timeout: int = 15,
    ) -> None:
        self._host = api_host or os.environ.get("KUBERNETES_SERVICE_HOST", "")
        self._port = api_port or os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        self._token_path = token_path
        self._ca_path = ca_path
        self._timeout = timeout

    def mint(
        self,
        service_account: str,
        namespace: str,
        ttl_seconds: int,
        audiences: list[str] | None = None,
    ) -> tuple[str, int]:
        """Request a token for one ServiceAccount; return (token, expires_in).

        audiences=None lets the API server assign its default audiences;
        an explicit list binds the token to them.
        """
        if not self._host:
            raise MintError("no in-cluster API host configured")
        try:
            with open(self._token_path) as f:
                broker_token = f.read().strip()
        except OSError as exc:
            raise MintError("broker SA token unreadable") from exc

        spec: dict = {"expirationSeconds": ttl_seconds}
        if audiences:
            spec["audiences"] = list(audiences)
        url = (
            f"https://{self._host}:{self._port}/api/v1/namespaces/"
            f"{namespace}/serviceaccounts/{service_account}/token"
        )
        try:
            response = requests.post(
                url,
                headers={"Authorization": f"Bearer {broker_token}"},
                json={
                    "apiVersion": "authentication.k8s.io/v1",
                    "kind": "TokenRequest",
                    "spec": spec,
                },
                verify=self._ca_path,
                timeout=self._timeout,
            )
        except requests.RequestException as exc:
            raise MintError("token request failed to reach the API") from exc
        if response.status_code >= 400:
            # 403 here means the allowlist names an SA the mint Role does
            # not cover — a config inconsistency, surfaced server-side.
            raise MintError(f"token request rejected: HTTP {response.status_code}")
        try:
            status = response.json()["status"]
            token = status["token"]
            expires_in = _seconds_until(status.get("expirationTimestamp", ""), ttl_seconds)
        except (KeyError, ValueError) as exc:
            raise MintError("token request response malformed") from exc
        if not token:
            raise MintError("token request returned no token")
        return token, expires_in
