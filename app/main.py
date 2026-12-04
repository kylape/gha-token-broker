"""gha-token-broker — exchange a GitHub Actions OIDC JWT for a bound ServiceAccount token.

Replaces a static, expiring cluster credential with per-run,
short-lived, allowlist-scoped minted tokens. The validation and
allowlist logic is lifted from a production-proven internal
implementation of the same exchange pattern; the mint step returns a
TokenRequest-bound ServiceAccount token instead of a service API key.

Error contract (inherited from the prior art): always JSON, never a redirect
or an HTML error page; never echo token material.

    400 invalid_request       malformed body (ttl_seconds)
    401 invalid_token         missing/bad bearer JWT
    403 unauthorized_workload verified JWT, not on the allowlist
    503 temporarily_unavailable  unconfigured, or OIDC/API dependency down
"""

from __future__ import annotations

import logging
import os

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from .allowlist import Entry, build_allowlist, match_entry
from .k8s import MintError, TokenMinter
from .oidc import GitHubOidcVerifier, InvalidToken, OidcUnavailable

log = logging.getLogger("gha-token-broker")

# TTL bounds for minted tokens, in seconds. The floor is the kube
# TokenRequest minimum (600s), not an arbitrary choice. The ceiling
# covers the longest e2e job (lwe up blocks up to 45m, then the suite).
DEFAULT_TTL_MIN = 600
DEFAULT_TTL_MAX = 14400


def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def _werr(status: int, code: str, description: str):
    return _no_store(jsonify(error=code, error_description=description)), status


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _env_audiences(name: str = "TOKEN_AUDIENCES") -> list[str] | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    audiences = [a.strip() for a in raw.split(",") if a.strip()]
    return audiences or None


def create_app(
    audience: str | None = None,
    allowlist_raw: str | None = None,
    ttl_min: int | None = None,
    ttl_max: int | None = None,
    token_audiences: list[str] | None = None,
    verifier: GitHubOidcVerifier | None = None,
    minter: TokenMinter | None = None,
) -> Flask:
    """Build the broker app; every argument defaults to its env var.

    Tests inject a verifier/minter; gunicorn uses the module-level app
    built from the environment (WORKLOAD_AUDIENCE / WORKLOAD_ALLOWLIST
    arrive via the optional gha-broker-config secret).
    """
    app = Flask(__name__)
    # The only request body is {"ttl_seconds": <int>} — anything larger
    # is hostile or broken.
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    cfg_audience = (
        audience if audience is not None else os.environ.get("WORKLOAD_AUDIENCE", "")
    ).strip()
    cfg_allowlist = build_allowlist(
        allowlist_raw if allowlist_raw is not None else os.environ.get("WORKLOAD_ALLOWLIST", "")
    )
    cfg_ttl_min = ttl_min if ttl_min is not None else _env_int("TTL_MIN", DEFAULT_TTL_MIN)
    cfg_ttl_max = ttl_max if ttl_max is not None else _env_int("TTL_MAX", DEFAULT_TTL_MAX)
    cfg_token_audiences = token_audiences if token_audiences is not None else _env_audiences()
    cfg_verifier = verifier or GitHubOidcVerifier()
    cfg_minter = minter or TokenMinter()

    @app.post("/token")
    def exchange():
        # 0. configuration gates — fail closed, degrade, never crash.
        if not cfg_audience or not cfg_allowlist:
            return _werr(503, "temporarily_unavailable", "workload exchange not configured")

        # 1. bearer JWT present?
        authz = request.headers.get("Authorization", "")
        if not authz.startswith("Bearer "):
            return _werr(401, "invalid_token", "missing bearer token")
        raw = authz[len("Bearer ") :].strip()
        if not raw:
            return _werr(401, "invalid_token", "empty bearer token")

        # 2. verify GitHub OIDC signature + standard claims.
        try:
            claims = cfg_verifier.verify(raw, cfg_audience)
        except OidcUnavailable:
            return _werr(503, "temporarily_unavailable", "oidc provider unavailable")
        except InvalidToken:
            return _werr(401, "invalid_token", "token failed validation")

        # 3. claim allowlist (immutable ids + optional pins).
        entry: Entry | None = match_entry(cfg_allowlist, claims)
        if entry is None:
            log.info(
                "audit: DENIED repo=%s repository_id=%s owner_id=%s run_id=%s event=%s",
                claims.get("repository"),
                claims.get("repository_id"),
                claims.get("repository_owner_id"),
                claims.get("run_id"),
                claims.get("event_name"),
            )
            return _werr(403, "unauthorized_workload", "workload not authorized")

        # 4. request body: ttl_seconds, range-checked (not clamped).
        body = request.get_json(force=True, silent=True) or {}
        ttl = body.get("ttl_seconds")
        if not isinstance(ttl, int) or isinstance(ttl, bool):
            return _werr(400, "invalid_request", "ttl_seconds must be an integer")
        if ttl < cfg_ttl_min or ttl > cfg_ttl_max:
            return _werr(
                400, "invalid_request", f"ttl_seconds must be {cfg_ttl_min}..{cfg_ttl_max}"
            )

        # 5. mint the bounded, audience-bound ServiceAccount token.
        try:
            token, expires_in = cfg_minter.mint(
                entry.service_account,
                entry.service_account_namespace,
                ttl,
                cfg_token_audiences,
            )
        except MintError as exc:
            log.warning(
                "audit: mint-failed repo=%s run_id=%s sa=%s/%s error=%s",
                claims.get("repository"),
                claims.get("run_id"),
                entry.service_account_namespace,
                entry.service_account,
                exc,
            )
            return _werr(503, "temporarily_unavailable", "identity service unavailable")

        # 6. audit + respond. The log line correlates the mint to a GHA
        # run without ever containing token material.
        log.info(
            "audit: MINTED repo=%s repository_id=%s run_id=%s event=%s -> sa=%s/%s ttl=%ds",
            claims.get("repository"),
            claims.get("repository_id"),
            claims.get("run_id"),
            claims.get("event_name"),
            entry.service_account_namespace,
            entry.service_account,
            ttl,
        )
        # "Bearer" is the OAuth2 token type, not a secret.
        response = jsonify(
            access_token=token,
            token_type="Bearer",  # noqa: S106
            expires_in=expires_in,
        )
        return _no_store(response), 200

    @app.get("/healthz")
    def healthz():
        return "ok", 200

    @app.errorhandler(Exception)
    def unhandled(error):
        # The error contract is JSON, always — an escaped exception
        # must never leak an HTML error page. HTTPExceptions (404 on
        # unknown paths, etc.) render as JSON too; anything else is
        # logged with traceback server-side and returns a generic 500
        # with no internals.
        if isinstance(error, HTTPException):
            code = "not_found" if error.code == 404 else "http_error"
            return _werr(error.code or 500, code, error.name.lower())
        log.exception("unhandled error")
        return _werr(500, "internal_error", "unhandled server error")

    return app


if not logging.getLogger().handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

app = create_app()
