from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from .config import settings


class OAuthError(RuntimeError):
    pass


@dataclass(frozen=True)
class Provider:
    name: str
    client_id: str
    client_secret: str
    authorize_url: str
    token_url: str
    jwks_url: str
    scope: str
    issuer_prefix: str


def _apple_secret() -> str:
    if not all((settings.apple_client_id, settings.apple_team_id, settings.apple_key_id, settings.apple_private_key)):
        return ""
    now = int(time.time())
    return jwt.encode(
        {
            "iss": settings.apple_team_id,
            "iat": now,
            "exp": now + 60 * 60 * 24 * 30,
            "aud": "https://appleid.apple.com",
            "sub": settings.apple_client_id,
        },
        settings.apple_private_key,
        algorithm="ES256",
        headers={"kid": settings.apple_key_id},
    )


def provider(name: str) -> Provider | None:
    if name == "google" and settings.google_client_id and settings.google_client_secret:
        return Provider(
            "google",
            settings.google_client_id,
            settings.google_client_secret,
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            "https://www.googleapis.com/oauth2/v3/certs",
            "openid email profile",
            "https://accounts.google.com",
        )
    if name == "microsoft" and settings.microsoft_client_id and settings.microsoft_client_secret:
        tenant = settings.microsoft_tenant
        return Provider(
            "microsoft",
            settings.microsoft_client_id,
            settings.microsoft_client_secret,
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            "https://login.microsoftonline.com/common/discovery/v2.0/keys",
            "openid email profile",
            "https://login.microsoftonline.com/",
        )
    if name == "apple":
        secret = _apple_secret()
        if settings.apple_client_id and secret:
            return Provider(
                "apple",
                settings.apple_client_id,
                secret,
                "https://appleid.apple.com/auth/authorize",
                "https://appleid.apple.com/auth/token",
                "https://appleid.apple.com/auth/keys",
                "name email",
                "https://appleid.apple.com",
            )
    return None


def status() -> dict[str, bool]:
    return {name: provider(name) is not None for name in ("google", "microsoft", "apple")}


def authorize_url(name: str, state: str, nonce: str, redirect_uri: str) -> str:
    cfg = provider(name)
    if not cfg:
        raise OAuthError(f"{name.title()} sign-in is not configured")
    params: dict[str, str] = {
        "client_id": cfg.client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": cfg.scope,
        "state": state,
        "nonce": nonce,
    }
    if name == "google":
        params.update({"access_type": "online", "prompt": "select_account"})
    if name == "microsoft":
        params.update({"prompt": "select_account"})
    if name == "apple":
        params.update({"response_mode": "form_post"})
    return cfg.authorize_url + "?" + urlencode(params)


def _verify_id_token(cfg: Provider, token: str, nonce: str) -> dict[str, Any]:
    try:
        key = jwt.PyJWKClient(cfg.jwks_url).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            audience=cfg.client_id,
            options={"verify_iss": False},
        )
    except Exception as exc:
        raise OAuthError("Could not verify identity token") from exc
    issuer = str(claims.get("iss", ""))
    if not issuer.startswith(cfg.issuer_prefix):
        raise OAuthError("Unexpected identity provider issuer")
    if claims.get("nonce") and claims.get("nonce") != nonce:
        raise OAuthError("Identity nonce mismatch")
    if claims.get("email_verified") in {False, "false", "False"}:
        raise OAuthError("Identity provider did not verify the email address")
    return claims


async def exchange_code(name: str, code: str, redirect_uri: str, nonce: str) -> dict[str, str]:
    cfg = provider(name)
    if not cfg:
        raise OAuthError(f"{name.title()} sign-in is not configured")
    payload = {
        "client_id": cfg.client_id,
        "client_secret": cfg.client_secret,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": redirect_uri,
    }
    async with httpx.AsyncClient(timeout=20, follow_redirects=False) as client:
        try:
            response = await client.post(cfg.token_url, data=payload)
            response.raise_for_status()
            token_data = response.json()
        except Exception as exc:
            raise OAuthError("Identity provider token exchange failed") from exc
    id_token = token_data.get("id_token")
    if not id_token:
        raise OAuthError("Identity provider did not return an ID token")
    claims = _verify_id_token(cfg, id_token, nonce)
    email = str(claims.get("email") or "").strip().lower()
    if not email:
        raise OAuthError("Identity provider did not return an email address")
    display_name = str(claims.get("name") or claims.get("preferred_username") or email.split("@", 1)[0]).strip()
    return {"email": email, "display_name": display_name}
