from __future__ import annotations

import hashlib
import os
import re
import secrets
import smtplib
import socket
import time
from contextlib import asynccontextmanager
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Literal

import httpx
import jwt
import numpy as np
import soundfile as sf
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from dotenv import load_dotenv
from fastapi import Cookie, Depends, FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jwt import PyJWKClient
from pydantic import BaseModel, EmailStr, Field, model_validator
from starlette.middleware.sessions import SessionMiddleware

from . import db

BASE = Path(__file__).resolve().parent.parent
STATIC = BASE / "static"
load_dotenv(BASE / ".env")

APP_ORIGIN = os.getenv("APP_ORIGIN", "http://127.0.0.1:8000").rstrip("/")
SESSION_COOKIE = "vajranakh_local_session"
SESSION_TTL_HOURS = int(os.getenv("SESSION_TTL_HOURS", "12"))
DEV_SHOW_RESET_LINK = os.getenv("DEV_SHOW_RESET_LINK", "1") == "1"
MAX_AUDIO_BYTES = int(os.getenv("MAX_AUDIO_BYTES", str(12 * 1024 * 1024)))
SESSION_SECRET = os.getenv("SESSION_SECRET") or secrets.token_urlsafe(48)
PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

OAUTH_CONFIG: dict[str, dict[str, str]] = {}


def apple_client_secret() -> str | None:
    client_id = os.getenv("APPLE_CLIENT_ID", "").strip()
    team_id = os.getenv("APPLE_TEAM_ID", "").strip()
    key_id = os.getenv("APPLE_KEY_ID", "").strip()
    private_key = os.getenv("APPLE_PRIVATE_KEY", "").replace("\\n", "\n").strip()
    if not all((client_id, team_id, key_id, private_key)):
        return None
    now = int(time.time())
    return jwt.encode(
        {"iss": team_id, "iat": now, "exp": now + 60 * 60 * 24 * 30, "aud": "https://appleid.apple.com", "sub": client_id},
        private_key,
        algorithm="ES256",
        headers={"kid": key_id},
    )


def register_oauth() -> None:
    if os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"):
        OAUTH_CONFIG["google"] = {
            "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
            "client_secret": os.getenv("GOOGLE_CLIENT_SECRET", ""),
            "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_url": "https://oauth2.googleapis.com/token",
            "userinfo_url": "https://openidconnect.googleapis.com/v1/userinfo",
            "scope": "openid email profile",
        }
    if os.getenv("MICROSOFT_CLIENT_ID") and os.getenv("MICROSOFT_CLIENT_SECRET"):
        tenant = os.getenv("MICROSOFT_TENANT", "common")
        OAUTH_CONFIG["microsoft"] = {
            "client_id": os.getenv("MICROSOFT_CLIENT_ID", ""),
            "client_secret": os.getenv("MICROSOFT_CLIENT_SECRET", ""),
            "authorize_url": f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
            "token_url": f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            "userinfo_url": "https://graph.microsoft.com/oidc/userinfo",
            "scope": "openid email profile",
        }
    secret = apple_client_secret()
    if os.getenv("APPLE_CLIENT_ID") and secret:
        OAUTH_CONFIG["apple"] = {
            "client_id": os.getenv("APPLE_CLIENT_ID", ""),
            "client_secret": secret,
            "authorize_url": "https://appleid.apple.com/auth/authorize",
            "token_url": "https://appleid.apple.com/auth/token",
            "scope": "name email",
        }


register_oauth()


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    db.purge_expired()
    yield


app = FastAPI(title="VAJRANAKH Local Beta", version="1.0.0-beta", lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, same_site="lax", https_only=False)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    display_name: str | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def password_strength(self):
        if not re.search(r"[A-Za-z]", self.password) or not re.search(r"\d", self.password):
            raise ValueError("Password must include letters and numbers")
        return self


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ForgotIn(BaseModel):
    email: EmailStr


class ResetIn(BaseModel):
    token: str = Field(min_length=32, max_length=256)
    new_password: str = Field(min_length=12, max_length=128)


class AccountIn(BaseModel):
    display_name: str | None = Field(default=None, max_length=100)


class ProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    notes: str | None = Field(default=None, max_length=500)


class ContextIn(BaseModel):
    amount: float = Field(default=0, ge=0)
    profile_id: str | None = None
    new_beneficiary: bool = False
    privileged_action: bool = False
    unknown_device: bool = False
    caller_known: bool = True
    urgency_language: bool = False


class RulesIn(BaseModel):
    medium_threshold: int = Field(ge=1, le=98)
    high_threshold: int = Field(ge=2, le=99)
    critical_threshold: int = Field(ge=3, le=100)
    amount_medium: float = Field(ge=0)
    amount_high: float = Field(ge=0)
    new_beneficiary_weight: int = Field(ge=0, le=100)
    privileged_action_weight: int = Field(ge=0, le=100)
    unknown_device_weight: int = Field(ge=0, le=100)
    unknown_caller_weight: int = Field(ge=0, le=100)
    urgency_weight: int = Field(ge=0, le=100)

    @model_validator(mode="after")
    def order(self):
        if not self.medium_threshold < self.high_threshold < self.critical_threshold:
            raise ValueError("Thresholds must satisfy medium < high < critical")
        if self.amount_medium > self.amount_high:
            raise ValueError("amount_medium must be <= amount_high")
        return self


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def provider_status() -> dict[str, bool]:
    return {name: name in OAUTH_CONFIG for name in ("google", "microsoft", "apple")}


def request_user(vajranakh_local_session: str | None = Cookie(default=None)) -> dict:
    if not vajranakh_local_session:
        raise HTTPException(401, "Authentication required")
    session = db.get_session(digest(vajranakh_local_session))
    if not session:
        raise HTTPException(401, "Session expired")
    return session


def require_csrf(user: dict = Depends(request_user), x_csrf_token: str | None = Header(default=None)) -> dict:
    if not x_csrf_token or not secrets.compare_digest(x_csrf_token, user["csrf_token"]):
        raise HTTPException(403, "CSRF validation failed")
    return user


def set_session(response: Response, user_id: str) -> str:
    token = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    db.create_session(user_id, digest(token), csrf, SESSION_TTL_HOURS)
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax", secure=False, max_age=SESSION_TTL_HOURS * 3600, path="/")
    return csrf


def send_reset_email(email: str, reset_url: str) -> bool:
    host = os.getenv("SMTP_HOST", "").strip()
    sender = os.getenv("SMTP_FROM", "").strip()
    if not host or not sender:
        return False
    msg = EmailMessage()
    msg["Subject"] = "Reset your VAJRANAKH local beta password"
    msg["From"] = sender
    msg["To"] = email
    msg.set_content(f"Open this link to reset your password:\n\n{reset_url}\n\nThe link expires in 20 minutes.")
    with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=10) as smtp:
        if os.getenv("SMTP_STARTTLS", "1") == "1":
            smtp.starttls()
        if os.getenv("SMTP_USERNAME"):
            smtp.login(os.getenv("SMTP_USERNAME"), os.getenv("SMTP_PASSWORD", ""))
        smtp.send_message(msg)
    return True


def score_context(payload: ContextIn, rules: dict[str, Any]) -> tuple[int, str]:
    score = 0
    if payload.amount >= rules["amount_high"]: score += 30
    elif payload.amount >= rules["amount_medium"]: score += 15
    if payload.new_beneficiary: score += rules["new_beneficiary_weight"]
    if payload.privileged_action: score += rules["privileged_action_weight"]
    if payload.unknown_device: score += rules["unknown_device_weight"]
    if not payload.caller_known: score += rules["unknown_caller_weight"]
    if payload.urgency_language: score += rules["urgency_weight"]
    score = min(100, int(score))
    classification = "CRITICAL" if score >= rules["critical_threshold"] else "HIGH" if score >= rules["high_threshold"] else "MEDIUM" if score >= rules["medium_threshold"] else "LOW"
    return score, classification


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), payment=(), usb=(), microphone=(self)"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; media-src 'self' blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    return response


@app.get("/")
def index(): return FileResponse(STATIC / "index.html")


@app.get("/reset")
def reset_page(): return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {"status":"ok","product":"VAJRANAKH","version":app.version,"mode":"local-beta","detector":"not_configured"}


@app.get("/api/config")
def config():
    try: lan_ip = socket.gethostbyname(socket.gethostname())
    except Exception: lan_ip = "unknown"
    return {"mode":"local-beta","origin":APP_ORIGIN,"oauth":provider_status(),"forgot_password":True,"dev_reset_link":DEV_SHOW_RESET_LINK,"anti_spoof_model":"not_configured","audio_retention":"none","lan_hint":f"http://{lan_ip}:8000" if lan_ip != "unknown" else None}


@app.post("/api/auth/register")
def register(payload: RegisterIn, response: Response):
    email = payload.email.lower()
    if db.get_user_by_email(email): raise HTTPException(409,"An account already exists for this email")
    user = db.create_user(email, PH.hash(payload.password), display_name=payload.display_name)
    csrf = set_session(response,user["id"]); db.add_audit(user["id"],"account_created",{"provider":"local"})
    return {"ok":True,"csrf_token":csrf,"user":{"id":user["id"],"email":user["email"],"display_name":user["display_name"]}}


@app.post("/api/auth/login")
def login(payload: LoginIn, response: Response):
    user = db.get_user_by_email(payload.email.lower())
    if not user or not user.get("password_hash"): raise HTTPException(401,"Invalid email or password")
    try: PH.verify(user["password_hash"],payload.password)
    except VerifyMismatchError: raise HTTPException(401,"Invalid email or password")
    csrf=set_session(response,user["id"]); db.add_audit(user["id"],"login",{"provider":"local"})
    return {"ok":True,"csrf_token":csrf,"user":{"id":user["id"],"email":user["email"],"display_name":user["display_name"]}}


@app.post("/api/auth/logout")
def logout(response: Response, user: dict = Depends(require_csrf), vajranakh_local_session: str | None = Cookie(default=None)):
    if vajranakh_local_session: db.revoke_session(digest(vajranakh_local_session))
    response.delete_cookie(SESSION_COOKIE,path="/"); db.add_audit(user["user_id"],"logout"); return {"ok":True}


@app.get("/api/auth/me")
def me(user: dict = Depends(request_user)):
    account=db.get_user_by_id(user["user_id"])
    return {"user":{"id":account["id"],"email":account["email"],"display_name":account["display_name"],"auth_provider":account["auth_provider"]},"csrf_token":user["csrf_token"]}


@app.post("/api/auth/forgot-password")
def forgot(payload: ForgotIn):
    user=db.get_user_by_email(payload.email.lower()); result={"ok":True,"message":"If the account exists, a reset link is available."}
    if not user: return result
    raw=secrets.token_urlsafe(48); db.create_password_reset(user["id"],digest(raw)); reset_url=f"{APP_ORIGIN}/reset?token={raw}"
    try: sent=send_reset_email(user["email"],reset_url)
    except Exception: sent=False
    if DEV_SHOW_RESET_LINK and not sent: result["dev_reset_url"]=reset_url
    return result


@app.post("/api/auth/reset-password")
def reset_password(payload: ResetIn):
    if not re.search(r"[A-Za-z]",payload.new_password) or not re.search(r"\d",payload.new_password): raise HTTPException(400,"Password must include letters and numbers")
    record=db.consume_password_reset(digest(payload.token))
    if not record: raise HTTPException(400,"Reset token is invalid or expired")
    db.update_password(record["user_id"],PH.hash(payload.new_password)); db.revoke_user_sessions(record["user_id"]); db.add_audit(record["user_id"],"password_reset")
    return {"ok":True}


@app.get("/auth/{provider}/start")
async def oauth_start(provider: Literal["google","microsoft","apple"], request: Request):
    cfg=OAUTH_CONFIG.get(provider)
    if not cfg: raise HTTPException(503,f"{provider.title()} login is not configured. Add its credentials to .env.")
    state=secrets.token_urlsafe(32); request.session["oauth_state"]=state; request.session["oauth_provider"]=provider
    redirect_uri=str(request.url_for("oauth_callback",provider=provider)); from urllib.parse import urlencode
    params={"client_id":cfg["client_id"],"redirect_uri":redirect_uri,"response_type":"code","scope":cfg["scope"],"state":state}
    if provider=="google": params.update({"access_type":"online","prompt":"select_account"})
    elif provider=="microsoft": params["response_mode"]="query"
    else: params["response_mode"]="form_post"
    return RedirectResponse(cfg["authorize_url"]+"?"+urlencode(params),status_code=302)


@app.api_route("/auth/{provider}/callback",methods=["GET","POST"],name="oauth_callback")
async def oauth_callback(provider: Literal["google","microsoft","apple"], request: Request):
    cfg=OAUTH_CONFIG.get(provider)
    if not cfg: raise HTTPException(503,"OAuth provider is not configured")
    if request.method=="POST":
        form=await request.form(); code=str(form.get("code") or ""); returned_state=str(form.get("state") or ""); oauth_error=str(form.get("error") or "")
    else:
        code=request.query_params.get("code",""); returned_state=request.query_params.get("state",""); oauth_error=request.query_params.get("error","")
    expected_state=request.session.pop("oauth_state",None); expected_provider=request.session.pop("oauth_provider",None)
    if oauth_error: raise HTTPException(400,f"OAuth provider returned: {oauth_error}")
    if not code or not expected_state or not secrets.compare_digest(returned_state,expected_state) or expected_provider!=provider: raise HTTPException(400,"OAuth state validation failed")
    redirect_uri=str(request.url_for("oauth_callback",provider=provider)); token_payload={"grant_type":"authorization_code","code":code,"redirect_uri":redirect_uri,"client_id":cfg["client_id"],"client_secret":cfg["client_secret"]}
    async with httpx.AsyncClient(timeout=15) as client:
        tr=await client.post(cfg["token_url"],data=token_payload,headers={"Accept":"application/json"})
        if tr.status_code>=400: raise HTTPException(400,"OAuth token exchange failed")
        token=tr.json(); access_token=token.get("access_token")
        if provider in {"google","microsoft"}:
            if not access_token: raise HTTPException(400,"OAuth provider returned no access token")
            ur=await client.get(cfg["userinfo_url"],headers={"Authorization":f"Bearer {access_token}"})
            if ur.status_code>=400: raise HTTPException(400,"OAuth user info lookup failed")
            userinfo=ur.json()
        else:
            id_token=token.get("id_token")
            if not id_token: raise HTTPException(400,"Apple returned no ID token")
            try:
                sk=PyJWKClient("https://appleid.apple.com/auth/keys").get_signing_key_from_jwt(id_token)
                userinfo=jwt.decode(id_token,sk.key,algorithms=["RS256"],audience=cfg["client_id"],issuer="https://appleid.apple.com")
            except Exception as exc: raise HTTPException(400,"Apple ID token validation failed") from exc
    email=(userinfo or {}).get("email") or (userinfo or {}).get("preferred_username")
    if not email: raise HTTPException(400,"OAuth provider did not return an email address")
    name=(userinfo or {}).get("name")
    if isinstance(name,dict): name=" ".join(v for v in [name.get("firstName"),name.get("lastName")] if v)
    user=db.upsert_social_user(str(email).lower(),provider=provider,display_name=str(name) if name else None)
    response=RedirectResponse("/",status_code=302); set_session(response,user["id"]); db.add_audit(user["id"],"login",{"provider":provider}); return response


@app.get("/api/account")
def account(user: dict = Depends(request_user)):
    u=db.get_user_by_id(user["user_id"]); return {"id":u["id"],"email":u["email"],"display_name":u["display_name"],"auth_provider":u["auth_provider"]}


@app.put("/api/account")
def account_update(payload: AccountIn, user: dict = Depends(require_csrf)):
    updated=db.update_account(user["user_id"],payload.display_name); db.add_audit(user["user_id"],"account_updated"); return {"id":updated["id"],"email":updated["email"],"display_name":updated["display_name"],"auth_provider":updated["auth_provider"]}


@app.get("/api/profiles")
def profiles(user: dict = Depends(request_user)): return db.list_profiles(user["user_id"])


@app.post("/api/profiles")
def profile_create(payload: ProfileIn, user: dict = Depends(require_csrf)):
    profile=db.add_profile(user["user_id"],payload.name.strip(),payload.notes); db.add_audit(user["user_id"],"voice_profile_created",{"profile_id":profile["id"],"name":profile["name"]}); return profile


@app.delete("/api/profiles/{profile_id}")
def profile_delete(profile_id: str, user: dict = Depends(require_csrf)):
    if not db.delete_profile(user["user_id"],profile_id): raise HTTPException(404,"Profile not found")
    db.add_audit(user["user_id"],"voice_profile_deleted",{"profile_id":profile_id}); return {"ok":True}


@app.get("/api/rules")
def rules(user: dict = Depends(request_user)): return db.get_rules(user["user_id"])


@app.put("/api/rules")
def rules_update(payload: RulesIn, user: dict = Depends(require_csrf)):
    result=db.update_rules(user["user_id"],payload.model_dump()); db.add_audit(user["user_id"],"risk_rules_updated"); return result


@app.post("/api/analyze-context")
def analyze_context(payload: ContextIn, user: dict = Depends(require_csrf)):
    if payload.profile_id and not db.get_profile(user["user_id"],payload.profile_id): raise HTTPException(404,"Profile not found")
    rules=db.get_rules(user["user_id"]); score,classification=score_context(payload,rules)
    event=db.save_analysis(user["user_id"],{**payload.model_dump(),"risk_score":score,"classification":classification,"model_mode":"context-only"})
    db.add_audit(user["user_id"],"context_analysis",{"score":score,"classification":classification}); return event


@app.get("/api/events")
def events(limit: int = 100, user: dict = Depends(request_user)): return db.list_analysis(user["user_id"],max(1,min(limit,200)))


@app.get("/api/audit")
def audit_log(limit: int = 100, user: dict = Depends(request_user)): return db.list_audit(user["user_id"],max(1,min(limit,200)))


@app.post("/api/audio/inspect")
async def inspect_audio(file: UploadFile = File(...), user: dict = Depends(require_csrf)):
    raw=await file.read(MAX_AUDIO_BYTES+1)
    if len(raw)>MAX_AUDIO_BYTES: raise HTTPException(413,"Audio file is too large")
    import io
    try: y,sr=sf.read(io.BytesIO(raw),dtype="float32",always_2d=False)
    except Exception as exc: raise HTTPException(400,"Unsupported or invalid audio file") from exc
    if y.ndim>1: y=np.mean(y,axis=1)
    if y.size==0 or sr<=0: raise HTTPException(400,"Audio file is empty")
    y=np.asarray(y,dtype=np.float32); duration=float(len(y)/sr); rms=float(np.sqrt(np.mean(np.square(y))+1e-12)); peak=float(np.max(np.abs(y))); clipping_fraction=float(np.mean(np.abs(y)>=0.999)); silence_fraction=float(np.mean(np.abs(y)<0.005))
    result={"filename":file.filename,"sample_rate":int(sr),"channels":1,"duration_seconds":round(duration,3),"rms":round(rms,6),"peak":round(peak,6),"clipping_fraction":round(clipping_fraction,6),"silence_fraction":round(silence_fraction,6),"recommended_detection_format":"16 kHz mono PCM/FLAC","anti_spoof_model":"not_configured","model_mode":"quality-inspection-only"}
    db.add_audit(user["user_id"],"audio_inspected",{"duration_seconds":result["duration_seconds"],"sample_rate":int(sr)}); return result
