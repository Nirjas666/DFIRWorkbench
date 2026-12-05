"""Local authentication and role-based authorisation.

- Passwords: scrypt (stdlib hashlib) with a per-user random salt; minimum 12 characters.
- Sessions: random 256-bit bearer tokens; only their SHA-256 is stored; expiry configurable
  (DFIR_SESSION_HOURS, default 8); logout revokes.
- Brute force: 5 failed logins for a username within 15 minutes locks it for 15 minutes.
- There are NO default accounts. The first admin is created with the CLI (`user create`).
Audit entries record usernames and outcomes only, never passwords or tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import ConflictError, NotFoundError, ValidationError, WorkbenchError
from ..models import ApiSession, Role, User
from ..timeutil import ensure_utc, iso, utcnow
from . import audit

ROLE_ORDER = [Role.VIEWER.value, Role.ANALYST.value, Role.LEAD.value, Role.ADMIN.value]
MIN_PASSWORD = 12
LOCK_FAILURES, LOCK_WINDOW = 5, 15 * 60
_USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")


class AuthError(WorkbenchError):
    """Authentication failed (401)."""


class PermissionDenied(WorkbenchError):
    """Authenticated but not allowed (403)."""


class LockedOut(WorkbenchError):
    """Too many failed logins (429)."""


# --------------------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD:
        raise ValidationError(f"Password must be at least {MIN_PASSWORD} characters")
    salt = os.urandom(16)
    n, r, p = 2 ** 14, 8, 1
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = None


def _dummy_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    return _DUMMY_HASH


# --------------------------------------------------------------------------- lockout
class _Lockout:
    def __init__(self):
        self._fails: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        with self._lock:
            q = self._fails[key]
            now = time.monotonic()
            while q and now - q[0] > LOCK_WINDOW:
                q.popleft()
            if len(q) >= LOCK_FAILURES:
                raise LockedOut("Too many failed logins; try again in 15 minutes")

    def fail(self, key: str) -> None:
        with self._lock:
            self._fails[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


LOCKOUT = _Lockout()


# --------------------------------------------------------------------------- users
def _user_dict(u: User) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name, "role": u.role, "active": u.active,
            "created_at": iso(u.created_at), "last_login_at": iso(u.last_login_at)}


def create_user(session: Session, username: str, password: str, role: str, display_name: str = "",
                actor: str = "SYSTEM") -> dict:
    username = username.strip().lower()
    if not _USERNAME.match(username):
        raise ValidationError("Username must be 3-64 chars: lowercase letters, digits, '.', '_' or '-'")
    if role not in ROLE_ORDER:
        raise ValidationError(f"Role must be one of {ROLE_ORDER}")
    if session.scalar(select(User).where(User.username == username)):
        raise ConflictError(f"User {username} already exists")
    user = User(username=username, display_name=(display_name or username)[:120], role=role,
                password_hash=hash_password(password))
    session.add(user)
    session.flush()
    audit.record(session, actor=actor, action="USER_CREATED", entity_type="user", entity_id=user.id,
                 details={"username": username, "role": role})
    return _user_dict(user)


def update_user(session: Session, username: str, actor: str, role: str | None = None, active: bool | None = None,
                password: str | None = None) -> dict:
    user = session.scalar(select(User).where(User.username == username.lower()))
    if user is None:
        raise NotFoundError(f"User {username} not found")
    changes = {}
    if role is not None:
        if role not in ROLE_ORDER:
            raise ValidationError(f"Role must be one of {ROLE_ORDER}")
        changes["role"] = [user.role, role]
        user.role = role
    if active is not None:
        changes["active"] = [user.active, active]
        user.active = active
        if not active:
            for s in session.scalars(select(ApiSession).where(ApiSession.user_id == user.id)):
                s.revoked = True
    if password is not None:
        user.password_hash = hash_password(password)
        changes["password"] = "changed"
        for s in session.scalars(select(ApiSession).where(ApiSession.user_id == user.id)):
            s.revoked = True
    if user.role != Role.ADMIN.value or not user.active:
        remaining = session.scalars(select(User).where(User.role == Role.ADMIN.value, User.active.is_(True))).all()
        if not remaining:
            raise ConflictError("Refusing to remove or disable the last active admin")
    session.flush()
    audit.record(session, actor=actor, action="USER_UPDATED", entity_type="user", entity_id=user.id,
                 details={"username": user.username, "changes": changes})
    return _user_dict(user)


def list_users(session: Session) -> list[dict]:
    return [_user_dict(u) for u in session.scalars(select(User).order_by(User.username))]


def user_count(session: Session) -> int:
    return len(session.scalars(select(User.id)).all())


# --------------------------------------------------------------------------- sessions
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def login(session: Session, username: str, password: str, client: str = "") -> dict:
    key = (username or "").strip().lower()[:64]
    LOCKOUT.check(key)
    user = session.scalar(select(User).where(User.username == key))
    ok = verify_password(password or "", user.password_hash if user else _dummy_hash())  # constant-ish timing
    if not (user and ok and user.active):
        LOCKOUT.fail(key)
        audit.record(session, actor=key or "?", action="LOGIN_FAILED", entity_type="user",
                     details={"client": client[:120], "reason": "inactive" if user and ok else "bad credentials"})
        session.commit()  # keep the failure in the audit log even though the caller gets an error
        raise AuthError("Invalid username or password")
    LOCKOUT.reset(key)
    token = secrets.token_urlsafe(32)
    hours = float(os.environ.get("DFIR_SESSION_HOURS", "8"))
    s = ApiSession(user_id=user.id, token_sha256=_token_hash(token), expires_at=utcnow() + timedelta(hours=hours),
                   client=client[:120])
    session.add(s)
    user.last_login_at = utcnow()
    session.flush()
    audit.record(session, actor=user.username, action="LOGIN_SUCCESS", entity_type="user", entity_id=user.id,
                 details={"client": client[:120], "session_id": s.id})
    return {"token": token, "expires_at": iso(s.expires_at), "user": _user_dict(user)}


def authenticate(session: Session, token: str) -> User:
    if not token:
        raise AuthError("Missing bearer token")
    s = session.scalar(select(ApiSession).where(ApiSession.token_sha256 == _token_hash(token)))
    if s is None or s.revoked or ensure_utc(s.expires_at) <= utcnow():
        raise AuthError("Invalid or expired session")
    user = session.get(User, s.user_id)
    if user is None or not user.active:
        raise AuthError("Account disabled")
    return user


def logout(session: Session, token: str) -> None:
    s = session.scalar(select(ApiSession).where(ApiSession.token_sha256 == _token_hash(token)))
    if s and not s.revoked:
        s.revoked = True
        user = session.get(User, s.user_id)
        audit.record(session, actor=user.username if user else "?", action="LOGOUT", entity_type="user",
                     entity_id=s.user_id, details={"session_id": s.id})


def require_role(user: User, minimum: str) -> None:
    if ROLE_ORDER.index(user.role) < ROLE_ORDER.index(minimum):
        raise PermissionDenied(f"This action requires the '{minimum}' role (you are '{user.role}')")
