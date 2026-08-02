"""
Auth layer for the API Service.

Every request must carry `Authorization: Bearer <supabase-jwt>`. This module:
  1. Verifies the JWT signature against Supabase's public JWKS endpoint (this
     project uses the newer asymmetric JWT signing keys, not a shared secret).
  2. Looks up the caller's tenant_id + role from `public.users`.
  3. Returns a Supabase client authenticated AS THAT USER, so every query the
     rest of the app makes through it is additionally enforced by Postgres RLS.
"""

import jwt
from fastapi import Depends, HTTPException, Header
from supabase import create_client, Client

from config import SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY

_service_client: Client = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
_jwks_client = jwt.PyJWKClient(f"{SUPABASE_URL}/auth/v1/.well-known/jwks.json")


class CurrentUser:
    def __init__(self, user_id: str, tenant_id: str, role: str, email: str, db: Client):
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.role = role
        self.email = email
        self.db = db


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail={"code": "UNAUTHENTICATED", "message": "Missing bearer token"})
    return authorization.removeprefix("Bearer ").strip()


def get_current_user(authorization: str | None = Header(default=None)) -> CurrentUser:
    token = _extract_bearer_token(authorization)

    try:
        signing_key = _jwks_client.get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["ES256", "RS256"],
            audience="authenticated",
        )
    except jwt.PyJWTError as e:
        raise HTTPException(status_code=401, detail={"code": "UNAUTHENTICATED", "message": f"Invalid or expired token: {e}"})

    user_id = payload["sub"]
    email = payload.get("email", "")

    profile = (
        _service_client.table("users")
        .select("tenant_id, role")
        .eq("id", user_id)
        .single()
        .execute()
    )
    if not profile.data:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "No tenant profile found for this account"})

    scoped_client = create_client(SUPABASE_URL, SUPABASE_ANON_KEY)
    scoped_client.postgrest.auth(token)

    return CurrentUser(
        user_id=user_id,
        tenant_id=profile.data["tenant_id"],
        role=profile.data["role"],
        email=email,
        db=scoped_client,
    )


def require_role(*allowed_roles: str):
    def _dependency(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if user.role not in allowed_roles:
            raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": f"Role '{user.role}' cannot perform this action"})
        return user
    return _dependency