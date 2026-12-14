from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .db import query
from .security import decode_token

bearer = HTTPBearer(auto_error=False)


def current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = decode_token(credentials.credentials)
    except Exception as e:
        import logging

        logging.getLogger("ipasset.auth").warning("token decode failed: %s: %s", type(e).__name__, e)
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = query("SELECT id, username FROM users WHERE id = %s", (payload["sub"],), one=True)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user
