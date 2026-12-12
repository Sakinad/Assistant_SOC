from datetime import datetime, timedelta
from jose import jwt
from passlib.context import CryptContext

import os
SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY doit etre defini dans l'environnement (.env)")
ALGORITHM = "HS256"
EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

FAKE_USERS = {
    "admin": {"hash": pwd_context.hash("changeme123"), "role": "analyst"},
}

def verify_user(username: str, password: str) -> dict | None:
    user = FAKE_USERS.get(username)
    if not user or not pwd_context.verify(password, user["hash"]):
        return None
    return {"username": username, "role": user["role"]}

def create_token(username: str, role: str) -> str:
    expire = datetime.utcnow() + timedelta(minutes=EXPIRE_MINUTES)
    payload = {"sub": username, "role": role, "exp": expire}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict | None:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return {"username": payload.get("sub"), "role": payload.get("role")}
    except jwt.JWTError:
        return None
