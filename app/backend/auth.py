import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

from audit import log_event

# Secrets lus dans l'environnement, jamais écrits dans le dépôt.
# Sans JWT_SECRET, une clé aléatoire est générée à chaque démarrage (dev uniquement).
SECRET = os.environ.get("JWT_SECRET") or secrets.token_hex(32)
DEMO_PASSWORD = os.environ.get("DEMO_PASSWORD", "demo1234")
ALGO = "HS256"
TOKEN_MINUTES = 30
ITERATIONS = 200_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return salt.hex() + "$" + h.hex()


def verify_password(password: str, stored: str) -> bool:
    salt_hex, h_hex = stored.split("$")
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), ITERATIONS)
    return hmac.compare_digest(h.hex(), h_hex)


# Utilisateurs de démonstration (mots de passe hachés, jamais stockés en clair)
USERS = {
    "analyste1":    {"role": "analyste",       "hash": hash_password(DEMO_PASSWORD)},
    "approbateur1": {"role": "approbateur",    "hash": hash_password(DEMO_PASSWORD)},
    "admin1":       {"role": "administrateur", "hash": hash_password(DEMO_PASSWORD)},
}

oauth2 = OAuth2PasswordBearer(tokenUrl="/login")


def create_token(username: str, role: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": username, "role": role, "iat": now,
               "exp": now + timedelta(minutes=TOKEN_MINUTES)}
    return jwt.encode(payload, SECRET, algorithm=ALGO)


def get_current_user(token: str = Depends(oauth2)) -> dict:
    try:
        payload = jwt.decode(token, SECRET, algorithms=[ALGO])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Jeton expiré", headers={"WWW-Authenticate": "Bearer"})
    except jwt.PyJWTError:
        raise HTTPException(401, "Jeton invalide", headers={"WWW-Authenticate": "Bearer"})
    user = USERS.get(payload.get("sub"))
    if not user:
        raise HTTPException(401, "Utilisateur inconnu", headers={"WWW-Authenticate": "Bearer"})
    # Le rôle vient du serveur, pas du contenu du jeton
    return {"username": payload["sub"], "role": user["role"]}


def require_role(*allowed: str):
    def checker(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] not in allowed:
            log_event("access_denied", user=user["username"], role=user["role"])
            raise HTTPException(403, "Rôle insuffisant")
        return user
    return checker