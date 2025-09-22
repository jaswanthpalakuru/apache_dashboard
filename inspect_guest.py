import os
import json
import time
import base64
import hmac
import hashlib

from superset.security.manager import security_manager

SECRET = os.getenv("SUPERSET_EMBED_SECRET", "super-secret-key")
DASHBOARD_ID = "579ff6ec-db37-43cc-bdf7-9718421d9ed8"
PAYLOAD = {
    "user": {
        "username": "U012CQL57CH",
        "first_name": "Threads",
        "last_name": "Viewer",
    },
    "resources": [{"type": "dashboard", "id": DASHBOARD_ID}],
    "rls_rules": [],
    "iat": int(time.time()),
    "exp": int(time.time()) + 600,
    "aud": "superset",
    "type": "guest",
}
HEADER = {"alg": "HS256", "typ": "JWT"}

def b64(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")

signing_input = b".".join([
    b64(json.dumps(HEADER, separators=(",", ":")).encode()),
    b64(json.dumps(PAYLOAD, separators=(",", ":")).encode()),
])
signature = b64(hmac.new(SECRET.encode(), signing_input, hashlib.sha256).digest())
TOKEN = (signing_input + b"." + signature).decode()

guest_user = security_manager.get_guest_user_from_token(security_manager.parse_jwt_guest_token(TOKEN))
print("Guest username:", guest_user.username)
print("Guest having roles:", [role.name for role in guest_user.roles])
print("Guest is authenticated:", guest_user.is_authenticated)
print("Guest active attr:", getattr(guest_user, "active", None))
print("current guest user check accessible?", security_manager.is_guest_user(guest_user))

security_manager.set_user(guest_user)
ctx_username = security_manager.get_user_name()
print("security_manager get_user_name:", ctx_username)
