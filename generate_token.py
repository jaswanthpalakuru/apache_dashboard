import json, base64, hmac, hashlib, time

header = {"alg": "HS256", "typ": "JWT"}
payload = {
    "user": {
        "username": "U012CQL57CH",
        "first_name": "Threads",
        "last_name": "Viewer",
    },
    "resources": [{"type": "dashboard", "id": "28eedaf2-26d9-4021-a74e-a1ad18c95c62"}],
    "rls_rules": [
        {
            "clause": "\"user\" = '{{ current_username() }}'",
            "dataset": 28,
        }
    ],
    "iat": int(time.time()),
    "exp": int(time.time()) + 600,
    "aud": "superset",
    "type": "guest",
}
key = b"super-secret-key"

def b64(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")

signing_input = b".".join([
    b64(json.dumps(header, separators=(",", ":")).encode()),
    b64(json.dumps(payload, separators=(",", ":")).encode()),
])
signature = b64(hmac.new(key, signing_input, hashlib.sha256).digest())
print((signing_input + b"." + signature).decode())
