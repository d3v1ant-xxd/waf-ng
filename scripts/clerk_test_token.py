import os, json, sys, urllib.request, urllib.parse
from dotenv import load_dotenv
load_dotenv("/app/backend/.env")
SK = os.environ["CLERK_SECRET_KEY"]
EMAIL = "waflab.owner+clerk_test@example.com"


def bapi(path, body=None, method="POST"):
    req = urllib.request.Request("https://api.clerk.com/v1" + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"Authorization": "Bearer " + SK, "Content-Type": "application/json", "User-Agent": "emergent-test"})
    return json.load(urllib.request.urlopen(req))


users = bapi(f"/users?email_address={urllib.parse.quote(EMAIL)}", method="GET")
user = users[0] if users else bapi("/users", {"email_address": [EMAIL], "password": "WafLab-test-12345!", "skip_password_checks": True})
mode = sys.argv[1] if len(sys.argv) > 1 else "token"
if mode == "ticket":
    print(bapi("/sign_in_tokens", {"user_id": user["id"], "expires_in_seconds": 1800})["token"])
else:
    s = bapi("/sessions", {"user_id": user["id"]})
    print(bapi(f"/sessions/{s['id']}/tokens", {"expires_in_seconds": 1800})["jwt"])
