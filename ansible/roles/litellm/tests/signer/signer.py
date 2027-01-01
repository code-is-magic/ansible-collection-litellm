"""The rendered gateway's MCP token signer, against made-up MCP servers that note what they are sent."""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from run import PROXY, request, require, start  # ../pool/run.py

MASTER = {"Authorization": "Bearer sk-signer-test"}
SERVERS = ("none", "strict", "bearer", "header", "oauth")
TOOL = {"name": "look", "description": "Looks.", "inputSchema": {"type": "object"}}
ANSWERS = {
    "initialize": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "made-up", "version": "1"}},
    "tools/list": {"tools": [TOOL]},
    "tools/call": {"content": [{"type": "text", "text": "looked"}]},
}
seen = {}  # (server, method) -> the headers of the last such request


class Servers(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def say(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.say(405, {})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path == "/oauth/token":
            self.say(200, {"access_token": "oauth-own", "expires_in": 3600, "token_type": "Bearer"})
            return
        server, call = self.path.split("/")[1], json.loads(raw)
        seen[server, call["method"]] = {name.lower(): value for name, value in self.headers.items()}
        if server == "strict" and "authorization" in seen[server, call["method"]]:
            self.say(401, {"error": {"code": -32001, "message": "Untrusted issuer"}})
        elif "id" not in call:
            self.say(202, {})
        elif call["method"] in ANSWERS:
            self.say(200, {"jsonrpc": "2.0", "id": call["id"], "result": ANSWERS[call["method"]]})
        else:
            self.say(200, {"jsonrpc": "2.0", "id": call["id"], "error": {"code": -32601, "message": "unknown method"}})


def admin(path, body=None):
    status, text = request(PROXY + path, body, MASTER)
    require(status == 200, f"{path}: {status} {text[-500:]}")
    return json.loads(text)


def mcp(key, server, method, params):
    """The result of one MCP request through the gateway, {} if it has none."""
    status, text = request(
        f"{PROXY}/{server}/mcp", {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        {"x-litellm-api-key": f"Bearer {key}", "accept": "application/json, text/event-stream"},
    )
    lines = [line.removeprefix("data:").strip() for line in text.splitlines()]
    answers = [json.loads(line) for line in lines if line.startswith("{")]
    result = next((each["result"] for each in answers if "result" in each), {})
    return result if status == 200 and not result.get("isError") else {}


def look(key, server):
    """List and call ``server``'s tool: whether each worked."""
    listed = mcp(key, server, "tools/list", {}).get("tools", [])
    called = mcp(key, server, "tools/call", {"name": "look", "arguments": {}})
    return bool(listed), bool(called)


def sent(server, method="tools/call", header="authorization"):
    return seen.get((server, method), {}).get(header)


def keys_of_one_owner():
    admin("/user/new", {"user_id": "owner", "user_email": "owner@example.com", "user_role": "internal_user"})
    granted = {"user_id": "owner", "object_permission": {"mcp_servers": list(SERVERS)}}
    return [admin("/key/generate", {**granted, "key_alias": alias})["key"] for alias in ("one", "two")]


def check_signed():
    (public,) = json.loads(request(PROXY + "/.well-known/jwks.json")[1])["keys"]
    given = load_pem_private_key(os.environ["MCP_JWT_SIGNING_KEY"].encode(), None).public_key()
    verifier = jwt.PyJWK(public).key
    require(verifier.public_numbers() == given.public_numbers(), "The gateway serves another key than the one it was given")

    def claims(server, method):
        token = (sent(server, method) or "").removeprefix("Bearer ")
        return jwt.decode(token, verifier, algorithms=["RS256"], audience="example-mcp", issuer="https://gateway.example.com")

    subjects = set()
    keys = keys_of_one_owner()
    for key in keys:
        require(look(key, "none") == (True, True), "A server with no sign-in does not answer")
        said = claims("none", "tools/call")
        require(said["scope"] == "mcp:tools/call mcp:tools/look:call", f"Scope: {said['scope']}")
        require(said["exp"] - said["iat"] <= 60 and "@" not in json.dumps(said), f"Claims: {sorted(said)}")
        require(claims("none", "tools/list")["sub"] == said["sub"], "tools/list has another subject")
        subjects.add(said["sub"])
    require(len(subjects) == 2, "Two keys of one owner have one subject")

    # The README's table.
    for server in ("bearer", "oauth"):
        require(look(keys[0], server) == (True, True), f"{server} does not answer")
        for method in ("tools/list", "tools/call"):
            require(sent(server, method) == f"Bearer {server}-own", f"{server}, {method}: sent {(sent(server, method) or 'nothing')[:20]}")
    require(look(keys[0], "header") == (True, True), "header does not answer")
    require(sent("header", header="x-api-key") == "header-own", "header was not sent its own key")
    claims("header", "tools/call")
    require(look(keys[0], "strict") == (False, False), "A server that refuses unknown tokens still answers: update the README")

    ungranted = admin("/key/generate", {"user_id": "owner"})["key"]
    seen.clear()
    require(look(ungranted, "none") == (False, False) and not seen, "A key without the server reaches it")


def check_unsigned():
    require(json.loads(request(PROXY + "/.well-known/jwks.json")[1]) == {"keys": []}, "A gateway without the signer serves a key")
    key = admin("/key/generate", {"object_permission": {"mcp_servers": list(SERVERS)}})["key"]
    for server in ("none", "strict"):
        require(look(key, server) == (True, True) and sent(server) is None, f"{server} without the signer")


def main():
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 9200), Servers).serve_forever, daemon=True).start()
    for config, check in (("signer", check_signed), ("unsigned", check_unsigned)):
        proxy = start(f"/render/{config}.yaml")
        try:
            check()
        finally:
            proxy.terminate()
            proxy.wait(timeout=30)
    print("Signer tests passed")


if __name__ == "__main__":
    main()
