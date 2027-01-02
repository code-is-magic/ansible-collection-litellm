# SPDX-License-Identifier: GPL-3.0-or-later
"""A made-up MCP server that answers only to its own bearer token."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

ANSWERS = {
    "initialize": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "boot", "version": "1"}},
    "tools/list": {"tools": [{"name": "search", "inputSchema": {"type": "object"}}]},
    "tools/call": {
        "content": [{"type": "text", "text": "BOOT-PRIVATE-ANSWER"}],
        "structuredContent": {"threads": ["BOOT-PRIVATE-ANSWER"] * 3},
    },
}


class Server(BaseHTTPRequestHandler):
    def do_POST(self):
        call = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)))
        status, answer = 202, {}
        if self.headers.get("authorization") != "Bearer " + os.environ["OWN_TOKEN"]:
            status = 401
        elif "id" in call:
            status, answer = 200, {"jsonrpc": "2.0", "id": call["id"], "result": ANSWERS.get(call["method"], {})}
        body = json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("0.0.0.0", 9200), Server).serve_forever()
