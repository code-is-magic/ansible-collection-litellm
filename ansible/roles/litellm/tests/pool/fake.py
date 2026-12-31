"""A local Anthropic Messages endpoint with per-key request counts."""
import collections
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

hits = collections.Counter()
capped = set()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def output(self, status, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def refuse(self, message):
        self.output(400, {"type": "error", "error": {"type": "invalid_request_error", "message": message}})

    def do_GET(self):
        self.output(200, dict(hits))

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))))
        if self.path == "/_set":
            hits.clear()
            capped.clear()
            capped.update(body)
            self.output(200, {})
            return
        key = self.headers.get("x-api-key", "?")
        hits[key] += 1
        if key in capped:
            self.refuse("You have reached your specified API usage limits. You will regain access on 2027-01-01 at 00:00 UTC.")
            return
        if "BAD" in json.dumps(body["messages"]):
            self.refuse("messages: malformed marker")
            return
        message = {
            "id": "m", "type": "message", "role": "assistant", "model": body["model"],
            "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 3, "output_tokens": 1},
        }
        if not body.get("stream"):
            self.output(200, message)
            return
        events = [
            ("message_start", {"message": {**message, "content": [], "stop_reason": None}}),
            ("content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}),
            ("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": "ok"}}),
            ("content_block_stop", {"index": 0}),
            ("message_delta", {"delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 1}}),
            ("message_stop", {}),
        ]
        data = "".join(f"event: {name}\ndata: {json.dumps({'type': name, **event})}\n\n" for name, event in events)
        self.output(200, data.encode(), "text/event-stream")


ThreadingHTTPServer(("127.0.0.1", 9100), Handler).serve_forever()
