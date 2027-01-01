"""Local stand-ins for the providers, with request counts.

Anthropic is counted per key. The others answer under /openai, /openrouter, /elevenlabs and
/typesafe, and are counted per provider."""
import collections
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

hits = collections.Counter()
capped = set()
last = {}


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
        self.output(200, last if self.path == "/_last" else dict(hits))

    def other_provider(self, provider, raw):
        """One provider that is not Anthropic: the smallest answer that LiteLLM accepts."""
        hits[provider] += 1
        if provider in capped:
            self.output(429, {"error": {"message": "You exceeded your current quota", "type": "insufficient_quota", "code": "insufficient_quota"}})
            return
        if self.path.endswith("/chat/completions"):
            self.output(200, {
                "id": "c", "object": "chat.completion", "created": 1, "model": "m",
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": provider}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            })
        elif self.path.endswith("/responses"):  # how LiteLLM asks OpenAI for an answer to /v1/messages
            self.output(200, {
                "id": "r", "object": "response", "created_at": 1, "status": "completed", "model": "m", "error": None,
                "output": [{"id": "o", "type": "message", "role": "assistant", "status": "completed",
                            "content": [{"type": "output_text", "text": provider, "annotations": []}]}],
                "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
                "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
            })
        elif self.path.endswith("/embeddings"):
            self.output(200, {
                "object": "list", "model": "m", "data": [{"object": "embedding", "index": 0, "embedding": [0.5, 0.25]}],
                "usage": {"prompt_tokens": 1, "total_tokens": 1},
            })
        elif self.path.endswith("/audio/speech"):
            last.clear()
            last.update(json.loads(raw))
            self.output(200, b"sound", "audio/mpeg")
        elif self.path.endswith("/speech-to-text"):
            self.output(200, {"text": provider, "language_code": "en", "words": []})
        else:
            self.output(404, {"error": {"message": f"The stand-in has no {self.path}"}})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length", 0)))
        provider = self.path.split("/")[1]
        if provider in ("openai", "openrouter", "elevenlabs", "typesafe"):
            self.other_provider(provider, raw)
            return
        body = json.loads(raw)
        if self.path == "/_set":
            hits.clear()
            capped.clear()
            capped.update(body)
            last.clear()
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
        last.clear()
        last.update(body)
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
