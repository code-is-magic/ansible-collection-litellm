"""Exercise the rendered router against a local Anthropic stand-in, without internet."""
import json
import logging
import subprocess
import sys
import time
import typing
import urllib.error
import urllib.request

LOG = "/tmp/litellm.log"


def request(url, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"content-type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def log_tail():
    with open(LOG, encoding="utf-8") as log:
        return log.read()[-3000:]


def names(annotation):
    """The strings of a Literal, however deep it sits in a List or Optional."""
    if isinstance(annotation, str):
        return {annotation}
    return set().union(*(names(part) for part in typing.get_args(annotation)))


def start(config):
    with open(LOG, "w", encoding="utf-8") as log:
        process = subprocess.Popen(["litellm", "--config", config, "--port", "4000"], stdout=log, stderr=subprocess.STDOUT)
    for attempt in range(180):  # one a second
        if process.poll() is not None:
            raise RuntimeError("LiteLLM exited before becoming ready:\n" + log_tail())
        try:
            if request("http://127.0.0.1:4000/health/liveliness")[0] == 200:
                return process
        except OSError as error:
            logging.debug("Proxy not ready, attempt %s: %s", attempt, error)
        time.sleep(1)
    process.terminate()
    raise RuntimeError("LiteLLM did not become ready within 180 seconds:\n" + log_tail())


def answer(path, stream, text):
    """The assistant's text of a complete answer; raises when the answer is an error or cut off."""
    if not stream:
        reply = json.loads(text)
        return reply["content"][0]["text"] if path == "/v1/messages" else reply["choices"][0]["message"]["content"]
    data = [line[6:] for line in text.splitlines() if line.startswith("data: ")]
    ended = data[-1] == "[DONE]"
    events = [json.loads(item) for item in data if item != "[DONE]"]
    require(not any("error" in event for event in events), f"Error inside a stream of {path}: {text[-500:]}")
    if path == "/v1/messages":
        require(events[-1]["type"] == "message_stop", f"Stream of {path} was cut off: {text[-500:]}")
        return "".join(event["delta"].get("text", "") for event in events if event["type"] == "content_block_delta")
    require(ended, f"Stream of {path} was cut off: {text[-500:]}")
    return "".join(choice["delta"].get("content") or "" for event in events for choice in event["choices"])


def run_case(capped, path, model, stream, count, text="hi", cached=False):
    upstream = "http://127.0.0.1:9100"
    request(upstream + "/_set", capped)
    last = ""
    for number in range(count):
        body = {"model": model, "max_tokens": 5, "stream": stream, "messages": [{"role": "user", "content": text}]}
        if cached:
            # More than 1024 tokens and an explicit Anthropic cache breakpoint.
            body["system"] = [{"type": "text", "text": "cacheable words " * 2000, "cache_control": {"type": "ephemeral"}}]
        status, last = request("http://127.0.0.1:4000" + path, body, {"Authorization": "Bearer sk-pool-test"})
        where = f"{path}, {model}, stream={stream}, capped={capped}, number {number}: {status} {last[-500:]}"
        if len(capped) == 2 or text == "BAD":
            require(status == 400, f"Expected a refusal in {where}")
        else:
            require(status == 200 and answer(path, stream, last) == "ok", f"Expected an answer in {where}")
    hits = json.loads(request(upstream + "/")[1])
    return hits, last


UPSTREAM = "http://127.0.0.1:9100"
PROXY = "http://127.0.0.1:4000"


def ask(path, body, key="sk-pool-test", headers=None):
    return request(PROXY + path, body, {"Authorization": f"Bearer {key}", **(headers or {})})


def transcribe(model):
    """A multipart upload, which urllib does not build itself."""
    parts = (
        f'--cut\r\ncontent-disposition: form-data; name="model"\r\n\r\n{model}\r\n'
        '--cut\r\ncontent-disposition: form-data; name="file"; filename="a.wav"\r\ncontent-type: audio/wav\r\n\r\nsound\r\n--cut--\r\n'
    )
    req = urllib.request.Request(PROXY + "/v1/audio/transcriptions", data=parts.encode(), headers={
        "Authorization": "Bearer sk-pool-test", "content-type": "multipart/form-data; boundary=cut"})
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def check_fallbacks():
    """Each kind of request moves to its alias's backups, in order, as providers go down."""
    hello = {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 5}
    status, text = ask("/key/generate", {"models": ["ordered", "ordered-openai"]})
    require(status == 200, f"No limited key: {status} {text}")
    limited = json.loads(text)["key"]
    for down, expected in ((["k1", "k2"], "openai"), (["k1", "k2", "openai"], "openrouter")):
        request(UPSTREAM + "/_set", down)
        status, text = ask("/v1/chat/completions", {"model": "ordered", **hello})
        require(status == 200 and answer("/v1/chat/completions", False, text) == expected, f"{down} down, wanted {expected}: {status} {text}")
        # A key gets only the backups that it may call, here the first.
        status, text = ask("/v1/chat/completions", {"model": "ordered", **hello}, limited)
        require((status == 200) == (expected == "openai"), f"{down} down, a limited key: {status} {text}")
        status, text = ask("/v1/messages", {"model": "ordered", **hello})
        require(status == 200 and answer("/v1/messages", False, text) == expected, f"Messages, {down} down: {status} {text}")
    # Aliases that name each other must end when everything is down.
    request(UPSTREAM + "/_set", ["k1", "k2", "openai", "openrouter"])
    status, text = ask("/v1/chat/completions", {"model": "chat", **hello})
    hits = json.loads(request(UPSTREAM + "/")[1])
    require(status >= 400 and sum(hits.values()) < 60, f"All down: {status}, {hits}")

    # LiteLLM sends pictures to OpenRouter's own address only, which is out of reach here: the attempt counts.
    request(UPSTREAM + "/_set", ["openai"])
    status, text = ask("/v1/images/generations", {"model": "image", "prompt": "x"})
    hits = json.loads(request(UPSTREAM + "/")[1])
    require(hits.get("openai", 0) > 0 and "Fallback to image-openrouter also failed" in text and "OpenrouterException" in text,
            f"The image backup was not tried: {status} {text} {hits}")

    question = {"input": "x", "questions": [{"type": "predicate", "name": "q", "instructions": "Is it?"}]}
    for down, backup, call, accepted in (
        ("openai", "openrouter", lambda: ask("/v1/embeddings", {"model": "embed", "input": "x"}), True),
        ("elevenlabs", "openai", lambda: ask("/v1/audio/speech", {"model": "speech", "input": "x", "voice": "vendor-voice-id"}), True),
        ("openai", "elevenlabs", lambda: transcribe("transcribe"), True),
        # The stand-in does not speak this protocol: that the backup was asked is what counts.
        ("typesafe", "openrouter", lambda: ask("/v1/decisions", {"model": "decide", **question}), False),
    ):
        request(UPSTREAM + "/_set", [down])
        status, text = call()
        hits = json.loads(request(UPSTREAM + "/")[1])
        require(hits.get(down, 0) > 0 and hits.get(backup, 0) > 0 and (status == 200 or not accepted),
                f"{down} down, wanted {backup}: {status} {text[-500:]} {hits}")
        if backup == "openai":
            voice = json.loads(request(UPSTREAM + "/_last")[1]).get("voice")
            require(voice == "marin", f"The speech backup got the voice {voice}")


def check_sessions():
    """A session stays on one key, and is answered by the other while that is capped; others are shared."""
    def send(count, session=None):
        for number in range(count):
            status, text = ask("/v1/messages", {"model": "cheap", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]},
                               headers={"x-litellm-session-id": session} if session else None)
            require(status == 200, f"Session {session}, number {number}: {status} {text}")
        return json.loads(request(UPSTREAM + "/")[1])

    request(UPSTREAM + "/_set", [])
    hits = send(100)
    require(hits.get("k1", 0) >= 15 and hits.get("k2", 0) >= 15, f"Requests without a session were not shared: {hits}")
    request(UPSTREAM + "/_set", [])
    hits = send(30, "one")
    require(len(hits) == 1, f"A session changed key: {hits}")
    pinned = next(iter(hits))
    request(UPSTREAM + "/_set", [pinned])
    hits = send(20, "one")
    # The role's README says so. If this fails because the session moved, LiteLLM got better: update it.
    require(len(hits) == 2 and set(hits.values()) == {20}, f"A capped session: wanted one refusal and one answer each: {hits}")

    def ttls():
        found = []

        def walk(value):
            if isinstance(value, dict):
                if "cache_control" in value:
                    found.append(value["cache_control"].get("ttl", "5m"))
                for item in value.values():
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)
        walk(json.loads(request(UPSTREAM + "/_last")[1]))
        return set(found)

    body = {"model": "cheap", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}
    for path in ("/v1/messages", "/v1/chat/completions"):
        system = {"system": "words"} if path == "/v1/messages" else {}
        request(UPSTREAM + "/_set", [])  # also forgets the last request
        status, text = ask(path, {**body, **system})
        require(status == 200, f"{path}: {status} {text}")
        require(ttls() == {"1h"}, f"{path}: an unmarked request was sent with {ttls()}")
    request(UPSTREAM + "/_set", [])
    status, text = ask("/v1/messages", {**body, "system": [{"type": "text", "text": "words", "cache_control": {"type": "ephemeral"}}]})
    require(status == 200, f"Marked by the client: {status} {text}")
    require(ttls() == {"5m"}, f"A client's own marks became {ttls()}")


def main():
    # Compare the role's one allowlist with the Literal in the actual image.
    from litellm.types.router import OptionalPreCallChecks
    with open("/allowed.yml", encoding="utf-8") as source:
        allowed = {line.strip()[2:] for line in source if line.strip().startswith("- ")}
    image_checks = names(OptionalPreCallChecks)
    require(allowed == image_checks, f"Pre-call check names differ from the image: role {sorted(allowed)}, image {sorted(image_checks)}")
    fake = subprocess.Popen([sys.executable, "/pool/fake.py"])
    proxy = None
    try:
        proxy = start("/render/config.yaml")
        for model in ("cheap", "anthropic/claude-haiku-5-5"):
            hits = run_case([], "/v1/chat/completions", model, False, 100)[0]
            # P(one key receives fewer than 15 of 100 fair independent choices) < 2e-13.
            require(hits.get("k1", 0) >= 15 and hits.get("k2", 0) >= 15, f"Load was not shared for {model}: {hits}")
            for path in ("/v1/chat/completions", "/v1/messages"):
                for stream in (False, True):
                    for capped in (["k1"], ["k2"]):
                        hits = run_case(capped, path, model, stream, 30)[0]
                        require(sum(hits.values()) >= 30 and hits.get(capped[0], 0) > 0, f"No failover observed: {hits}")
        for path in ("/v1/chat/completions", "/v1/messages"):
            hits, body = run_case(["k1", "k2"], path, "cheap", False, 1)
            require("usage limits" in body and hits.get("k1") == 1 and hits.get("k2") == 1, f"All-capped result or counts wrong: {hits}")
            hits, body = run_case([], path, "cheap", False, 1, text="BAD")
            require("malformed marker" in body and hits.get("k1") == 1 and hits.get("k2") == 1, f"Malformed result or counts wrong: {hits}")
        proxy.terminate()
        proxy.wait(timeout=30)
        proxy = start("/render/cached.yaml")
        # The router remembers the deployment after it has answered, so the first few may still move.
        run_case([], "/v1/messages", "cheap", False, 3, cached=True)
        time.sleep(2)
        hits = run_case([], "/v1/messages", "cheap", False, 30, cached=True)[0]
        # By chance alone all 30 would meet one key in 2 of 1,000,000,000 runs.
        require(len(hits) == 1 and sum(hits.values()) == 30, f"Cached prompt changed deployment: {hits}")
        proxy.terminate()
        proxy.wait(timeout=30)
        proxy = start("/render/sessions.yaml")
        check_sessions()
        check_fallbacks()
        print("Pool proxy tests passed")
    finally:
        for process in (proxy, fake):
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)


if __name__ == "__main__":
    main()
