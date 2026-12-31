"""Exercise the rendered router against a local Anthropic stand-in, without internet."""
import collections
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
    for _ in range(180):
        if process.poll() is not None:
            raise RuntimeError("LiteLLM exited before becoming ready:\n" + log_tail())
        try:
            if request("http://127.0.0.1:4000/health/liveliness")[0] == 200:
                return process
        except OSError as error:
            logging.debug("Proxy not ready: %s", error)
        time.sleep(1)
    process.terminate()
    raise RuntimeError("LiteLLM did not become ready within 180 seconds:\n" + log_tail())


def run_case(capped, path, model, stream, count, text="hi", cached=False):
    upstream = "http://127.0.0.1:9100"
    request(upstream + "/_set", capped)
    statuses = collections.Counter()
    last = ""
    for _ in range(count):
        body = {"model": model, "max_tokens": 5, "stream": stream, "messages": [{"role": "user", "content": text}]}
        if cached:
            # More than 1024 tokens and an explicit Anthropic cache breakpoint.
            body["system"] = [{"type": "text", "text": "cacheable words " * 2000, "cache_control": {"type": "ephemeral"}}]
        status, last = request("http://127.0.0.1:4000" + path, body, {"Authorization": "Bearer sk-pool-test"})
        statuses[status] += 1
        if not capped and text != "BAD":
            require(status == 200 and "ok" in last, f"Unexpected response in {path}, {model}, stream={stream}: {status}")
        elif len(capped) == 1:
            require(status == 200 and "ok" in last and "usage limits" not in last, f"Capped-key failover failed: {path}, {model}, stream={stream}")
    hits = json.loads(request(upstream + "/")[1])
    return statuses, hits, last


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
            _, hits, _ = run_case([], "/v1/chat/completions", model, False, 100)
            # P(one key receives fewer than 15 of 100 fair independent choices) < 2e-13.
            require(hits.get("k1", 0) >= 15 and hits.get("k2", 0) >= 15, f"Load was not shared for {model}: {hits}")
            for path in ("/v1/chat/completions", "/v1/messages"):
                for stream in (False, True):
                    for capped in (["k1"], ["k2"]):
                        _, hits, _ = run_case(capped, path, model, stream, 30)
                        require(sum(hits.values()) >= 30 and hits.get(capped[0], 0) > 0, f"No failover observed: {hits}")
        for path in ("/v1/chat/completions", "/v1/messages"):
            _, hits, body = run_case(["k1", "k2"], path, "cheap", False, 1)
            require("usage limits" in body and hits.get("k1") == 1 and hits.get("k2") == 1, f"All-capped result or counts wrong: {hits}")
            _, hits, body = run_case([], path, "cheap", False, 1, text="BAD")
            require("malformed marker" in body and hits.get("k1") == 1 and hits.get("k2") == 1, f"Malformed result or counts wrong: {hits}")
        proxy.terminate()
        proxy.wait(timeout=30)
        proxy = start("/render/cached.yaml")
        # The router remembers the deployment after it has answered, so the first few may still move.
        run_case([], "/v1/messages", "cheap", False, 3, cached=True)
        time.sleep(2)
        _, hits, _ = run_case([], "/v1/messages", "cheap", False, 30, cached=True)
        # By chance alone all 30 would meet one key in 2 of 1,000,000,000 runs.
        require(len(hits) == 1 and sum(hits.values()) == 30, f"Cached prompt changed deployment: {hits}")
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
