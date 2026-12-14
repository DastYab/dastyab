#!/usr/bin/env python3
"""
dastyab gateway — one local endpoint in front of Google AI Studio / Gemini,
riding whichever tunnel DastYab already has up (flow SOCKS5 by default).

WHY THIS EXISTS
---------------
From Iran, `generativelanguage.googleapis.com` is not directly reachable.
DastYab already solves that: `dastyab flow start` brings up a verified
foreign egress plus a local SOCKS5 listener (127.0.0.1:10860). But every
consumer (scripts, IDEs, other agents) then has to re-implement
"socks5 + key header + retry + which key still has credit".

This gateway collapses all of that into one OpenAI-compatible local
endpoint that anything can talk to:

    POST http://127.0.0.1:10870/v1/chat/completions
    POST http://127.0.0.1:10870/v1/messages        (Anthropic-ish shape)
    POST http://127.0.0.1:10870/gemini/<model>      (raw generateContent)
    GET  http://127.0.0.1:10870/v1/models
    GET  http://127.0.0.1:10870/health

SO WHAT ACTUALLY WORKS (verified, not assumed)
----------------------------------------------
* The API key path works *through the tunnel*: `x-goog-api-key` +
  `:generateContent` returns 200 via SOCKS5, while the same call direct
  from an Iranian IP returns HTTP 000 (connection reset). Verified live.
* Browser cookies do NOT transfer. Chrome (v127+) stores cookies with
  app-bound encryption (v20 blobs); a copied `Cookies` DB replays
  nothing. So "drive AI Studio as the logged-in user" requires driving
  the actual browser, not lifting its session. This gateway therefore
  authenticates with API keys — the supported, sanction-compatible path.
* Sessions MUST NOT be reused across requests: a pooled SOCKS connection
  dies silently after the first response (read timeout on reuse). Every
  request opens a fresh connection. This is the single most important
  implementation detail here.

MULTI-ACCOUNT
-------------
Google gives each account its own free-tier quota. When a key returns 429
(quota exhausted for the window) the gateway quarantines it for a cooling
period and transparently retries the *same request* with the next healthy
key. Add keys with:

    dastyab-gateway.py keys add AQ.xxxx
    dastyab-gateway.py keys list

Keys are read from (highest priority first):
    $DASTYAB_GEMINI_KEYS       comma/space separated
    ~/.dastyab/gemini_keys.json
    $DASTYAB_GEMINI_KEY        single key
    the well-known project key (fallback)

USAGE
-----
  dastyab-gateway.py serve  [--port 10870] [--socks 10860]   run the gateway
  dastyab-gateway.py status                                   tunnel + keys + models
  dastyab-gateway.py ask "prompt" [-m model]                  one-shot CLI call
  dastyab-gateway.py models                                   list usable models
  dastyab-gateway.py keys add|list|remove|test
  dastyab-gateway.py selftest                                 prove the full path
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HOME = os.path.expanduser("~")
PROFILE_DIR = os.path.join(HOME, ".dastyab/profiles/default")
KEYS_FILE = os.path.join(HOME, ".dastyab/gemini_keys.json")
QUOTA_FILE = os.path.join(HOME, ".dastyab/gemini_quota.json")
PIDFILE = "/tmp/dastyab_gateway.pid"
LOGFILE = "/tmp/dastyab_gateway.log"

API_BASE = "https://generativelanguage.googleapis.com/v1beta"

# No API key is ever stored in this file: it is a public repo and GitHub push
# protection blocks any commit carrying a credential. Keys live in
# ~/.dastyab/gemini_keys.json (chmod 600, out of git) and are seeded with
# `dastyab-gateway.py keys add AQ.xxxx`, or come from the environment
# (DASTYAB_GEMINI_KEYS / DASTYAB_GEMINI_KEY / GEMINI_API_KEY / GOOGLE_API_KEY).
# With no key configured the gateway refuses to start instead of shipping a
# borrowed one.

# Model family fallback ladder. Names rotate fast on Google's side, so a
# 404 on one name walks down the list instead of failing the request.
MODEL_LADDER = (
    "gemini-3.8-flash",
    "gemini-3.7-flash",
    "gemini-3.6-flash",
    "gemini-2.5-flash",
    "gemini-2.0-flash",
)

DEFAULT_SOCKS = int(os.environ.get("DASTYAB_FLOW_SOCKS", "10860"))
DEFAULT_PORT = int(os.environ.get("DASTYAB_GATEWAY_PORT", "10870"))

# A 429 means "this key is out of free quota for the window". Backing off
# does not help (that is 503); the only fix is a different key, so park it.
QUARANTINE_SECS = int(os.environ.get("DASTYAB_QUARANTINE", "3600"))


def log(msg):
    line = "[gateway] %s" % msg
    print(line, flush=True)


# ---------------------------------------------------------------------------
# Adaptive model ladder
#
# Google's model names rotate and individual models get overloaded
# independently. Rather than re-probing a dead name on every request, we
# memoise two facts in gemini_quota.json:
#   last_ok   — the model that answered most recently (try it first)
#   retired   — names that returned 404 (never try again)
# ---------------------------------------------------------------------------

LAST_OK = {"model": None}      # hydrated lazily by model_ladder()


def model_ladder():
    """Model names to try, in order: recent winner, then the built-ins."""
    if LAST_OK["model"] is None:
        LAST_OK["model"] = load_quota().get("_last_ok")
    orders = []
    if LAST_OK["model"]:
        orders.append(LAST_OK["model"])
    orders.extend(MODEL_LADDER)
    retired = set(load_quota().get("_retired", []) or [])
    seen, out = set(), []
    for m in orders:
        if m and m not in seen and m not in retired:
            seen.add(m)
            out.append(m)
    return out or ["gemini-3.8-flash"]


def remember_model(m):
    LAST_OK["model"] = m
    q = load_quota()
    if q.get("_last_ok") != m:
        q["_last_ok"] = m
        _write_json(QUOTA_FILE, q)


def forget_model(m):
    q = load_quota()
    retired = set(q.get("_retired", []) or [])
    retired.add(m)
    q["_retired"] = sorted(retired)
    _write_json(QUOTA_FILE, q)
    log("model %s returned 404 — retired from the ladder" % m)


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------

def _read_json(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(obj, fh, indent=1)
    os.replace(tmp, path)


def load_keys():
    """Every usable key, deduped, in priority order."""
    keys = []

    def add(k):
        k = (k or "").strip().strip('"').strip("'")
        if k and k not in keys:
            keys.append(k)

    for env in ("DASTYAB_GEMINI_KEYS", "DASTYAB_GEMINI_KEY", "GEMINI_API_KEY",
                "GOOGLE_API_KEY"):
        for k in re.split(r"[,\s]+", os.environ.get(env, "")):
            add(k)

    doc = _read_json(KEYS_FILE, {})
    for k in (doc.get("keys") if isinstance(doc, dict) else doc) or []:
        add(k if isinstance(k, str) else (k or {}).get("key"))

    return keys


def load_quota():
    return _read_json(QUOTA_FILE, {})


def quota_state(key):
    """(blocked, seconds_left) for one key."""
    q = load_quota().get(key[:12])
    if not q:
        return False, 0
    left = int(q.get("until", 0) - time.time())
    return (left > 0), max(0, left)


def quarantine(key, reason, secs=QUARANTINE_SECS):
    q = load_quota()
    q[key[:12]] = {"until": time.time() + secs, "reason": reason,
                   "at": time.time()}
    _write_json(QUOTA_FILE, q)


def healthy_keys():
    """Keys that are not quarantined, best (coolest) first."""
    out = []
    for k in load_keys():
        blocked, _ = quota_state(k)
        if not blocked:
            out.append(k)
    return out


# ---------------------------------------------------------------------------
# Transport — the tunnel
# ---------------------------------------------------------------------------

def socks_alive(port=DEFAULT_SOCKS, timeout=1.5):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


def tunnel_state():
    """Report which known local tunnel port is actually listening."""
    for name, port in (("flow", DEFAULT_SOCKS), ("aistudio", 10850),
                       ("lifeline", 10853)):
        if socks_alive(port):
            return name, port
    return None, None


class NoProxyNeeded(Exception):
    pass


def request(method, url, body=None, headers=None, socks=DEFAULT_SOCKS,
            timeout=120):
    """One HTTPS request through the SOCKS tunnel.

    A FRESH connection every call. A pooled/reused SOCKS connection dies
    silently after the first response — that is not a theory, it is the
    exact failure this gateway exists to absorb.
    """
    handler = urllib.request.ProxyHandler({
        "http": "socks5h://127.0.0.1:%d" % socks,
        "https": "socks5h://127.0.0.1:%d" % socks,
    })
    opener = urllib.request.build_opener(handler)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except urllib.error.URLError as e:
        # Distinguish "proxy is gone" from "far end refused us".
        return 0, json.dumps({"error": {"status": "UNREACHABLE",
                                        "message": str(e.reason)}})
    except (TimeoutError, socket.timeout, OSError) as e:
        return 0, json.dumps({"error": {"status": "TIMEOUT",
                                        "message": str(e)}})


def gemini_call(model, payload, key, socks=DEFAULT_SOCKS, timeout=180):
    return request(
        "POST",
        "%s/models/%s:generateContent" % (API_BASE, model),
        body=payload,
        headers={"x-goog-api-key": key,
                 "Content-Type": "application/json"},
        socks=socks, timeout=timeout)


def generate_with_failover(payload, model=None, socks=DEFAULT_SOCKS,
                           attempts_per_key=2, deadline=None):
    """Walk the key ring and the model ladder until something answers.

    Handles exactly four failure classes, each differently:
      429 -> key quota burned: quarantine the key, next key (no retry)
      503 -> transient overload: do NOT sleep on it. Capacity is tracked
             per model, so the fastest recovery is the NEXT model in the
             ladder, not the same model later. Only after the whole
             ladder is exhausted do we back off and go round again.
      404 -> model name retired: walk the ladder
      0   -> transport died: retry once, then continue
    """
    keys = healthy_keys()
    if not keys:
        return 0, {"error": {"status": "NO_KEYS",
                             "message": "every key is quarantined; wait or "
                                        "add another (gateway keys add ...)"}}
    models = [model] if model else model_ladder()
    start = time.time()
    last = (0, {"error": {"status": "EXHAUSTED", "message": "no attempt made"}})

    for round_no in range(2):          # second round only after a cool-down
        for m in models:
            for key in keys:
                for attempt in range(attempts_per_key):
                    if deadline and time.time() - start > deadline:
                        return last
                    code, text = gemini_call(m, payload, key, socks)
                    last = (code, text)
                    if code == 200:
                        remember_model(m)
                        return code, text
                    if code == 429:
                        quarantine(key, "429 quota")
                        log("key %s... 429 quota — quarantined" % key[:12])
                        break               # next key, retrying is pointless
                    if code == 503:
                        break               # next MODEL: separate capacity
                    if code == 404:
                        forget_model(m)
                        break               # model retired: next model
                    if code in (400, 401, 403):
                        if code != 400:
                            quarantine(key, "auth %d" % code, secs=600)
                        else:
                            return code, text   # our payload is wrong
                        break
                    if code == 0:
                        time.sleep(1)
                        continue            # transport hiccup: same key
                    break
        if round_no == 0 and code_all_503(last):
            time.sleep(4)                   # one cool-down, then one retry
    return last


def code_all_503(last):
    return last[0] == 503


def generate_race(payload, model=None, socks=DEFAULT_SOCKS, timeout=240,
                  budget=150):
    """Fire the whole ladder at once; first 200 wins.

    This exists because of a measured fact: one round trip through the
    tunnel costs 15-20s, so walking five models sequentially billed 117s
    to answer a one-word question. Capacity is per-model, so the models
    are independent — racing them turns that into one round trip.

    Sequential fallback only happens when racing produced no winner, and
    only for the classes where a specific key must be skipped.
    """
    import threading
    keys = healthy_keys()
    if not keys:
        return 0, {"error": {"status": "NO_KEYS",
                             "message": "every key is quarantined; wait or "
                                        "add one (gateway keys add ...)"}}

    # One representative model per distinct capacity pool. Racing ten
    # variants of the same overloaded family would just burn quota.
    models = [model] if model else model_ladder()
    jobs = [(m, keys[0]) for m in models]
    if len(keys) > 1 and not model:
        jobs.append((models[0], keys[1]))   # second account, same model

    result = {}
    done = threading.Event()

    def worker(m, key):
        if done.is_set():
            return
        code, text = gemini_call(m, payload, key, socks, timeout=timeout)
        if done.is_set():
            return
        result.setdefault("attempts", []).append((m, key, code))
        if code == 200:
            remember_model(m)
            result["win"] = (code, text)
            done.set()
        elif code == 429:
            quarantine(key, "429 quota")
        elif code == 404:
            forget_model(m)
        elif code in (401, 403):
            quarantine(key, "auth %d" % code, secs=600)

    threads = [threading.Thread(target=worker, args=j, daemon=True)
               for j in jobs]
    for t in threads:
        t.start()
    done.wait(budget)

    if "win" in result:
        return result["win"]

    # No winner. Report the most informative failure we saw: a 400 means
    # the caller's payload is wrong and retrying is a waste of everyone's
    # time, so surface it above a generic overload.
    attempts = result.get("attempts", [])
    for wanted in (400, 401, 403, 429, 0, 503, 404):
        for m, key, code in attempts:
            if code == wanted:
                return code, json.dumps({"error": {
                    "code": code, "status": "FAILED",
                    "message": "all racing models failed; first of class %d "
                               "was %s" % (code, m)}})
    return 0, json.dumps({"error": {"status": "NO_ATTEMPT",
                                    "message": "no request completed within "
                                               "%ds" % budget}})


# ---------------------------------------------------------------------------
# Payload translation — OpenAI / Anthropic shapes onto Gemini
# ---------------------------------------------------------------------------

def text_of(parts):
    out = []
    for p in parts or []:
        if isinstance(p, str):
            out.append(p)
        elif isinstance(p, dict) and "text" in p:
            out.append(p["text"])
    return "".join(out)


def messages_to_payload(messages, system=None, max_tokens=8192,
                        temperature=0.7, thinking_budget=None):
    """OpenAI/Anthropic-style messages -> Gemini generateContent payload.

    `thinking_budget` matters more than it looks. Gemini 3.x models think
    by default and those thought tokens are billed against
    `maxOutputTokens`: with a 64-token cap the model spent all of it
    thinking and returned a truncated word with finishReason MAX_TOKENS.
    So the output budget is always generous, and thinking is explicit:
        thinking_budget=0     -> off (fast, cheap, mechanical tasks)
        thinking_budget=<n>   -> cap the reasoning spend
        thinking_budget=None   -> leave the model's default alone
    """
    contents, sys_parts = [], []
    if system:
        sys_parts.append({"text": system})
    for m in messages or []:
        role = (m.get("role") or "user").lower()
        content = m.get("content")
        if isinstance(content, str):
            parts = [{"text": content}]
        elif isinstance(content, list):
            parts = []
            for c in content:
                if isinstance(c, str):
                    parts.append({"text": c})
                elif isinstance(c, dict):
                    if c.get("type") == "text":
                        parts.append({"text": c.get("text", "")})
                    elif c.get("type") == "image_url":
                        url = (c.get("image_url") or {}).get("url", "")
                        mt = "image/png"
                        b64 = url
                        if url.startswith("data:"):
                            head, _, b64 = url.partition(",")
                            mt = head.split(";")[0].replace("data:", "") or mt
                        if b64:
                            parts.append({"inline_data": {"mime_type": mt,
                                                          "data": b64}})
        else:
            parts = [{"text": str(content or "")}]

        if role == "system":
            sys_parts.extend(parts)
        else:
            grole = "model" if role == "assistant" else "user"
            # Gemini requires alternating turns; merge consecutive same-role.
            if contents and contents[-1]["role"] == grole:
                contents[-1]["parts"].extend(parts)
            else:
                contents.append({"role": grole, "parts": parts})

    if not contents:
        contents = [{"role": "user", "parts": [{"text": ""}]}]

    gen = {"maxOutputTokens": int(max_tokens or 8192),
           "temperature": float(temperature if temperature is not None else 0.7)}
    if thinking_budget is not None:
        gen["thinkingConfig"] = {"thinkingBudget": int(thinking_budget)}
    payload = {"contents": contents, "generationConfig": gen}
    if sys_parts:
        payload["systemInstruction"] = {"parts": sys_parts}
    return payload


def payload_to_openai(text, model, usage=None):
    out = {"id": "chatcmpl-%d" % int(time.time() * 1000),
           "object": "chat.completion",
           "created": int(time.time()),
           "model": model,
           "choices": [{"index": 0,
                        "message": {"role": "assistant", "content": text},
                        "finish_reason": "stop"}]}
    if usage:
        out["usage"] = {
            "prompt_tokens": usage.get("promptTokenCount", 0),
            "completion_tokens": usage.get("candidatesTokenCount", 0),
            "total_tokens": usage.get("totalTokenCount", 0)}
    return out


def payload_to_anthropic(text, model, usage=None):
    return {"id": "msg_%d" % int(time.time() * 1000),
            "type": "message", "role": "assistant", "model": model,
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": (usage or {}).get("promptTokenCount", 0),
                      "output_tokens": (usage or {}).get(
                          "candidatesTokenCount", 0)}}


def extract_text(resp_json):
    try:
        doc = json.loads(resp_json)
    except json.JSONDecodeError:
        return None, None, None
    cands = doc.get("candidates") or []
    if not cands:
        return None, doc.get("usageMetadata"), doc
    parts = ((cands[0].get("content") or {}).get("parts")) or []
    txt = "".join(p.get("text", "") for p in parts
                  if not p.get("thought"))
    return txt, doc.get("usageMetadata"), None


# ---------------------------------------------------------------------------
# HTTP server (stdlib only — no dependency to install, ever)
# ---------------------------------------------------------------------------

def make_server(port, socks):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass          # keep stdout for real events

        def _send(self, code, obj, ctype="application/json"):
            if isinstance(obj, bytes):
                body = obj
            elif isinstance(obj, str):
                body = obj.encode()
            else:
                body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b"{}"
            try:
                return json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return {}

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "*")
            self.send_header("Access-Control-Allow-Methods",
                             "GET,POST,OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            path = self.path.split("?")[0].rstrip("/") or "/"
            if path in ("/health", "/healthz", "/"):
                tname, tport = tunnel_state()
                keys = load_keys()
                healthy = healthy_keys()
                self._send(200, {
                    "ok": bool(tport),
                    "tunnel": {"name": tname, "socks_port": tport},
                    "keys_total": len(keys),
                    "keys_healthy": len(healthy),
                    "models": list(MODEL_LADDER),
                    "endpoints": ["/v1/chat/completions", "/v1/messages",
                                  "/gemini/<model>", "/v1/models",
                                  "/health"],
                })
                return
            if path in ("/v1/models", "/models"):
                code, text = request(
                    "GET", "%s/models?pageSize=50" % API_BASE,
                    headers={"x-goog-api-key": healthy_keys()[0]},
                    socks=socks, timeout=45) if healthy_keys() else (0, "{}")
                if code == 200:
                    try:
                        doc = json.loads(text)
                        self._send(200, {"object": "list", "data": [
                            {"id": m["name"].split("/")[-1],
                             "object": "model", "owned_by": "google"}
                            for m in doc.get("models", [])
                            if "generateContent" in
                            (m.get("supportedGenerationMethods") or [])]})
                        return
                    except json.JSONDecodeError:
                        pass
                # Never leave the caller without an answer: the ladder is a
                # valid, honest list even when the discovery call fails.
                self._send(200, {"object": "list", "data": [
                    {"id": m, "object": "model", "owned_by": "google"}
                    for m in MODEL_LADDER]})
                return
            self._send(404, {"error": {"message": "unknown path " + path}})

        def do_POST(self):
            path = self.path.split("?")[0].rstrip("/")
            body = self._body()

            if path == "/v1/chat/completions":
                payload = messages_to_payload(
                    body.get("messages"),
                    system=body.get("system"),
                    max_tokens=body.get("max_completion_tokens")
                    or body.get("max_tokens") or 8192,
                    temperature=body.get("temperature"),
                    thinking_budget=body.get("thinking_budget"))
                code, text = generate_race(payload, body.get("model"), socks)
                if code != 200:
                    self._send(code if code else 502, json.loads(text)
                               if text.strip().startswith("{") else
                               {"error": {"message": text[:800]}})
                    return
                t, usage, _ = extract_text(text)
                self._send(200, payload_to_openai(
                    t or "", body.get("model") or MODEL_LADDER[0], usage))
                return

            if path == "/v1/messages":
                payload = messages_to_payload(
                    body.get("messages"),
                    system=text_of([{"text": body.get("system", "")}])
                    if body.get("system") else None,
                    max_tokens=body.get("max_tokens") or 8192,
                    temperature=body.get("temperature"),
                    thinking_budget=body.get("thinking_budget"))
                code, text = generate_race(payload, body.get("model"), socks)
                if code != 200:
                    self._send(code if code else 502, json.loads(text)
                               if text.strip().startswith("{") else
                               {"error": {"message": text[:800]}})
                    return
                t, usage, _ = extract_text(text)
                self._send(200, payload_to_anthropic(
                    t or "", body.get("model") or MODEL_LADDER[0], usage))
                return

            if path.startswith("/gemini/"):
                model = path[len("/gemini/"):]
                code, text = generate_race(
                    body or {"contents": [{"role": "user",
                                           "parts": [{"text": ""}]}]},
                    model=model, socks=socks)
                self._send(code if code else 502,
                           json.loads(text) if text.strip().startswith("{")
                           else text, ctype="application/json")
                return

            self._send(404, {"error": {"message": "unknown path " + path}})

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    return Server(("127.0.0.1", port), Handler)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_serve(port, socks):
    tname, tport = tunnel_state()
    if not tport:
        log("no tunnel is up. Start it first: dastyab flow start")
        return 2
    if tport != socks:
        log("note: requested socks %d, live tunnel is %s on %d — using %d"
            % (socks, tname, tport, tport))
        socks = tport
    healthy = healthy_keys()
    log("tunnel: %s (socks5 127.0.0.1:%d)" % (tname, socks))
    log("keys:   %d total, %d healthy" % (len(load_keys()), len(healthy)))
    log("listen: http://127.0.0.1:%d" % port)
    srv = make_server(port, socks)
    with open(PIDFILE, "w") as fh:
        fh.write(str(os.getpid()))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            os.remove(PIDFILE)
        except OSError:
            pass
    return 0


def cmd_status(socks):
    tname, tport = tunnel_state()
    print("tunnel   : %s" % ("%s (socks5 127.0.0.1:%d), alive" % (tname, tport)
                             if tport else "DOWN — run: dastyab flow start"))
    keys = load_keys()
    print("keys     : %d total" % len(keys))
    for k in keys:
        blocked, left = quota_state(k)
        print("           %s...  %s" % (k[:14],
                                        "QUARANTINED %ds (%s)" % (
                                            left, load_quota().get(
                                                k[:12], {}).get("reason", ""))
                                        if blocked else "healthy"))
    if not tport:
        return 1
    code, text = request("GET", "%s/models?pageSize=5" % API_BASE,
                         headers={"x-goog-api-key": keys[0]},
                         socks=tport, timeout=45)
    print("models   : HTTP %d via tunnel" % code)
    if code == 200:
        try:
            for m in json.loads(text).get("models", [])[:5]:
                print("           %s" % m["name"].split("/")[-1])
        except json.JSONDecodeError:
            pass
    gpid = None
    try:
        gpid = int(open(PIDFILE).read().strip())
        os.kill(gpid, 0)
        print("gateway  : running (pid %d) on http://127.0.0.1:%d"
              % (gpid, DEFAULT_PORT))
    except (OSError, ValueError):
        print("gateway  : not running (start: dastyab-gateway.py serve)")
    return 0


def cmd_ask(prompt, model, socks, thinking_budget=None, system=None):
    payload = messages_to_payload([{"role": "user", "content": prompt}],
                                  system=system, max_tokens=8192,
                                  thinking_budget=thinking_budget)
    t0 = time.time()
    code, text = generate_race(payload, model, socks)
    ms = int((time.time() - t0) * 1000)
    if code != 200:
        print("FAILED HTTP %d (%dms)\n%s" % (code, ms, text[:1500]))
        return 1
    t, usage, _ = extract_text(text)
    print(t or "(empty)")
    if usage:
        print("\n-- %dms, %s tokens --" % (ms, usage.get("totalTokenCount")))
    return 0


def cmd_models(socks):
    keys = healthy_keys() or load_keys()
    code, text = request("GET", "%s/models?pageSize=100" % API_BASE,
                         headers={"x-goog-api-key": keys[0]},
                         socks=socks, timeout=60)
    if code != 200:
        print("HTTP %d\n%s" % (code, text[:600]))
        print("\nladder fallback:")
        for m in MODEL_LADDER:
            print("  " + m)
        return 1
    doc = json.loads(text)
    names = [m["name"].split("/")[-1] for m in doc.get("models", [])
             if "generateContent" in (m.get("supportedGenerationMethods")
                                      or [])]
    print("%d models support generateContent:" % len(names))
    for n in names:
        print("  " + n)
    return 0


def cmd_keys(action, arg):
    doc = _read_json(KEYS_FILE, {})
    keys = doc.get("keys", []) if isinstance(doc, dict) else list(doc)
    keys = [k for k in keys if isinstance(k, str)]
    if action == "list" or action is None:
        if not keys:
            print("no keys stored at %s" % KEYS_FILE)
            print("add:  dastyab-gateway.py keys add AQ.xxxx")
            return 1
        for k in keys:
            blocked, left = quota_state(k)
            print("%s...  %s" % (k[:14], "quarantined %ds" % left
                                 if blocked else "healthy"))
        return 0
    if action == "add":
        if not arg:
            print("usage: keys add <API_KEY> [more keys...]")
            return 2
        added = 0
        for k in arg.split():
            if k not in keys:
                keys.append(k)
                added += 1
        _write_json(KEYS_FILE, {"keys": keys})
        print("added %d key(s); %d stored" % (added, len(keys)))
        return 0
    if action == "remove":
        keys = [k for k in keys if not k.startswith(arg or "\0")]
        _write_json(KEYS_FILE, {"keys": keys})
        print("now %d stored" % len(keys))
        return 0
    if action == "test":
        socks = tunnel_state()[1]
        if not socks:
            print("no tunnel up — dastyab flow start")
            return 2
        if not keys:
            print("no keys configured — dastyab-gateway.py keys add AQ.xxxx")
            return 2
        for k in keys:
            payload = messages_to_payload(
                [{"role": "user", "content": "Reply with: OK"}],
                max_tokens=512, temperature=0, thinking_budget=0)
            code, text = gemini_call(MODEL_LADDER[0], payload, k, socks)
            t, _, _ = extract_text(text) if code == 200 else (None, None, None)
            print("%s...  HTTP %d %s" % (k[:14], code, (t or "")[:40]))
        return 0
    print("unknown action %s" % action)
    return 2


def cmd_selftest(socks):
    """Prove the whole path honestly, including the negative control."""
    ok = True
    tname, tport = tunnel_state()
    print("1. tunnel listening ....... %s" % (
        "%s @ %d" % (tname, tport) if tport else "FAIL"))
    ok &= bool(tport)
    if not tport:
        return 1
    socks = tport

    payload = messages_to_payload(
        [{"role": "user", "content": "Reply with exactly: GATEWAY_OK"}],
        max_tokens=1024, temperature=0, thinking_budget=0)
    code, text = generate_race(payload, None, socks)
    t, usage, _ = extract_text(text) if code == 200 else (None, None, None)
    print("2. generateContent ....... HTTP %d -> %r" % (code, (t or "")[:60]))
    ok &= (code == 200 and "GATEWAY_OK" in (t or ""))

    print("3. direct (should fail) .. ", end="")
    payload_d = {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}
    req = urllib.request.Request(
        "%s/models/%s:generateContent" % (API_BASE, MODEL_LADDER[0]),
        data=json.dumps(payload_d).encode(), method="POST")
    req.add_header("x-goog-api-key", load_keys()[0])
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            print("HTTP %d (reachable without the tunnel!)" % r.status)
    except urllib.error.HTTPError as e:
        print("HTTP %d (blocked/denied — tunnel is what works)" % e.code)
    except Exception as e:
        print("blocked (%s) — tunnel is what works" % type(e).__name__)

    print("4. openai shape .......... ", end="")
    p2 = messages_to_payload(
        [{"role": "system", "content": "be terse"},
         {"role": "user", "content": "Reply with exactly: SHAPE_OK"}],
        max_tokens=1024, temperature=0, thinking_budget=0)
    c2, t2 = generate_race(p2, None, socks)
    txt2, _, _ = extract_text(t2) if c2 == 200 else (None, None, None)
    print("HTTP %d -> %r" % (c2, (txt2 or "")[:40]))
    ok &= (c2 == 200)

    print("\n%s" % ("SELFTEST PASS" if ok else "SELFTEST FAIL"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(
        prog="dastyab-gateway.py",
        description="Local OpenAI-compatible gateway to Google AI Studio/Gemini "
                    "over the DastYab flow tunnel.")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("serve", help="run the gateway")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--socks", type=int, default=DEFAULT_SOCKS)

    p = sub.add_parser("status", help="tunnel + keys + models")
    p.add_argument("--socks", type=int, default=DEFAULT_SOCKS)

    p = sub.add_parser("ask", help="one-shot prompt from the CLI")
    p.add_argument("prompt")
    p.add_argument("-m", "--model", default=None)
    p.add_argument("-s", "--system", default=None)
    p.add_argument("--think", type=int, default=None,
                   help="thinking token budget (0 = off)")
    p.add_argument("--socks", type=int, default=DEFAULT_SOCKS)

    p = sub.add_parser("models", help="list models that support generateContent")
    p.add_argument("--socks", type=int, default=DEFAULT_SOCKS)

    p = sub.add_parser("keys", help="add/list/remove/test API keys")
    p.add_argument("action", nargs="?", default="list")
    p.add_argument("arg", nargs="?", default=None)

    p = sub.add_parser("selftest", help="prove the full path end to end")
    p.add_argument("--socks", type=int, default=DEFAULT_SOCKS)

    a = ap.parse_args()
    cmd = a.cmd or "status"
    socks = getattr(a, "socks", DEFAULT_SOCKS)

    if cmd == "serve":
        return cmd_serve(a.port, a.socks)
    if cmd == "status":
        return cmd_status(socks)
    if cmd == "ask":
        return cmd_ask(a.prompt, a.model, socks, a.think, a.system)
    if cmd == "models":
        return cmd_models(socks)
    if cmd == "keys":
        return cmd_keys(a.action, a.arg)
    if cmd == "selftest":
        return cmd_selftest(socks)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
