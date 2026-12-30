#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OB56 helper API (Flask)

Endpoints
---------
  GET /add?uid=<uid>&pass=<pass>&player_uid=<target_uid>
  GET /name?uid=<uid>&pass=<pass>&name=<new_nickname>
  GET /guild?uid=<uid>&pass=<pass>&guild_id=<guild_id>

  All of them also accept POST (query string, form or JSON body).
  Short path forms also work: /add/<target_uid>, /name/<nickname>, /guild/<guild_id>
  and the literal "query in path" style: /add=<target>&uid=..&pass=..

Flow for every request
----------------------
  1. call the guest JWT API with uid + pass
  2. pull the token out of the raw response (the "ey....." string)
  3. build the protobuf payload, AES-CBC encrypt it
  4. POST it to the game endpoint with the bearer token
"""

import base64
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from flask import Flask, jsonify, request

try:
    from Crypto.Cipher import AES
except ImportError:  # pragma: no cover
    raise

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
AES_KEY = b"4>!?DMF*4U+:T$.4"
AES_IV = b"tru1*eN!tIC.b}j~"

JWT_API = os.environ.get(
    "JWT_API",
    "https://ob56-jwt-api.up.railway.app/FRUXGUEST",
)

DEFAULT_CLIENT_HOST = os.environ.get("CLIENT_HOST", "clientbp.ppmainecoonghj.com")
DEFAULT_LOGIN_HOST = os.environ.get("LOGIN_HOST", "loginbp.ppmainecoonghj.com")

FRIEND_PATH = "/RequestAddingFriend"
CLAN_PATH = "/RequestJoinClan"
NICK_PATH = "/MajorModifyNickname"

RELEASE_VERSION = os.environ.get("RELEASE_VERSION", "OB56")
UNITY_VERSION = "2018.4.12f1"
HTTP_TIMEOUT = float(os.environ.get("HTTP_TIMEOUT", "9"))

HEADERS = {
    "X-Unity-Version": UNITY_VERSION,
    "X-GA": "v1 1",
    "ReleaseVersion": RELEASE_VERSION,
    "Content-Type": "application/x-www-form-urlencoded",
    "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F)",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "identity",
}

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE

app = Flask(__name__)
app.json.ensure_ascii = False


class ActionError(Exception):
    def __init__(self, message, code=400, detail=None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.detail = detail or {}


# --------------------------------------------------------------------------
# Protobuf helpers
# --------------------------------------------------------------------------
def encode_varint(value: int) -> bytes:
    result = bytearray()
    value = int(value)
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        result.append(byte)
        if not value:
            break
    return bytes(result)


def encode_string_field(field_num: int, value: str) -> bytes:
    tag = (field_num << 3) | 2
    data = value.encode("utf-8")
    return encode_varint(tag) + encode_varint(len(data)) + data


def encode_varint_field(field_num: int, value: int) -> bytes:
    tag = (field_num << 3) | 0
    return encode_varint(tag) + encode_varint(int(value))


def decode_varint(data: bytes, pos: int):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")
    return result, pos


def decode_protobuf(data: bytes) -> dict:
    fields = {}
    pos = 0
    n = len(data)
    try:
        while pos < n:
            tag, pos = decode_varint(data, pos)
            field_num = tag >> 3
            wire_type = tag & 0x7
            if field_num == 0:
                break
            if wire_type == 0:
                val, pos = decode_varint(data, pos)
            elif wire_type == 2:
                length, pos = decode_varint(data, pos)
                if pos + length > n:
                    break
                raw = data[pos:pos + length]
                pos += length
                try:
                    val = raw.decode("utf-8")
                except Exception:
                    val = raw.hex().upper()
            elif wire_type == 1:  # fixed64
                val = data[pos:pos + 8].hex().upper()
                pos += 8
            elif wire_type == 5:  # fixed32
                val = data[pos:pos + 4].hex().upper()
                pos += 4
            else:  # groups / unknown -> stop cleanly
                break
            fields[field_num] = val
    except Exception:
        pass
    return fields


# --------------------------------------------------------------------------
# AES helpers
# --------------------------------------------------------------------------
def aes_encrypt(plaintext: bytes) -> bytes:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    pad_len = 16 - (len(plaintext) % 16)
    return cipher.encrypt(plaintext + bytes([pad_len] * pad_len))


def aes_decrypt(ciphertext: bytes) -> bytes:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    decrypted = cipher.decrypt(ciphertext)
    if decrypted:
        pad_len = decrypted[-1]
        if 1 <= pad_len <= 16:
            decrypted = decrypted[:-pad_len]
    return decrypted


# --------------------------------------------------------------------------
# JWT helpers
# --------------------------------------------------------------------------
_JWT_RE = re.compile(r"ey[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*")


def decode_jwt(token: str) -> dict:
    try:
        parts = token.split(".")
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


def extract_token(raw_text: str):
    """Grab the token: from 'ey' up to the next quote (per the API response layout)."""
    if not raw_text:
        return None
    # 1) literal response layout:  "ey....."
    m = re.search(r'"\s*(ey[^"]+)"', raw_text)
    if m:
        return m.group(1).strip()
    # 2) any JWT-looking run
    m = _JWT_RE.search(raw_text)
    if m:
        return m.group(0)
    # 3) JSON object -> walk values
    try:
        data = json.loads(raw_text)
    except Exception:
        data = None
    found = _find_str(data)
    return found


def _find_str(obj):
    if isinstance(obj, str):
        return obj.strip() if obj.strip().startswith("ey") and obj.count(".") == 2 else None
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and v.strip().startswith("ey") and v.count(".") == 2:
                return v.strip()
        for v in obj.values():
            r = _find_str(v)
            if r:
                return r
    if isinstance(obj, list):
        for v in obj:
            r = _find_str(v)
            if r:
                return r
    return None


def extract_host(raw_text: str):
    """If the token API hands out the game API host, use it."""
    m = re.search(r'https?://[A-Za-z0-9\.\-]+', raw_text or "")
    if m:
        host = urllib.parse.urlparse(m.group(0)).netloc
        if host and "railway.app" not in host:
            return host
    return None


# --------------------------------------------------------------------------
# HTTP helpers
# --------------------------------------------------------------------------
def http_get(url: str, timeout: float = None):
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Linux; Android 11) OB56Helper/1.0",
            "Accept": "application/json, text/plain, */*",
            "Accept-Encoding": "identity",
        },
    )
    with urllib.request.urlopen(req, context=_SSL_CTX, timeout=timeout or HTTP_TIMEOUT) as r:
        return r.status, r.read()


def http_post(url: str, body: bytes, token: str, ga_sv: str, timeout: float = None):
    headers = dict(HEADERS)
    headers["Authorization"] = "Bearer " + token
    headers["X-GA-SV"] = ga_sv
    headers["Content-Length"] = str(len(body))
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, context=_SSL_CTX, timeout=timeout or HTTP_TIMEOUT) as r:
        return r.status, r.read()


# --------------------------------------------------------------------------
# Session (uid + pass -> token)
# --------------------------------------------------------------------------
def build_session(uid: str, password: str) -> dict:
    qs = urllib.parse.urlencode({"uid": uid, "pass": password})
    url = JWT_API + ("&" if "?" in JWT_API else "?") + qs

    try:
        status, raw = http_get(url)
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read()[:300].decode("utf-8", "replace")
        except Exception:
            pass
        raise ActionError("JWT API HTTP %s" % e.code, 502, {"url": url, "body": body})
    except Exception as e:
        raise ActionError("JWT API unreachable: %s" % e, 502)

    text = raw.decode("utf-8", "replace")
    token = extract_token(text)
    if not token or token.count(".") != 2:
        raise ActionError("JWT API did not return a token", 502, {"status": status, "body": text[:300]})

    payload = decode_jwt(token)
    try:
        own_uid = int(payload.get("account_id") or 0)
    except Exception:
        own_uid = 0
    if not own_uid:
        own_uid = int(uid)

    client_host = extract_host(text) or DEFAULT_CLIENT_HOST
    if "clientbp" in client_host:
        login_host = client_host.replace("clientbp", "loginbp")
    else:
        login_host = DEFAULT_LOGIN_HOST

    return {
        "token": token,
        "uid": own_uid,
        "client_host": client_host,
        "login_host": login_host,
        "release_version": payload.get("release_version") or RELEASE_VERSION,
        "payload": payload,
    }


# --------------------------------------------------------------------------
# Response decoding
# --------------------------------------------------------------------------
def decode_response(raw: bytes) -> dict:
    out = {"raw_hex": raw.hex().upper(), "length": len(raw)}
    if not raw:
        return out

    fields_raw = None
    try:
        fields_raw = decode_protobuf(raw) or None
    except Exception:
        fields_raw = None
    if fields_raw:
        out["fields"] = fields_raw

    if len(raw) % 16 == 0:
        try:
            plain = aes_decrypt(raw)
            out["decrypted_hex"] = plain.hex().upper()
            fields_dec = decode_protobuf(plain) or None
            if fields_dec:
                out["decrypted_fields"] = fields_dec
                out["fields"] = fields_dec
        except Exception:
            pass
    return out


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------
def pick(params: dict, *names):
    for name in names:
        if name in params:
            v = params.get(name)
            if v is not None and str(v).strip() != "":
                return str(v).strip()
    return None


def do_action(action: str, params: dict) -> dict:
    uid = pick(params, "uid", "account_id", "account", "external_uid", "user")
    password = pick(params, "pass", "password", "passwd", "pwd")
    if not uid:
        raise ActionError("missing 'uid'")
    if not uid.isdigit():
        raise ActionError("'uid' must be numeric")
    if not password:
        raise ActionError("missing 'pass'")

    session = build_session(uid, password)

    if action == "add":
        target = pick(params, "player_uid", "target_uid", "target", "player", "to", "id")
        if not target:
            raise ActionError("missing 'player_uid'")
        if not target.isdigit():
            raise ActionError("'player_uid' must be numeric")
        proto = (
            b"\x08" + encode_varint(session["uid"])
            + b"\x10" + encode_varint(int(target))
            + b"\x18" + encode_varint(22)
        )
        url = "https://%s%s" % (session["client_host"], FRIEND_PATH)
    elif action == "guild":
        gid = pick(params, "guild_id", "clan_id", "guild", "clan", "id")
        if not gid:
            raise ActionError("missing 'guild_id'")
        if not gid.isdigit():
            raise ActionError("'guild_id' must be numeric")
        proto = b"\x08" + encode_varint(int(gid))
        url = "https://%s%s" % (session["client_host"], CLAN_PATH)
    elif action == "name":
        nick = pick(params, "name", "nickname", "nick", "new_name")
        if not nick:
            raise ActionError("missing 'name'")
        if len(nick) > 40:
            raise ActionError("nickname too long (max 40 chars)")
        proto = encode_string_field(1, nick) + encode_varint_field(2, 1)
        url = "https://%s%s" % (session["login_host"], NICK_PATH)
    else:
        raise ActionError("unknown action")

    body = aes_encrypt(proto)

    try:
        status, raw = http_post(url, body, session["token"], str(session["uid"]))
    except urllib.error.HTTPError as e:
        raw_err = b""
        try:
            raw_err = e.read()
        except Exception:
            pass
        detail = {"url": url, "status": e.code}
        try:
            detail["body"] = raw_err[:400].decode("utf-8", "replace").strip()
        except Exception:
            detail["body"] = raw_err[:400].hex().upper()
        if raw_err and len(raw_err) % 16 == 0:
            try:
                decoded = decode_response(raw_err)
                if decoded.get("fields"):
                    detail["fields"] = decoded["fields"]
            except Exception:
                pass
        raise ActionError("game endpoint HTTP %s" % e.code, 502, detail)
    except Exception as e:
        raise ActionError("game endpoint error: %s" % e, 502, {"url": url})

    out = {
        "ok": True,
        "action": action,
        "uid": session["uid"],
        "status": status,
        "url": url,
        "protobuf_hex": proto.hex().upper(),
        "encrypted_hex": body.hex().upper(),
    }
    out.update(decode_response(raw))

    if action == "name":
        f = out.get("fields") or {}
        if 1 in f:
            out["nickname"] = f[1]
    return out


# --------------------------------------------------------------------------
# Request plumbing
# --------------------------------------------------------------------------
def collect_params(extra=None) -> dict:
    params = {}
    for src in (request.args, request.form):
        try:
            for k, v in src.items():
                params[str(k)] = v
        except Exception:
            pass
    if request.is_json:
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, (str, int, float)):
                    params[str(k)] = str(v)
    if extra:
        for k, v in extra.items():
            if v is not None:
                params[k] = v
    return params


def run_action(action: str, params: dict):
    try:
        result = do_action(action, params)
        return jsonify(result), 200
    except ActionError as e:
        body = {"ok": False, "action": action, "error": e.message}
        if e.detail:
            body["detail"] = e.detail
        return jsonify(body), e.code
    except Exception as e:  # unexpected
        return jsonify({"ok": False, "action": action, "error": "internal error: %s" % e}), 500


def _register(prefix: str):
    @app.route(prefix + "/add", methods=["GET", "POST"], endpoint="add_" + (prefix or "root"))
    def _add():
        return run_action("add", collect_params())

    @app.route(prefix + "/add/<target>", methods=["GET", "POST"], endpoint="addp_" + (prefix or "root"))
    def _addp(target):
        return run_action("add", collect_params({"player_uid": target}))

    @app.route(prefix + "/guild", methods=["GET", "POST"], endpoint="guild_" + (prefix or "root"))
    def _guild():
        return run_action("guild", collect_params())

    @app.route(prefix + "/guild/<gid>", methods=["GET", "POST"], endpoint="guildp_" + (prefix or "root"))
    def _guildp(gid):
        return run_action("guild", collect_params({"guild_id": gid}))

    @app.route(prefix + "/name", methods=["GET", "POST"], endpoint="name_" + (prefix or "root"))
    def _name():
        return run_action("name", collect_params())

    @app.route(prefix + "/name/<path:nick>", methods=["GET", "POST"], endpoint="namep_" + (prefix or "root"))
    def _namep(nick):
        return run_action("name", collect_params({"name": nick}))


_register("")
_register("/api")


@app.route("/", methods=["GET"])
@app.route("/api", methods=["GET"])
def index():
    return jsonify(
        {
            "ok": True,
            "service": "OB56 Flask API",
            "endpoints": {
                "add_friend": "/add?uid=<uid>&pass=<pass>&player_uid=<target_uid>",
                "join_clan": "/guild?uid=<uid>&pass=<pass>&guild_id=<guild_id>",
                "change_nickname": "/name?uid=<uid>&pass=<pass>&name=<new_nickname>",
            },
            "also_accepts": [
                "POST with form or JSON body",
                "short path: /add/<target_uid>, /guild/<guild_id>, /name/<nickname>",
                "same with /api prefix",
            ],
        }
    ), 200


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True, "status": "up"}), 200


@app.errorhandler(404)
def not_found(_e):
    """Support the literal style: /add=12345&uid=..&pass=..  (no '?' in the URL)."""
    path = request.path.lstrip("/")
    if path and "=" in path:
        chunks = [c for c in path.split("&") if c]
        action = None
        params = {}
        for i, chunk in enumerate(chunks):
            if "=" in chunk:
                k, v = chunk.split("=", 1)
            else:
                k, v = chunk, ""
            k = k.strip()
            v = urllib.parse.unquote(v.strip())
            if i == 0 and k in ("add", "name", "guild"):
                action = k
                params["_value"] = v
            else:
                params[k] = v
        if action:
            for k, v in request.args.items():
                params.setdefault(k, v)
            val = params.pop("_value", None)
            if action == "add":
                params.setdefault("player_uid", val)
            elif action == "guild":
                params.setdefault("guild_id", val)
            else:
                params.setdefault("name", val)
            return run_action(action, params)

    return jsonify({"ok": False, "error": "not found", "path": request.path}), 404


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)
