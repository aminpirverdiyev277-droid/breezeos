#!/usr/bin/env python3
"""BreezeOS local bridge: serves the hub and exposes a small, token-protected API."""
import hmac
import os
import pathlib
import re
import secrets
import subprocess

from flask import Flask, Response, abort, jsonify, request

HOST, PORT = "127.0.0.1", 5555
BASE = pathlib.Path(__file__).resolve().parent
INDEX = BASE / "index.html"
FILES_ROOT = (pathlib.Path.home() / "Documents").resolve()
FILES_ROOT.mkdir(parents=True, exist_ok=True)
TOKEN = secrets.token_hex(16)
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
MAX_FILE_BYTES = 1_000_000

app = Flask(__name__)


def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def err(msg, code=400):
    return jsonify(error=msg), code


@app.before_request
def guard():
    if request.host not in ALLOWED_HOSTS:
        abort(403)
    if request.path.startswith("/api/"):
        sent = request.headers.get("X-BreezeOS-Token", "")
        if not hmac.compare_digest(sent, TOKEN):
            return err("forbidden", 403)


@app.after_request
def headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.get("/healthz")
def healthz():
    return "ok"


@app.get("/")
def index():
    html = INDEX.read_text(encoding="utf-8").replace("__TOKEN__", TOKEN)
    r = Response(html, mimetype="text/html")
    r.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
        "form-action https://www.bing.com; frame-ancestors 'none'"
    )
    return r


# ---------- status ----------
def get_volume():
    rc, out = run(["amixer", "sget", "Master"])
    m = re.search(r"\[(\d+)%\]", out) if rc == 0 else None
    muted = "[off]" in out
    return (int(m.group(1)) if m else None), muted


@app.get("/api/status")
def status():
    vol, muted = get_volume()
    up = float(open("/proc/uptime").read().split()[0])
    _, ip = run(["hostname", "-I"])
    return jsonify(hostname=os.uname().nodename, uptime_s=int(up),
                   ip=ip.strip(), volume=vol, muted=muted)


# ---------- volume ----------
@app.post("/api/volume")
def volume():
    data = request.get_json(silent=True) or {}
    try:
        level = max(0, min(100, int(data.get("level"))))
    except (TypeError, ValueError):
        return err("level must be 0-100")
    rc, out = run(["amixer", "-q", "sset", "Master", f"{level}%", "unmute"])
    if rc != 0:
        return err(out.strip() or "amixer failed", 500)
    return jsonify(ok=True, volume=level)


@app.post("/api/mute")
def mute():
    rc, out = run(["amixer", "-q", "sset", "Master", "toggle"])
    return (jsonify(ok=True) if rc == 0 else err(out.strip(), 500))


# ---------- wifi ----------
def split_terse(line):
    return [f.replace("\\:", ":").replace("\\\\", "\\")
            for f in re.split(r"(?<!\\):", line)]


@app.get("/api/wifi/list")
def wifi_list():
    run(["sudo", "-n", "nmcli", "dev", "wifi", "rescan"], timeout=10)
    rc, out = run(["sudo", "-n", "nmcli", "-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY",
                   "dev", "wifi", "list"])
    if rc != 0:
        return err(out.strip() or "nmcli failed", 500)
    seen, nets = set(), []
    for line in out.splitlines():
        parts = split_terse(line)
        if len(parts) < 4 or not parts[1] or parts[1] in seen:
            continue
        seen.add(parts[1])
        nets.append(dict(active=parts[0] == "*", ssid=parts[1],
                         signal=int(parts[2] or 0), security=parts[3] or "open"))
    nets.sort(key=lambda n: -n["signal"])
    return jsonify(networks=nets)


@app.post("/api/wifi/connect")
def wifi_connect():
    d = request.get_json(silent=True) or {}
    ssid, pw = str(d.get("ssid", "")), str(d.get("password", ""))
    if not ssid or len(ssid) > 64 or len(pw) > 128:
        return err("invalid ssid/password")
    cmd = ["sudo", "-n", "nmcli", "dev", "wifi", "connect", ssid]
    if pw:
        cmd += ["password", pw]
    rc, out = run(cmd, timeout=45)
    return (jsonify(ok=True) if rc == 0 else err(out.strip(), 500))


# ---------- power ----------
POWER = {"poweroff": ["sudo", "-n", "systemctl", "poweroff"],
         "reboot": ["sudo", "-n", "systemctl", "reboot"]}


@app.post("/api/power")
def power():
    action = (request.get_json(silent=True) or {}).get("action")
    if action not in POWER:
        return err("unknown action")
    subprocess.Popen(POWER[action])
    return jsonify(ok=True)


# ---------- files (jailed to ~/Documents) ----------
def safe(rel):
    p = (FILES_ROOT / (rel or "")).resolve()
    if p != FILES_ROOT and FILES_ROOT not in p.parents:
        abort(400)
    return p


@app.get("/api/files/list")
def files_list():
    p = safe(request.args.get("path", ""))
    if not p.is_dir():
        return err("not a directory", 404)
    items = [dict(name=c.name, dir=c.is_dir(),
                  size=c.stat().st_size if c.is_file() else 0)
             for c in sorted(p.iterdir())]
    return jsonify(items=items)


@app.get("/api/files/read")
def files_read():
    p = safe(request.args.get("path", ""))
    if not p.is_file():
        return err("not found", 404)
    if p.stat().st_size > MAX_FILE_BYTES:
        return err("file too large", 413)
    return jsonify(content=p.read_text(encoding="utf-8", errors="replace"))


@app.post("/api/files/write")
def files_write():
    d = request.get_json(silent=True) or {}
    content = str(d.get("content", ""))
    if len(content.encode()) > MAX_FILE_BYTES:
        return err("content too large", 413)
    p = safe(str(d.get("path", "")))
    if p == FILES_ROOT:
        return err("path required")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host=HOST, port=PORT, threaded=True, debug=False)
