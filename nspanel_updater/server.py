#!/usr/bin/env python3
"""Minimal authenticated API around the NSPanel ADB updater."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

# Overridable so the module can be imported in tests without touching /data.
DATA = Path(os.environ.get("NSPANEL_UPDATER_DATA", "/data"))
STATE_FILE = DATA / "state.json"
OPTIONS_FILE = DATA / "options.json"
TOOL = "/app/nspanel_updater.py"
# Stamped into the image from the add-on version at build time. Typing a
# version in here instead let it drift three releases behind config.yaml,
# which made a running add-on indistinguishable from an old one.
VERSION = os.environ.get("NSPANEL_UPDATER_VERSION") or "unknown"
MAX_BODY = 16 * 1024
LOCK = threading.Lock()

# What the last look at GitHub found, and when. A check runs on a timer, and
# GitHub allows sixty unauthenticated requests an hour from one address —
# answering from here keeps a poll every few minutes as cheap as one a day,
# and keeps a badge on screen while the internet is briefly away.
#
# `found_at` is when `value` was learned; `tried` is when GitHub was last
# asked, whatever it said; `reset` is when GitHub said its limit comes back,
# while it is refusing.
LATEST_TTL = 3600.0
# However often somebody presses "Check now", GitHub is asked at most this
# often. The allowance is shared with everything else in the house.
MIN_CHECK_INTERVAL = 60.0
LATEST: dict = {"at": 0.0, "value": None, "error": "", "tried": 0.0, "reset": None}


def read_json(path: Path, fallback: dict) -> dict:
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else fallback
    except (OSError, json.JSONDecodeError):
        return fallback


def options() -> dict:
    """The add-on options as they are now.

    Read per request rather than once at import: Home Assistant rewrites this
    file when the user saves the configuration, and caching it meant a channel
    changed in the UI kept resolving against the value the container started
    with, with nothing to say so.
    """
    return read_json(OPTIONS_FILE, {})


STATE = read_json(STATE_FILE, {})
STATE.setdefault("id", secrets.token_hex(8))
STATE.setdefault("name", "NSPanel Companion Updater")
STATE.setdefault("token", "")
# Persisted rather than regenerated per start: a restart during pairing would
# otherwise silently invalidate the code Home Assistant is about to send.
STATE.setdefault("pair_code", f"{secrets.randbelow(1_000_000):06d}")
PAIR_CODE = STATE["pair_code"]
STATE_FILE.write_text(json.dumps(STATE))


def is_loopback(address: str) -> bool:
    """Return whether a request originated on this host.

    The pairing code authorises pairing, so it is only ever disclosed to the
    host itself. A LAN client cannot forge this: it would have to complete a
    TCP handshake from a spoofed source address.
    """
    return address in {"127.0.0.1", "::1"}


def startup_lines() -> list[str]:
    """Return what to print at start.

    The pairing code is only printed while unpaired. It is persisted now, so a
    code left in a log stays valid, and add-on logs are routinely pasted into
    issue reports.
    """
    if STATE["token"]:
        return ["Updater paired with Home Assistant."]
    return [
        f"NSPanel Updater pairing code: {PAIR_CODE}",
        "Open NSPanel Companion in Home Assistant to pair this updater.",
    ]


def clock(moment: float) -> str:
    return time.strftime("%H:%M", time.localtime(moment))


def latest_answer(note: str = "") -> dict:
    """The cached answer, with when it was asked for and what went wrong.

    Call with LOCK held.
    """
    answer = {
        "latest": LATEST["value"],
        "checked_at": LATEST["tried"] or None,
        "found_at": LATEST["at"] or None,
        "error": LATEST["error"],
        "retry_after": LATEST["reset"],
    }
    if note:
        answer["note"] = note
    return answer


def latest_release(now: float | None = None, refresh: bool = False) -> dict:
    """What is published for the configured channel, from cache when fresh.

    `refresh` is somebody pressing "Check now": it skips the hour, but not the
    minute — GitHub is asked at most once a minute however it is called, and
    not at all while it has said its limit is used up, since asking then only
    gets the same refusal.

    Never raises: a check that runs on a timer must not turn a lost internet
    connection into an error someone has to dismiss. A failed look keeps the
    last answer and says what went wrong alongside it, so the interface can
    show a version it still believes in and stay quiet about the rest.
    """
    moment = time.time() if now is None else now
    with LOCK:
        if LATEST["reset"] and moment >= LATEST["reset"]:
            LATEST["reset"] = None
        if LATEST["reset"]:
            return latest_answer(
                f"Not asked again: GitHub's limit comes back at {clock(LATEST['reset'])}"
                if refresh else ""
            )
        since = moment - LATEST["tried"]
        if since < MIN_CHECK_INTERVAL:
            return latest_answer(
                f"GitHub was asked {max(0, int(since))} s ago; "
                f"it can be asked again in {int(MIN_CHECK_INTERVAL - since) + 1} s"
                if refresh else ""
            )
        fresh = LATEST["value"] is not None and moment - LATEST["at"] < LATEST_TTL
        if fresh and not refresh:
            return latest_answer()
        # Claimed before asking, so two callers at once make one request.
        LATEST["tried"] = moment
    settings = options()
    repository = str(settings.get("repository") or "hestiaworks/nspanel-companion-app")
    channel = str(settings.get("channel") or "stable")
    try:
        code, stdout, stderr = run_tool(
            ["latest", "--repository", repository, "--channel", channel], 60,
        )
    except Exception as error:  # noqa: BLE001 - a timeout must not escape
        code, stdout, stderr = 2, "", str(error) or "The check timed out"
    if code == 3:
        try:
            reset = int(json.loads(stdout).get("reset") or 0) or None
        except (json.JSONDecodeError, AttributeError, TypeError, ValueError):
            reset = None
        with LOCK:
            LATEST["reset"] = reset
            LATEST["error"] = (
                f"GitHub's limit for this network is used up; try again after {clock(reset)}"
                if reset else "GitHub's limit for this network is used up; try again later"
            )
            return latest_answer()
    if code:
        with LOCK:
            LATEST["error"] = plain(stderr or stdout) or "Could not reach GitHub"
            return latest_answer()
    try:
        value = json.loads(stdout)
    except json.JSONDecodeError:
        with LOCK:
            LATEST["error"] = "Release metadata could not be read"
            return latest_answer()
    with LOCK:
        LATEST.update({"at": moment, "value": value, "error": ""})
        return latest_answer()


def plain(message: str) -> str:
    """The tool's last line, without its "Error: " prefix."""
    lines = [line for line in message.strip().splitlines() if line.strip()]
    return lines[-1].removeprefix("Error: ").strip() if lines else ""


def run_tool(arguments: list[str], timeout: int) -> tuple[int, str, str]:
    result = subprocess.run(
        ["python3", TOOL, *arguments], text=True, capture_output=True,
        timeout=timeout, check=False,
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()


class Handler(BaseHTTPRequestHandler):
    server_version = "NSPanelUpdater/0.1"

    def log_message(self, fmt: str, *args) -> None:
        print(f"updater-api: {fmt % args}", flush=True)

    def json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > MAX_BODY:
            raise ValueError("Request is too large")
        value = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(value, dict):
            raise ValueError("JSON body must be an object")
        return value

    def send_json(self, status: int, payload: dict | list) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def authorized(self) -> bool:
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        return bool(STATE["token"]) and secrets.compare_digest(token, STATE["token"])

    def do_GET(self) -> None:
        if self.path == "/api/pair-code":
            # Disclosed to the host only, so Home Assistant can pair without a
            # human copying the code out of the add-on log.
            if not is_loopback(self.client_address[0]):
                self.send_json(HTTPStatus.FORBIDDEN, {
                    "error": "The pairing code is only available on the local host"
                })
                return
            self.send_json(HTTPStatus.OK, {
                "id": STATE["id"], "name": STATE["name"], "code": PAIR_CODE,
            })
            return
        url = urlsplit(self.path)
        if url.path == "/api/latest":
            if not self.authorized():
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return
            refresh = parse_qs(url.query).get("refresh", [""])[-1] in {"1", "true", "yes"}
            self.send_json(HTTPStatus.OK, latest_release(refresh=refresh))
            return
        if self.path == "/api/status":
            self.send_json(HTTPStatus.OK, {
                "id": STATE["id"], "name": STATE["name"],
                "paired": bool(STATE["token"]), "version": VERSION,
            })
            return
        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        global PAIR_CODE
        try:
            if self.path == "/api/pair":
                body = self.json_body()
                if not secrets.compare_digest(str(body.get("code", "")), PAIR_CODE):
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid pairing code"})
                    return
                STATE["token"] = secrets.token_urlsafe(32)
                # Consume the code. Persisting it means it would otherwise remain
                # a standing key to the updater for anyone who ever saw it.
                PAIR_CODE = STATE["pair_code"] = f"{secrets.randbelow(1_000_000):06d}"
                STATE_FILE.write_text(json.dumps(STATE))
                self.send_json(HTTPStatus.OK, {
                    "id": STATE["id"], "name": STATE["name"], "token": STATE["token"]
                })
                return
            if not self.authorized():
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return
            if self.path == "/api/discover":
                body = self.json_body()
                subnet = str(body.get("subnet") or options().get("subnet") or "")
                code, stdout, stderr = run_tool(["discover", "--subnet", subnet, "--json"], 90)
                if code:
                    raise RuntimeError(stderr or "Discovery failed")
                self.send_json(HTTPStatus.OK, {"devices": json.loads(stdout)})
                return
            if self.path == "/api/update":
                body = self.json_body()
                address = str(body.get("address", ""))
                classification = str(body.get("classification", ""))
                if classification not in {"nspanel-companion", "probable-nspanel"}:
                    raise ValueError("Refusing to modify an unverified Android device")
                source = str(body.get("source") or "github")
                settings = options()
                with LOCK:
                    if source == "local":
                        release_directory = str(settings.get("local_release_directory") or "")
                        arguments = ["update", address, "--local-release", release_directory, "--yes", "--set-home"]
                        if body.get("migrate_debug"):
                            arguments.append("--migrate-debug")
                    elif source == "github":
                        repository = str(settings.get("repository") or "hestiaworks/nspanel-companion-app")
                        channel = str(settings.get("channel") or "prerelease")
                        arguments = [
                            "update", address, "--github", "--repository", repository,
                            "--channel", channel, "--yes", "--set-home",
                        ]
                    else:
                        raise ValueError("Unknown release source")
                    code, stdout, stderr = run_tool(arguments, 300)
                if code:
                    raise RuntimeError(stderr or stdout or "Update failed")
                self.send_json(HTTPStatus.OK, {"ok": True, "message": stdout})
                return
            if self.path == "/api/restart":
                body = self.json_body()
                address = str(body.get("address", ""))
                arguments = ["restart", address]
                if body.get("device"):
                    arguments.append("--device")
                with LOCK:
                    code, stdout, stderr = run_tool(arguments, 120)
                if code:
                    raise RuntimeError(stderr or stdout or "Restart failed")
                self.send_json(HTTPStatus.OK, {"ok": True, "message": stdout})
                return
            if self.path == "/api/unpair":
                STATE["token"] = ""
                STATE_FILE.write_text(json.dumps(STATE))
                self.send_json(HTTPStatus.OK, {"unpaired": True})
                return
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        except (ValueError, json.JSONDecodeError) as error:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except subprocess.TimeoutExpired:
            self.send_json(HTTPStatus.GATEWAY_TIMEOUT, {"error": "ADB operation timed out"})
        except Exception as error:
            self.send_json(HTTPStatus.BAD_GATEWAY, {"error": str(error)})


if __name__ == "__main__":
    for line in startup_lines():
        print(line, flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8098), Handler).serve_forever()
