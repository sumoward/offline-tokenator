"""Approval queue and health page, bound to loopback or a Tailscale address only.

Sign in with any username and the token printed at start-up.
"""

import base64
import hmac
import html
import ipaddress
import json
import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from core.approvals import APPROVER, ApprovalError, ApprovalStore
from core.config import agent_config
from core.health import report
from core.kill_switch import KillSwitch
from core.ledger import Database, Ledger
from core.paths import state_db
from core.policy_gate import Policy
from core.regressions import TAXONOMY, UNCATEGORISED

ROOT = Path(__file__).resolve().parents[2]
TAILSCALE = ipaddress.ip_network("100.64.0.0/10")


def is_private_bind(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == 4 and (ip.is_loopback or ip in TAILSCALE)


def bind_config() -> tuple[str, int]:
    monitor = agent_config()["monitor"]
    return monitor["bind"], monitor["port"]


def allowed_hosts(address: str, port: int) -> set[str]:
    """Host header values a browser sends for this server; port 80 is omitted."""
    hosts = {f"{address}:{port}"}
    return hosts | {address} if port == 80 else hosts


def render(store: ApprovalStore, kill_switch: KillSwitch) -> str:
    esc = html.escape
    categories = "".join(f"<option>{name}</option>" for name in (UNCATEGORISED, *TAXONOMY))
    items = []
    for row in store.pending():
        request = json.loads(row["request_json"])
        items.append(
            f"<li><pre>{esc(json.dumps(request, indent=2))}</pre><form method=post action=/decide>"
            f"<input type=hidden name=action_id value='{esc(row['action_id'])}'>"
            f"<input type=hidden name=seen value='{esc(row['binding_sha256'])}'>"
            "<input name=reason placeholder='Rejection reason'>"
            "<label><input type=checkbox name=capture>Capture as regression</label>"
            f"<select name=category>{categories}</select>"
            "<button name=decision value=approved>Approve</button>"
            "<button name=decision value=rejected>Reject</button></form></li>"
        )
    health = "".join(f"<li>{esc(level)} {esc(message)}</li>" for level, message in report(store.db))
    state = "HALTED" if kill_switch.is_active() else "running"
    return (
        "<!doctype html><meta charset=utf-8><title>Approvals</title>"
        f"<h1>Approvals</h1><p>Agent: {state}</p>"
        "<form method=post action=/halt><button>Halt everything</button></form>"
        f"<ul>{''.join(items) or '<li>Nothing pending</li>'}</ul>"
        f"<h2>Health</h2><ul>{health}</ul>"
    )


def _drop(connection: socket.socket) -> None:
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def make_server(address, port, store, ledger, kill_switch, token, deadline=10.0) -> ThreadingHTTPServer:
    if not is_private_bind(address):
        raise ValueError(f"refusing to bind {address}: use a loopback or Tailscale IPv4 address")

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            # Bounds the whole connection, so trickled bytes cannot hold a thread open.
            self.timer = threading.Timer(deadline, _drop, [self.connection])
            self.timer.daemon = True
            self.timer.start()

        def finish(self):
            self.timer.cancel()
            super().finish()

        def authorised(self) -> bool:
            # The Host check blocks DNS rebinding.
            if self.headers.get("Host") not in allowed_hosts(address, self.server.server_port):
                self.send_error(421)
                return False
            scheme, _, encoded = self.headers.get("Authorization", "").partition(" ")
            try:
                password = base64.b64decode(encoded).decode().partition(":")[2]
            except ValueError:
                password = ""
            if scheme == "Basic" and hmac.compare_digest(password.encode(), token.encode()):
                return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="approvals"')
            self.end_headers()
            return False

        def do_GET(self):
            if not self.authorised():
                return
            if self.path != "/":
                return self.send_error(404)
            body = render(store, kill_switch).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            csp = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
            self.send_header("Content-Security-Policy", csp)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if not self.authorised():
                return
            if self.headers.get("Origin") != f"http://{self.headers['Host']}":
                return self.send_error(403)
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 <= length <= 10_000:
                    return self.send_error(413)
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
                if self.path == "/halt":
                    kill_switch.halt()
                    store.halt_pending(ledger)
                elif self.path == "/decide":
                    store.decide(
                        form["action_id"], form["decision"], APPROVER, seen_sha256=form["seen"],
                        reason=form.get("reason"), capture="capture" in form,
                        category=form.get("category", UNCATEGORISED),
                    )
                else:
                    return self.send_error(404)
            except ApprovalError as exc:
                return self.send_error(409, exc.code)
            except (KeyError, ValueError):
                return self.send_error(400)
            self.send_response(303)
            self.send_header("Location", "/")
            self.end_headers()

    return ThreadingHTTPServer((address, port), Handler)


def main() -> None:
    address, port = bind_config()
    db = Database(state_db())
    policy = Policy.load(ROOT / "config/policy.yaml")
    token = secrets.token_urlsafe(24)
    server = make_server(
        address, port, ApprovalStore(db, policy.approval_ttl_minutes), Ledger(db), KillSwitch(), token
    )
    print(f"http://{address}:{port}/  token: {token}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
