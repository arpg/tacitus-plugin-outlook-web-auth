"""The early renewal, in a headless browser on a local page that keeps its
tokens in localStorage as MSAL.js does: it hands out the cached mail token
until 5 minutes before the expiry, and gets a new one with the refresh token
when the cache has none."""
from __future__ import annotations

import base64
import json
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import auth_sources as src
import outlook_harvest as h

GRAPH = "https://graph.microsoft.com"
MAIL_AND_CALENDAR = "Mail.ReadWrite Mail.Send Calendars.ReadWrite"


def _jwt(minutes: float, scp: str = MAIL_AND_CALENDAR, aud: str = src.GRAPH_AUDIENCE_URL,
         nonce: int = 0) -> str:
    claims = {"aud": aud, "exp": int(time.time() + minutes * 60), "scp": scp, "nonce": nonce}
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{body}.sig"


def _entry(token: str, scp: str = MAIL_AND_CALENDAR, service: str = GRAPH) -> dict:
    return {"credentialType": "AccessToken", "secret": token,
            "expiresOn": str(int(src.decode_jwt_payload(token)["exp"])),
            "target": " ".join(f"{service}/{s}" for s in scp.split())}


# ── which token counts ────────────────────────────────────────────────

def test_only_a_graph_or_outlook_token_with_mail_or_calendar_counts(monkeypatch):
    monkeypatch.setattr(h, "_log", lambda m: None)
    profile = _entry(_jwt(900, "User.Read"), "User.Read")
    other = _entry(_jwt(900, aud="https://other.example.org"))
    assert h.pick_token([profile, other]) == ("", [])
    rest = _jwt(60, aud=src.OUTLOOK_AUDIENCE)
    graph = _jwt(60)
    assert h.pick_token([profile, _entry(rest)]) == (rest, [])
    assert h.pick_token([_entry(rest), _entry(graph), profile]) == (graph, [])
    unnamed = _jwt(60, scp="")                      # the cache entry names the scopes
    assert h.pick_token([_entry(unnamed)]) == (unnamed, [])


def test_a_renewal_expires_later_and_reaches_no_less(monkeypatch):
    monkeypatch.setattr(h, "_log", lambda m: None)
    current = _jwt(90)
    calendar_only = _entry(_jwt(900, "Calendars.Read"), "Calendars.Read")
    rest = _entry(_jwt(900, aud=src.OUTLOOK_AUDIENCE))
    assert h.pick_token([calendar_only, rest, _entry(current)], current) == ("", [current])
    new = _jwt(91)
    assert h.pick_token([_entry(current), _entry(new)], current) == (new, [current])


# ── the harvest on a page ─────────────────────────────────────────────

PAGE = """<!doctype html><script>
const MAIL = /mail\\.read/i, now = () => Date.now() / 1000;
async function acquire() {
    for (const key of Object.keys(localStorage)) {
        const v = JSON.parse(localStorage.getItem(key));
        if (v.credentialType === 'AccessToken' && MAIL.test(v.target)
                && Number(v.expiresOn) > now() + 300) return;
    }
    const rt = JSON.parse(localStorage.getItem('rt') || 'null');
    if (!rt) return;
    const r = await fetch('/token', {method: 'POST', body: rt.secret});
    if (r.ok) localStorage.setItem('at-mail', JSON.stringify(await r.json()));
}
acquire();
</script>"""


@pytest.fixture
def outlook(owner, monkeypatch):
    """The page, its token endpoint and a browser profile that has used them."""
    api = pytest.importorskip("playwright.sync_api")
    state = types.SimpleNamespace(new=[], asked=0, loads=0, alerts=[], logs=[],
                                  file=owner.auth / src.TOKEN_NAME)

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, kind, body):
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            state.loads += self.path == "/mail/"
            self._send(200, "text/html", PAGE.encode() if self.path == "/mail/" else b"")

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            state.asked += 1
            if state.new:
                self._send(200, "application/json", json.dumps(_entry(state.new.pop(0))).encode())
            else:
                self._send(503, "text/plain", b"")

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(h, "OUTLOOK_URL", f"{base}/mail/")
    monkeypatch.setattr(h, "RETRY_SECS", 0.2)
    monkeypatch.setattr(h, "_log", state.logs.append)
    monkeypatch.setattr(h, "slack_alert", state.alerts.append)

    def in_profile(js, arg=None):
        with api.sync_playwright() as p:
            try:
                ctx = p.chromium.launch_persistent_context(str(h.profile_dir()), headless=True)
            except api.Error as e:
                pytest.skip(f"no Chromium for Playwright: {str(e).splitlines()[0]}")
            page = ctx.pages[0]
            page.goto(f"{base}/blank")
            got = page.evaluate(js, arg)
            ctx.close()
        return got

    def cache(**entries):
        in_profile("(e) => { for (const k in e) localStorage.setItem(k, JSON.stringify(e[k])); }",
                   entries)

    def start(minutes):
        """The current token, in the file and in the page's cache, beside a
        later Graph token that reaches no mail."""
        token = _jwt(minutes)
        state.file.write_text(token + "\n")
        state.file.chmod(0o600)
        cache(**{"at-mail": _entry(token),
                 "at-profile": _entry(_jwt(1400, "User.Read"), "User.Read"),
                 "rt": {"credentialType": "RefreshToken", "secret": "made-up-refresh"},
                 "id": {"credentialType": "IdToken", "secret": "made-up-id"},
                 "account": {"homeAccountId": "made-up"}})
        return token

    state.start, state.cache = start, cache
    state.keys = lambda: sorted(in_profile("() => Object.keys(localStorage)"))
    yield state
    server.shutdown()
    server.server_close()


def test_the_page_renews_a_token_with_time_left(outlook):
    outlook.start(90)
    outlook.new = [new := _jwt(1440)]
    assert h.refresh() is True
    assert outlook.file.read_text().strip() == new
    assert (outlook.asked, outlook.loads) == (1, 2)
    assert outlook.keys() == ["account", "at-mail", "at-profile", "id", "rt"]
    assert any(m.startswith("Token saved to") for m in outlook.logs) and outlook.alerts == []


def test_a_failed_early_try_keeps_the_token_and_the_next_run_renews(outlook):
    old = outlook.start(90)
    assert h.refresh() is False
    assert outlook.file.read_text().strip() == old
    assert outlook.alerts == [] and "not renewed yet" in outlook.logs[-1]
    assert not any(m.startswith("Token saved to") for m in outlook.logs)
    assert outlook.keys() == ["account", "at-profile", "id", "rt"]
    outlook.new = [new := _jwt(1440)]
    assert h.refresh() is True and outlook.file.read_text().strip() == new


def test_the_same_expiry_again_is_not_a_success(outlook):
    old = outlook.start(90)
    exp = src.decode_jwt_payload(old)["exp"]
    outlook.new = [_jwt((exp - time.time()) / 60, nonce=1)]
    assert h.refresh() is False
    assert outlook.file.read_text().strip() == old and "not renewed yet" in outlook.logs[-1]


def test_a_failed_try_near_the_expiry_tells_the_person(outlook):
    outlook.start(20)
    assert h.refresh() is False
    (alert,) = outlook.alerts
    assert "stops in about" in alert and "outlook_web.py login" in alert


def test_a_newer_token_in_the_cache_is_saved_without_a_second_load(outlook):
    outlook.start(90)
    new = _jwt(1440)
    outlook.cache(**{"at-mail": _entry(new)})
    assert h.refresh() is True and outlook.file.read_text().strip() == new
    assert (outlook.asked, outlook.loads) == (0, 1)


def test_an_expired_token_is_replaced(outlook):
    outlook.start(-5)
    outlook.new = [new := _jwt(1440)]
    assert h.refresh() is True and outlook.file.read_text().strip() == new
    assert outlook.loads == 1
