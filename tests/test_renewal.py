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
import outlook_web

GRAPH = "https://graph.microsoft.com"
MAIL_AND_CALENDAR = "Mail.ReadWrite Mail.Send Calendars.ReadWrite"


def _jwt(minutes: float, scp: str = MAIL_AND_CALENDAR, aud: str = src.GRAPH_AUDIENCE_URL,
         **more) -> str:
    claims = {"aud": aud, "exp": int(time.time() + minutes * 60), "scp": scp, **more}
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{body}.sig"


def _entry(token: str, scp: str = MAIL_AND_CALENDAR, service: str = GRAPH) -> dict:
    claims = src.decode_jwt_payload(token)
    return {"credentialType": "AccessToken", "secret": token,
            "homeAccountId": claims.get("oid", "made-up"), "expiresOn": str(claims["exp"]),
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
    reads = _entry(_jwt(900, "Mail.Read Calendars.Read"), "Mail.Read Calendars.Read")
    assert h.pick_token([reads, _entry(rest)]) == (rest, [])       # write and send come first


def test_a_renewal_expires_later_and_reaches_no_less(monkeypatch):
    monkeypatch.setattr(h, "_log", lambda m: None)
    current = _jwt(90)
    calendar_only = _entry(_jwt(900, "Calendars.Read"), "Calendars.Read")
    rest = _entry(_jwt(900, aud=src.OUTLOOK_AUDIENCE))
    assert h.pick_token([calendar_only, rest, _entry(current)], current) == ("", [current])
    for scp in ("Mail.Read Calendars.Read", "Mail.ReadBasic Calendars.Read.Shared",
                "Mail.ReadWrite Calendars.ReadWrite"):
        assert h.pick_token([_entry(_jwt(900, scp), scp)], current) == ("", [])
    new = _jwt(91)
    assert h.pick_token([_entry(current), _entry(new)], current) == (new, [current])
    reads = _jwt(90, "Mail.Read Mail.ReadBasic Calendars.Read")    # ReadWrite covers both
    assert h.pick_token([_entry(new)], reads) == (new, [])


@pytest.mark.parametrize("minutes, alerts", [(46, 0), (44, 1), (-5, 1)])
def test_a_failed_run_alerts_from_45_minutes_before_the_expiry(monkeypatch, minutes, alerts):
    logs, sent = [], []
    monkeypatch.setattr(h, "_log", logs.append)
    monkeypatch.setattr(h, "slack_alert", sent.append)
    h._report_failure("Made-up reason.", _jwt(minutes))
    assert len(sent) == alerts and logs[0].startswith("Made-up reason.")


# ── the harvest on a page ─────────────────────────────────────────────

PAGE = """<!doctype html><script>
const MAIL = /mail\\.read/i, now = () => Date.now() / 1000;
async function acquire() {
    const account = JSON.parse(localStorage.getItem('account') || '{}').homeAccountId;
    for (const key of Object.keys(localStorage)) {
        const v = JSON.parse(localStorage.getItem(key));
        if (v.credentialType === 'AccessToken' && MAIL.test(v.target)
                && v.homeAccountId === account && Number(v.expiresOn) > now() + 300) return;
    }
    const rt = JSON.parse(localStorage.getItem('rt') || 'null');
    if (!rt) return;
    const r = await fetch('/token', {method: 'POST', body: rt.secret});
    if (r.ok) localStorage.setItem('at-mail', JSON.stringify(await r.json()));
    if (r.status === 401) location.href = '/login.microsoftonline.com/';
}
setTimeout(acquire, DELAY);
</script>"""


@pytest.fixture
def outlook(owner, monkeypatch):
    """The page, its token endpoint and a browser profile that has used them."""
    api = pytest.importorskip("playwright.sync_api")
    state = types.SimpleNamespace(new=[], asked=0, loads=0, alerts=[], logs=[],
                                  delay=0, failure=503, file=owner.auth / src.TOKEN_NAME)

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, kind, body):
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            state.loads += self.path == "/mail/"
            page = PAGE.replace("DELAY", str(state.delay)) if self.path == "/mail/" else ""
            self._send(200, "text/html", page.encode())

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            state.asked += 1
            if state.new:
                self._send(200, "application/json", json.dumps(_entry(state.new.pop(0))).encode())
            else:
                self._send(state.failure, "text/plain", b"")

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(h, "OUTLOOK_URL", f"{base}/mail/")
    monkeypatch.setattr(h, "RETRY_SECS", 0.2)
    monkeypatch.setattr(h, "REDIRECT_SECS", 0.5)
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

    def start(minutes, **claims):
        """The current token, in the file and in the page's cache, beside a
        later Graph token that reaches no mail."""
        token = _jwt(minutes, **claims)
        state.file.write_text(token + "\n")
        state.file.chmod(0o600)
        cache(**{"at-mail": _entry(token),
                 "at-profile": _entry(_jwt(1400, "User.Read"), "User.Read"),
                 "rt": {"credentialType": "RefreshToken", "secret": "made-up-refresh"},
                 "id": {"credentialType": "IdToken", "secret": "made-up-id"},
                 "account": {"homeAccountId": claims.get("oid", "made-up")}})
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
    assert any(m.startswith("Token saved") for m in outlook.logs) and outlook.alerts == []


def test_a_failed_early_try_keeps_the_token_and_the_next_run_renews(outlook):
    old = outlook.start(90)
    assert h.refresh() is False
    assert outlook.file.read_text().strip() == old
    assert outlook.alerts == [] and "not renewed yet" in outlook.logs[-1]
    assert not any(m.startswith("Token saved") for m in outlook.logs)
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


def test_an_expired_token_does_not_limit_the_rights_of_the_next(outlook):
    outlook.start(-5)
    outlook.new = [new := _jwt(1440, "Mail.Read")]
    assert h.refresh() is True and outlook.file.read_text().strip() == new


def test_a_page_that_renews_a_little_after_it_loads(outlook, monkeypatch):
    monkeypatch.setattr(h, "RETRY_SECS", 1)
    outlook.start(90)
    outlook.delay, outlook.new = 1300, [new := _jwt(1440)]
    assert h.refresh() is True and outlook.file.read_text().strip() == new


@pytest.mark.parametrize("minutes, alerts", [(90, 0), (30, 1)])
def test_an_expired_sign_in_keeps_the_token(outlook, minutes, alerts):
    old = outlook.start(minutes)
    outlook.failure = 401
    assert h.refresh() is False and outlook.file.read_text().strip() == old
    assert any(m.startswith("The Outlook sign-in has expired.") for m in outlook.logs)
    assert len(outlook.alerts) == alerts


@pytest.mark.parametrize("minutes", [90, -5])
def test_the_cron_run_never_takes_the_token_of_another_account(outlook, minutes):
    outlook.start(minutes, oid="account-a", tid="tenant")
    outlook.cache(other=_entry(_jwt(1000, oid="account-b", tid="tenant")))
    outlook.new = [new := _jwt(900, oid="account-a", tid="tenant")]
    assert h.refresh() is True and outlook.file.read_text().strip() == new


def test_a_token_for_another_service_in_the_file_is_no_current_token(outlook):
    outlook.start(1000)
    outlook.file.write_text(_jwt(1000, aud="https://other.example.org") + "\n")
    good = _jwt(70)
    outlook.cache(**{"at-mail": _entry(good)})
    assert h.refresh() is True and outlook.file.read_text().strip() == good
    outlook.file.write_text(_jwt(1000, aud="https://other.example.org") + "\n")
    outlook.cache(**{"at-mail": _entry(_jwt(1))})
    assert h.refresh() is False and "has stopped" in outlook.alerts[0]


# ── login ─────────────────────────────────────────────────────────────

@pytest.fixture
def login(outlook, monkeypatch):
    """`outlook_web.py login` with its window hidden."""
    from playwright.sync_api import BrowserType
    launch = BrowserType.launch_persistent_context
    monkeypatch.setattr(BrowserType, "launch_persistent_context",
                        lambda self, *a, **kw: launch(self, *a, **{**kw, "headless": True}))
    return lambda: outlook_web.main(["login"])


def test_login_takes_a_new_token_that_expires_before_the_old_one(outlook, login):
    outlook.start(1380, iat=1000, oid="account-a", tid="tenant")
    new = _jwt(1260, iat=2000, oid="account-b", tid="tenant")
    outlook.cache(**{"at-new": _entry(new)})
    assert login() == 0 and outlook.file.read_text().strip() == new
    assert "at-new" in outlook.keys() and outlook.asked == 0


def test_login_with_the_same_token_on_the_page_is_a_success(outlook, login):
    old = outlook.start(1000)
    assert login() == 0 and outlook.file.read_text().strip() == old
    assert any(m.startswith("The sign-in works.") for m in outlook.logs)
    assert not any(m.startswith("Token saved") for m in outlook.logs)
    assert outlook.loads == 1


def test_login_with_no_token_on_the_page_fails(outlook, login):
    outlook.start(-5)
    assert login() == 1 and outlook.alerts == []
