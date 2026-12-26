"""Celý priebeh s falošným Garminom: registrácia, login + MFA, tokeny, nástroje. Spusti: pytest"""
import base64, hashlib, json, os, time
from urllib.parse import parse_qs, urlparse

os.environ.update(SECRET_KEY="x" * 40, BASE_URL="http://localhost:8000", ALLOWED_EMAIL="ja@example.com")
import pytest
import server
from garminconnect import Garmin, GarminConnectAuthenticationError
from starlette.testclient import TestClient

CB = server.REDIRECT_URIS[0]
VER = "v" * 60
CH = base64.urlsafe_b64encode(hashlib.sha256(VER.encode()).digest()).rstrip(b"=").decode()


def jwt(n):
    p = base64.urlsafe_b64encode(json.dumps({"exp": time.time() + 86400, "n": n}).encode()).rstrip(b"=").decode()
    return f"h.{p}.s"


@pytest.fixture
def web(monkeypatch):
    calls = {"refresh": 0, "uploaded": None, "login": 0}

    def login(self, *a):
        calls["login"] += 1
        if self.password != "ok":
            raise GarminConnectAuthenticationError("bad")
        return "needs_mfa", {}

    def resume(self, state, code):
        if code != "123456":
            raise GarminConnectAuthenticationError("bad")
        self.client.loads(json.dumps({"di_token": jwt(0), "di_refresh_token": "r0", "di_client_id": "c"}))

    def upload(self, body):
        calls["uploaded"] = body
        return {"workoutId": 7}

    monkeypatch.setattr(Garmin, "login", login)
    monkeypatch.setattr(Garmin, "resume_login", resume)
    monkeypatch.setattr(Garmin, "get_stats", lambda self, d: {"totalSteps": 1234, "x": None, "tok": self.client.di_token})
    monkeypatch.setattr(Garmin, "upload_workout", upload)
    monkeypatch.setattr(Garmin, "schedule_workout", lambda self, i, d: {})

    def refresh(self):
        assert self.di_refresh_token == f"r{calls['refresh']}"
        calls["refresh"] += 1
        self.di_token, self.di_refresh_token = jwt(calls["refresh"]), f"r{calls['refresh']}"

    monkeypatch.setattr("garminconnect.client.Client._refresh_di_token", refresh)
    app = server.mcp.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")
    with TestClient(app, base_url="http://localhost:8000", follow_redirects=False) as c:
        c.calls = calls
        yield c


def rpc(c, tok, method, params):
    return c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                  headers={"Authorization": f"Bearer {tok}", "Accept": "application/json, text/event-stream",
                           "MCP-Protocol-Version": "2025-06-18"})


def connect(c):
    r = c.post("/register", json={"redirect_uris": [CB], "client_name": "Claude",
                                 "token_endpoint_auth_method": "client_secret_post"})
    assert r.status_code == 201, r.text
    cid = r.json()["client_id"]
    assert not r.json().get("client_secret")
    r = c.get("/authorize", params=dict(response_type="code", client_id=cid, redirect_uri=CB, state="s",
              code_challenge=CH, code_challenge_method="S256", scope="garmin", resource="http://localhost:8000/mcp"))
    assert r.status_code == 302, r.text
    url = r.headers["location"]
    assert "/login?id=" in url, url
    assert c.get(url).status_code == 200
    assert c.post(url, data={"email": "iny@example.com", "password": "ok"}).status_code == 403
    assert c.calls["login"] == 0
    assert c.post(url, data={"email": "ja@example.com", "password": "zle"}).status_code == 401
    assert "Overovací kód" in c.post(url, data={"email": "ja@example.com", "password": "ok"}).text
    assert c.post(url, data={"mfa": "000000"}).status_code == 401
    r = c.post(url, data={"mfa": "123 456"})
    assert r.status_code == 302 and r.headers["location"].startswith(CB)
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["state"] == ["s"]
    form = dict(grant_type="authorization_code", code=q["code"][0], redirect_uri=CB, client_id=cid)
    assert c.post("/token", data={**form, "code_verifier": "w" * 60}).status_code == 400
    r = c.post("/token", data={**form, "code_verifier": VER})
    assert r.status_code == 200, r.text
    assert c.post("/token", data={**form, "code_verifier": VER}).status_code == 400
    return cid, r.json()


def test_flow(web):
    assert web.post("/register", json={"redirect_uris": ["https://evil.example/cb"]}).status_code == 400
    r = rpc(web, "zly", "tools/list", {})
    assert r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"]
    cid, t = connect(web)
    print("dĺžka access tokenu:", len(t["access_token"]))
    assert rpc(web, t["refresh_token"], "tools/list", {}).status_code == 401
    tools = rpc(web, t["access_token"], "tools/list", {}).json()["result"]["tools"]
    assert len(tools) == 15
    r = rpc(web, t["access_token"], "tools/call", {"name": "denny_suhrn", "arguments": {"den": "2026-12-25"}}).json()
    assert '"totalSteps":1234' in r["result"]["content"][0]["text"]

    # Reštart servera: v pamäti nič nezostane, tokeny platia ďalej.
    server.provider.__init__()
    server._clients.clear()
    form = dict(grant_type="refresh_token", refresh_token=t["refresh_token"], client_id=cid)
    a, b = web.post("/token", data=form), web.post("/token", data=form)
    assert a.status_code == 200 and a.json() == b.json() and web.calls["refresh"] == 1
    r2 = web.post("/token", data={**form, "refresh_token": a.json()["refresh_token"]})
    assert r2.status_code == 200 and web.calls["refresh"] == 2
    assert rpc(web, r2.json()["access_token"], "tools/list", {}).status_code == 200


def test_workout(web):
    _, t = connect(web)
    args = {"nazov": "6x800", "sport": "beh", "datum": "2026-12-28", "bloky": [
        {"kroky": [{"typ": "zahriatie", "sekundy": 600}]},
        {"opakovania": 6, "kroky": [{"typ": "interval", "metre": 800, "tempo_od": "4:00", "tempo_do": "4:10"},
                                    {"typ": "oddych", "sekundy": 120}]},
        {"kroky": [{"typ": "vyklus", "sekundy": 600, "tepova_zona": 1}]}]}
    r = rpc(web, t["access_token"], "tools/call", {"name": "vytvor_trening", "arguments": args}).json()
    assert '"naplanovane":"2026-12-28"' in r["result"]["content"][0]["text"], r
    steps = web.calls["uploaded"]["workoutSegments"][0]["workoutSteps"]
    print(json.dumps(web.calls["uploaded"]))
    assert [s["stepOrder"] for s in steps] == [1, 2, 5]
    assert steps[1]["numberOfIterations"] == 6 and steps[1]["workoutSteps"][0]["endConditionValue"] == 800
    assert steps[2]["stepType"]["stepTypeKey"] == "cooldown"


def test_thin():
    big = {"a": [[i, i] for i in range(20000)]}
    text = server.out(big)
    assert len(text) <= server.MAX_CHARS and "zriedené" in text


def test_history(web, monkeypatch):
    acts = [{"activityId": i, "startTimeLocal": f"{2020 + i % 3}-05-01 10:00:00", "distance": 10000.0 + i,
             "duration": 3600.0, "elevationGain": None, "activityType": {"typeKey": "running"}} for i in range(1200)]
    monkeypatch.setattr(Garmin, "get_activities", lambda self, start, limit: acts[start:start + limit])
    monkeypatch.setattr(Garmin, "get_activities_by_date", lambda self, *a: acts[:120])
    _, t = connect(web)

    def tool(name, **args):
        r = rpc(web, t["access_token"], "tools/call", {"name": name, "arguments": args}).json()["result"]
        return r, r["content"][0]["text"]

    h = json.loads(tool("prehlad_historie")[1])
    assert h["pocet"] == 1200 and list(h["obdobia"]) == ["2020", "2021", "2022"]
    s = h["obdobia"]["2022"]["running"]
    assert s["pocet"] == 400 and s["hodiny"] == 400 and s["najdlhsia_id"] == 1199
    assert json.loads(tool("prehlad_historie", od_roku=2021, do_roku=2021)[1])["pocet"] == 400
    seen = []
    for p in (1, 2, 3):
        d = json.loads(tool("aktivity", od="2020-01-01", do="2020-12-31", strana=p)[1])
        assert d["pocet"] == 120 and d["pocet_stran"] == 3
        seen += [a["activityId"] for a in d["aktivity"]]
    assert seen == list(range(120))
    assert tool("aktivity", od="2020-01-01", do="2020-12-31", strana=4)[0]["isError"]
