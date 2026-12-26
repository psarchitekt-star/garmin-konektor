"""Vlastný Garmin Connect konektor pre Claude (vzdialený MCP server).

Server si nič neukladá. Garmin tokeny sú zašifrované vo vnútri OAuth tokenov,
ktoré drží Claude, takže prežijú reštart aj uspatie bezplatného hostingu.
Heslo do Garminu sa použije raz pri prihlásení a nikam sa nezapíše.
"""

import asyncio
import base64
import hashlib
import html
import json
import logging
import os
import re
import secrets
import time
from collections import OrderedDict
from datetime import date, timedelta
from typing import Annotated, Any, Literal

import anyio.to_thread
import uvicorn
from cryptography.fernet import Fernet, InvalidToken
from garminconnect import (
    Garmin,
    GarminConnectAuthenticationError,
    GarminConnectTooManyRequestsError,
)
from garminconnect import workout as gw
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

log = logging.getLogger("garmin-konektor")

PORT = int(os.getenv("PORT", "8000"))
BASE_URL = (
    os.getenv("BASE_URL") or os.getenv("RENDER_EXTERNAL_URL") or f"http://localhost:{PORT}"
).rstrip("/")
SECRET_KEY = os.getenv("SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    raise SystemExit("Nastav premennú SECRET_KEY (náhodný text, aspoň 32 znakov).")
ALLOWED_EMAIL = os.getenv("ALLOWED_EMAIL", "").strip().lower()

# Prihlasovací kód sa smie poslať iba späť do Claude.
REDIRECT_URIS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
]
SCOPE = "garmin"
LOGIN_TTL = 15 * 60
CODE_TTL = 5 * 60
MAX_ATTEMPTS = 5
MAX_PENDING = 100

fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(SECRET_KEY.encode()).digest()))


def seal(kind: str, data: dict[str, Any]) -> str:
    return fernet.encrypt(json.dumps({"k": kind, **data}).encode()).decode()


def unseal(kind: str, token: str) -> dict[str, Any] | None:
    try:
        data = json.loads(fernet.decrypt(token.encode()))
    except (InvalidToken, ValueError):
        return None
    return data if data.get("k") == kind else None


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def jwt_exp(token: str) -> float | None:
    try:
        part = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return float(payload["exp"])
    except (IndexError, KeyError, TypeError, ValueError):
        return None


# --------------------------------------------------------------------------
# OAuth: Claude <-> tento server
# --------------------------------------------------------------------------


class Pending:
    """Jedno rozpracované prihlásenie (iba v pamäti, najviac 15 minút)."""

    def __init__(self, client_id: str, params: AuthorizationParams):
        self.client_id = client_id
        self.params = params
        self.expires = time.time() + LOGIN_TTL
        self.attempts = 0
        self.garmin: Garmin | None = None
        self.mfa_state: Any = None
        self.lock = asyncio.Lock()


class Provider:
    def __init__(self) -> None:
        self.pending: OrderedDict[str, Pending] = OrderedDict()
        self.codes: dict[str, tuple[AuthorizationCode, dict[str, Any]]] = {}
        self.refreshed: dict[str, tuple[float, OAuthToken]] = {}
        self.refresh_lock = asyncio.Lock()

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        # Registrácie sa neukladajú. Bezpečnosť drží PKCE a pevný zoznam adries.
        return OAuthClientInformationFull(
            client_id=client_id,
            redirect_uris=REDIRECT_URIS,
            token_endpoint_auth_method="none",
            scope=SCOPE,
        )

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in client_info.redirect_uris or []]
        if not uris or any(u not in REDIRECT_URIS for u in uris):
            raise RegistrationError("invalid_redirect_uri", "Povolený je iba Claude.")
        client_info.token_endpoint_auth_method = "none"
        client_info.client_secret = None
        client_info.client_secret_expires_at = None

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        now = time.time()
        for key in [k for k, p in self.pending.items() if p.expires < now]:
            del self.pending[key]
        while len(self.pending) >= MAX_PENDING:
            self.pending.popitem(last=False)
        login_id = secrets.token_urlsafe(32)
        self.pending[login_id] = Pending(client.client_id, params)
        return f"{BASE_URL}/login?id={login_id}"

    def finish(self, login_id: str, pending: Pending, garmin: Garmin) -> str:
        """Vydá jednorazový kód a vráti adresu, kam sa má prehliadač vrátiť."""
        now = time.time()
        self.codes = {k: v for k, v in self.codes.items() if v[0].expires_at > now}
        p = pending.params
        code = secrets.token_urlsafe(32)
        record = AuthorizationCode(
            code=code,
            scopes=[SCOPE],
            expires_at=now + CODE_TTL,
            client_id=pending.client_id,
            code_challenge=p.code_challenge,
            redirect_uri=p.redirect_uri,
            redirect_uri_provided_explicitly=p.redirect_uri_provided_explicitly,
            resource=p.resource,
        )
        self.codes[code] = (record, json.loads(garmin.client.dumps()))
        self.pending.pop(login_id, None)
        return construct_redirect_uri(str(p.redirect_uri), code=code, state=p.state)

    async def load_authorization_code(self, client, authorization_code: str) -> AuthorizationCode | None:
        found = self.codes.get(authorization_code)
        return found[0] if found else None

    async def exchange_authorization_code(self, client, authorization_code: AuthorizationCode) -> OAuthToken:
        found = self.codes.pop(authorization_code.code, None)
        if not found:
            raise TokenError("invalid_grant", "Kód už bol použitý.")
        return self.issue(client.client_id, found[1])

    def issue(self, client_id: str, tokens: dict[str, Any]) -> OAuthToken:
        now = time.time()
        exp = jwt_exp(tokens["di_token"]) or now + 3600
        # Obnovuje sa skôr, než Garmin token vyprší.
        expires_at = int(max(exp - 900, now + 60))
        access = {"c": client_id, "e": expires_at, "t": tokens["di_token"], "i": tokens["di_client_id"]}
        return OAuthToken(
            access_token=seal("access", access),
            token_type="Bearer",
            expires_in=int(expires_at - now),
            refresh_token=seal("refresh", {"c": client_id, "g": tokens}),
            scope=SCOPE,
        )

    async def load_refresh_token(self, client, refresh_token: str) -> RefreshToken | None:
        data = unseal("refresh", refresh_token)
        if not data:
            return None
        return RefreshToken(token=refresh_token, client_id=data["c"], scopes=[SCOPE])

    async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        key = digest(refresh_token.token)
        async with self.refresh_lock:
            now = time.time()
            self.refreshed = {k: v for k, v in self.refreshed.items() if v[0] > now}
            # Garmin token sa dá obnoviť len raz; opakovaná žiadosť dostane tú istú odpoveď.
            if key in self.refreshed:
                return self.refreshed[key][1]
            data = unseal("refresh", refresh_token.token)
            if not data:
                raise TokenError("invalid_grant", "Neplatný token.")
            g = Garmin()
            g.client.loads(json.dumps(data["g"]))
            try:
                await anyio.to_thread.run_sync(g.client._refresh_di_token)
            except Exception as e:
                # Len skutočné odmietnutie znamená nové prihlásenie; výpadok sa skúsi znova.
                if type(e).__name__ == "_RefreshRejectedError":
                    raise TokenError("invalid_grant", "Garmin prihlásenie vypršalo.") from None
                raise
            result = self.issue(client.client_id, json.loads(g.client.dumps()))
            self.refreshed[key] = (now + 600, result)
            return result

    async def load_access_token(self, token: str) -> AccessToken | None:
        data = unseal("access", token)
        if not data or data["e"] < time.time():
            return None
        return AccessToken(
            token=token,
            client_id=data["c"],
            scopes=[SCOPE],
            expires_at=data["e"],
            resource=f"{BASE_URL}/mcp",
        )

    async def revoke_token(self, token) -> None:
        return None


provider = Provider()
mcp = MCPServer(
    "Garmin Connect",
    instructions=(
        "Osobné dáta používateľa z Garmin Connect. Dátumy sú vo formáte YYYY-MM-DD. "
        "Ak nástroj vráti prázdne dáta, hodinky ich nenamerali alebo ešte nie sú zosynchronizované. "
        "Pred vytvorením alebo zmazaním tréningu ukáž používateľovi, čo sa chystáš spraviť."
    ),
    auth_server_provider=provider,
    auth=AuthSettings(
        issuer_url=BASE_URL,
        resource_server_url=f"{BASE_URL}/mcp",
        client_registration_options=ClientRegistrationOptions(
            enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
        ),
        required_scopes=[SCOPE],
        validate_token_resource=True,
    ),
)

# --------------------------------------------------------------------------
# Prihlasovacia stránka
# --------------------------------------------------------------------------

PAGE = """<!doctype html><html lang="sk"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Garmin konektor</title>
<style>:root{{color-scheme:light dark}}body{{font:17px/1.5 system-ui;max-width:24rem;margin:0 auto;padding:2rem 1.25rem}}
h1{{font-size:1.4rem}}label{{display:block;margin:1rem 0 .3rem}}input,button{{font:inherit;width:100%;box-sizing:border-box;
padding:.8rem;border-radius:.6rem;border:1px solid #888}}button{{margin-top:1.4rem;background:#0b63ce;color:#fff;border:0}}
.err{{background:#b3261e;color:#fff;padding:.8rem;border-radius:.6rem}}small{{opacity:.75}}</style></head>
<body><h1>{title}</h1>{error}{body}</body></html>"""

LOGIN_FORM = """<form method="post" onsubmit="this.querySelector('button').disabled=true">
<label for="e">E-mail do Garmin Connect</label><input id="e" name="email" type="email" autocomplete="username" required>
<label for="p">Heslo</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<button>Prihlásiť sa</button></form>
<p><small>Pokračuj, iba ak si pripojenie práve teraz spustil(a) v Claude. Heslo sa použije raz a neukladá sa.
Prihlásenie môže trvať aj minútu.</small></p>"""

MFA_FORM = """<p>Garmin ti poslal overovací kód e-mailom alebo SMS.</p>
<form method="post" onsubmit="this.querySelector('button').disabled=true"><label for="m">Overovací kód</label>
<input id="m" name="mfa" inputmode="numeric" autocomplete="one-time-code" required><button>Potvrdiť</button></form>"""


def page(title: str, body: str, error: str = "", status: int = 200) -> Response:
    err = f'<p class="err" role="alert">{html.escape(error)}</p>' if error else ""
    return HTMLResponse(
        PAGE.format(title=html.escape(title), error=err, body=body),
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        },
    )


@mcp.custom_route("/", methods=["GET", "HEAD"])
async def health(_: Request) -> Response:
    return PlainTextResponse(f"Garmin konektor beží. Adresa pre Claude: {BASE_URL}/mcp")


@mcp.custom_route("/login", methods=["GET", "POST"])
async def login(request: Request) -> Response:
    login_id = request.query_params.get("id", "")
    pending = provider.pending.get(login_id)
    if not pending or pending.expires < time.time():
        return page("Odkaz vypršal", "<p>Vráť sa do Claude a pripoj konektor znova.</p>", status=400)

    def form(error: str = "", status: int = 200) -> Response:
        if pending.garmin:
            return page("Overovací kód", MFA_FORM, error, status)
        return page("Prihlásenie do Garminu", LOGIN_FORM, error, status)

    if request.method == "GET":
        return form()

    data = await request.form()
    async with pending.lock:
        if login_id not in provider.pending:
            return page("Odkaz vypršal", "<p>Vráť sa do Claude a pripoj konektor znova.</p>", status=400)
        pending.attempts += 1
        if pending.attempts > MAX_ATTEMPTS:
            provider.pending.pop(login_id, None)
            return page("Priveľa pokusov", "<p>Chvíľu počkaj a pripoj konektor v Claude znova.</p>", status=429)
        try:
            if pending.garmin:
                g = pending.garmin
                code = re.sub(r"\s", "", str(data.get("mfa", "")))
                await anyio.to_thread.run_sync(g.resume_login, pending.mfa_state, code)
            else:
                email, password = str(data.get("email", "")).strip(), str(data.get("password", ""))
                if ALLOWED_EMAIL and email.lower() != ALLOWED_EMAIL:
                    return form("Tento e-mail nemá povolený prístup.", 403)
                g = Garmin(email, password, return_on_mfa=True)
                status, state = await anyio.to_thread.run_sync(g.login)
                if status == "needs_mfa":
                    pending.garmin, pending.mfa_state = g, state
                    return form()
            if not g.client.di_token or not g.client.di_refresh_token:
                pending.garmin = None
                return form("Garmin nevydal trvalé prihlásenie. Skús to znova o chvíľu.", 502)
        except GarminConnectAuthenticationError:
            return form("Garmin údaje odmietol. Skontroluj ich a skús znova.", 401)
        except GarminConnectTooManyRequestsError:
            return form("Garmin dočasne blokuje prihlásenia z tohto servera. Skús to o hodinu.", 429)
        except Exception as e:
            log.warning("Prihlásenie zlyhalo: %s", type(e).__name__)
            return form("Garmin teraz neodpovedá správne. Skús to o pár minút.", 502)
        return RedirectResponse(
            provider.finish(login_id, pending, g), status_code=302, headers={"Cache-Control": "no-store"}
        )


# --------------------------------------------------------------------------
# Pomocné funkcie pre nástroje
# --------------------------------------------------------------------------

READ = ToolAnnotations(read_only_hint=True, open_world_hint=True)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)
DELETE = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=True)

MAX_CHARS = 40_000
PAGE_SIZE = 50
HISTORY_BATCH = 500
MAX_HISTORY = 20_000
_clients: OrderedDict[str, Garmin] = OrderedDict()

Day = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$", description="Dátum YYYY-MM-DD")]


def garmin() -> Garmin:
    token = get_access_token()
    data = unseal("access", token.token) if token else None
    if not data:
        raise ToolError("Chýba prihlásenie. Pripoj konektor v Claude znova.")
    key = digest(token.token)
    if key not in _clients:
        g = Garmin()
        g.client.loads(json.dumps({"di_token": data["t"], "di_client_id": data["i"]}))
        _clients[key] = g
        while len(_clients) > 8:
            _clients.popitem(last=False)
    return _clients[key]


def call(fn, *args, **kwargs) -> Any:
    try:
        return fn(*args, **kwargs)
    except GarminConnectAuthenticationError:
        raise ToolError("Garmin prihlásenie neprijal. Odpoj a znova pripoj konektor v Claude.") from None
    except GarminConnectTooManyRequestsError:
        raise ToolError("Garmin obmedzil počet požiadaviek. Skús to o pár minút.") from None
    except Exception as e:
        raise ToolError(f"Garmin vrátil chybu: {str(e)[:300]}") from None


def optional(fn, *args, **kwargs) -> Any:
    """Doplnkové dáta: chyba nezhodí celý nástroj, ale je v odpovedi vidieť."""
    try:
        return call(fn, *args, **kwargs)
    except ToolError as e:
        return {"nedostupne": str(e)}


def days(start: str, end: str, limit: int) -> list[str]:
    try:
        a, b = date.fromisoformat(start), date.fromisoformat(end)
    except ValueError:
        raise ToolError("Neplatný dátum.") from None
    if b < a:
        raise ToolError("Koniec obdobia je pred začiatkom.")
    if (b - a).days >= limit:
        raise ToolError(f"Naraz najviac {limit} dní. Rozdeľ obdobie na menšie časti.")
    return [(a + timedelta(i)).isoformat() for i in range((b - a).days + 1)]


def thin(value: Any, limit: int) -> Any:
    """Vynechá prázdne polia a rovnomerne zriedi dlhé zoznamy."""
    if isinstance(value, dict):
        return {k: thin(v, limit) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        if len(value) > limit:
            value = [value[i * len(value) // limit] for i in range(limit)]
        return [thin(v, limit) for v in value]
    return value


def out(data: Any) -> str:
    def dump(v: Any) -> str:
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"), default=str)

    text = dump(thin(data, 10**9))
    for limit in (200, 60, 20, 5):
        if len(text) <= MAX_CHARS:
            return text
        text = dump({"poznamka": f"Dlhé zoznamy sú zriedené na {limit} položiek.", "data": thin(data, limit)})
    if len(text) > MAX_CHARS:
        raise ToolError("Odpoveď je príliš veľká. Zvoľ kratšie obdobie.")
    return text


ACTIVITY_FIELDS = (
    "activityId activityName startTimeLocal distance duration movingDuration elevationGain elevationLoss "
    "averageSpeed maxSpeed calories averageHR maxHR averageRunningCadenceInStepsPerMinute avgPower normPower "
    "aerobicTrainingEffect anaerobicTrainingEffect trainingEffectLabel activityTrainingLoad vO2MaxValue "
    "avgStrideLength steps locationName"
).split()

# --------------------------------------------------------------------------
# Nástroje na čítanie
# --------------------------------------------------------------------------


@mcp.tool(annotations=READ)
def aktivity(
    od: Day,
    do: Day,
    typ: Literal["running", "cycling", "swimming", "walking", "hiking", "fitness_equipment", "multi_sport", "other"]
    | None = None,
    strana: Annotated[int, Field(ge=1)] = 1,
) -> str:
    """Zoznam aktivít (tréningov) za obdobie, najviac 366 dní, od najnovšej, po 50 na stranu.
    Ak je pocet_stran viac ako 1, načítaj aj ďalšie strany. Na dlhé obdobia použi najprv prehlad_historie.
    Vzdialenosť je v metroch, čas v sekundách, rýchlosť v m/s."""
    days(od, do, 366)
    items = call(garmin().get_activities_by_date, od, do, typ)
    rows = [
        {"typ": (a.get("activityType") or {}).get("typeKey"), **{k: a.get(k) for k in ACTIVITY_FIELDS}} for a in items
    ]
    pages = max(1, -(-len(rows) // PAGE_SIZE))
    if strana > pages:
        raise ToolError(f"Toto obdobie má len {pages} strán.")
    shown = rows[(strana - 1) * PAGE_SIZE : strana * PAGE_SIZE]
    return out({"pocet": len(rows), "strana": strana, "pocet_stran": pages, "aktivity": shown})


@mcp.tool(annotations=READ)
def prehlad_historie(
    od_roku: Annotated[int, Field(ge=1990, le=2100)] | None = None,
    do_roku: Annotated[int, Field(ge=1990, le=2100)] | None = None,
    po: Literal["rok", "mesiac"] = "rok",
) -> str:
    """Súhrn celej histórie aktivít po rokoch alebo mesiacoch a športoch: počet, km, hodiny, nastúpané metre
    a najdlhšia aktivita. Bez rokov zahrnie všetko od prvej aktivity. Pri mesiacoch zvoľ radšej 1 až 3 roky."""
    g = garmin()
    items: dict[Any, dict[str, Any]] = {}
    start = 0
    # Koniec je až prázdna strana: Garmin môže vrátiť menej položiek, než sme žiadali.
    while batch := call(g.get_activities, start, HISTORY_BATCH):
        items.update((a["activityId"], a) for a in batch)
        start += len(batch)
        if start > MAX_HISTORY:
            raise ToolError("História je príliš dlhá na jeden súhrn.")
    groups: dict[str, dict[str, dict[str, Any]]] = {}
    dates = []
    for a in items.values():
        day = str(a.get("startTimeLocal") or "")[:10]
        if not day or (od_roku and int(day[:4]) < od_roku) or (do_roku and int(day[:4]) > do_roku):
            continue
        dates.append(day)
        sport = (a.get("activityType") or {}).get("typeKey") or "unknown"
        s = groups.setdefault(day[: 4 if po == "rok" else 7], {}).setdefault(
            sport, {"pocet": 0, "km": 0.0, "hodiny": 0.0, "nastupane_m": 0.0, "najdlhsia_km": 0.0}
        )
        km = (a.get("distance") or 0) / 1000
        s["pocet"] += 1
        s["km"] += km
        s["hodiny"] += (a.get("duration") or 0) / 3600
        s["nastupane_m"] += a.get("elevationGain") or 0
        if km > s["najdlhsia_km"]:
            s.update(najdlhsia_km=km, najdlhsia_id=a["activityId"], najdlhsia_den=day)
    for sports in groups.values():
        for s in sports.values():
            s.update({k: round(v, 1) for k, v in s.items() if isinstance(v, float)})
    return out(
        {
            "pocet": len(dates),
            "prva": min(dates, default=None),
            "posledna": max(dates, default=None),
            "obdobia": {k: groups[k] for k in sorted(groups)},
        }
    )


@mcp.tool(annotations=READ)
def detail_aktivity(activity_id: Annotated[int, Field(gt=0)]) -> str:
    """Detail jednej aktivity: súhrn, medzičasy (kolá) a čas v tepových zónach."""
    g, i = garmin(), str(activity_id)
    return out(
        {
            "suhrn": call(g.get_activity, i),
            "medzicasy": optional(g.get_activity_splits, i),
            "tepove_zony": optional(g.get_activity_hr_in_timezones, i),
        }
    )


@mcp.tool(annotations=READ)
def denny_suhrn(den: Day) -> str:
    """Denný súhrn: kroky, kalórie, pokojový tep, stres, Body Battery, poschodia, intenzívne minúty."""
    return out(call(garmin().get_stats, den))


@mcp.tool(annotations=READ)
def spanok(od: Day, do: Day) -> str:
    """Spánok po nociach (dátum rána): dĺžka, fázy, skóre. Najviac 31 dní."""
    g = garmin()
    result = []
    for d in days(od, do, 31):
        night = call(g.get_sleep_data, d) or {}
        dto = night.get("dailySleepDTO") or {}
        result.append(
            {
                "den": d,
                **{k: v for k, v in dto.items() if not isinstance(v, list)},
                "avgOvernightHrv": night.get("avgOvernightHrv"),
                "restingHeartRate": night.get("restingHeartRate"),
                "bodyBatteryChange": night.get("bodyBatteryChange"),
            }
        )
    return out(result)


@mcp.tool(annotations=READ)
def hrv(od: Day, do: Day) -> str:
    """Nočná variabilita tepu (HRV) a jej stav za obdobie, najviac 31 dní."""
    days(od, do, 31)
    return out(call(garmin().get_hrv_data_range, od, do))


@mcp.tool(annotations=READ)
def tep(den: Day) -> str:
    """Tep počas dňa vrátane pokojového, minimálneho a maximálneho."""
    return out(call(garmin().get_heart_rates, den))


@mcp.tool(annotations=READ)
def stres(den: Day) -> str:
    """Priebeh stresu počas dňa. Hodnota -1 alebo -2 znamená, že sa nemeralo."""
    return out(call(garmin().get_stress_data, den))


@mcp.tool(annotations=READ)
def body_battery(od: Day, do: Day) -> str:
    """Body Battery po dňoch, najviac 31 dní."""
    days(od, do, 31)
    return out(call(garmin().get_body_battery, od, do))


@mcp.tool(annotations=READ)
def pripravenost_na_trening(den: Day) -> str:
    """Training Readiness a Training Status (zaťaženie, VO2max, stav formy) v daný deň. Závisí od modelu hodiniek."""
    g = garmin()
    return out(
        {
            "pripravenost": optional(g.get_training_readiness, den),
            "stav_treningu": optional(g.get_training_status, den),
        }
    )


@mcp.tool(annotations=READ)
def odhady_vykonu() -> str:
    """Odhad časov na 5 km, 10 km, polmaratón a maratón a osobné rekordy."""
    g = garmin()
    return out(
        {
            "odhady": optional(g.get_race_predictions),
            "osobne_rekordy": optional(g.get_personal_record),
        }
    )


@mcp.tool(annotations=READ)
def telesne_zlozenie(od: Day, do: Day) -> str:
    """Hmotnosť a telesné zloženie za obdobie, najviac 366 dní. Hmotnosť je v gramoch."""
    days(od, do, 366)
    return out(call(garmin().get_body_composition, od, do))


@mcp.tool(annotations=READ)
def ulozene_treningy(pocet: Annotated[int, Field(ge=1, le=100)] = 30) -> str:
    """Zoznam tréningov uložených v knižnici Garmin Connect."""
    keep = ("workoutId", "workoutName", "description", "estimatedDurationInSecs", "createdDate")
    items = call(garmin().get_workouts, 0, pocet) or []
    return out(
        [{"sport": (w.get("sportType") or {}).get("sportTypeKey"), **{k: w.get(k) for k in keep}} for w in items]
    )


# --------------------------------------------------------------------------
# Tvorba tréningov
# --------------------------------------------------------------------------


class Krok(BaseModel):
    typ: Literal["zahriatie", "interval", "oddych", "vyklus"]
    sekundy: Annotated[int, Field(ge=5, le=6 * 3600)] | None = Field(None, description="Trvanie kroku")
    metre: Annotated[int, Field(ge=50, le=200_000)] | None = Field(None, description="Dĺžka kroku namiesto trvania")
    tempo_od: str | None = Field(None, description="Rýchlejšia hranica tempa na km, napr. 4:50. Iba beh.")
    tempo_do: str | None = Field(None, description="Pomalšia hranica tempa na km, napr. 5:10. Iba beh.")
    tepova_zona: Annotated[int, Field(ge=1, le=5)] | None = None


class Blok(BaseModel):
    opakovania: Annotated[int, Field(ge=1, le=50)] = 1
    kroky: Annotated[list[Krok], Field(min_length=1, max_length=20)]


STEP_TYPES = {
    "zahriatie": (gw.StepType.WARMUP, "warmup"),
    "interval": (gw.StepType.INTERVAL, "interval"),
    "oddych": (gw.StepType.RECOVERY, "recovery"),
    "vyklus": (gw.StepType.COOLDOWN, "cooldown"),
}


def pace_mps(text: str) -> float:
    m = re.fullmatch(r"(\d{1,2}):([0-5]\d)", text.strip())
    if not m or not 120 <= int(m[1]) * 60 + int(m[2]) <= 1200:
        raise ToolError(f"Neplatné tempo „{text}“. Použi tvar 5:10 (2:00 až 20:00 na km).")
    return 1000 / (int(m[1]) * 60 + int(m[2]))


def build_step(k: Krok, order: int, sport: str) -> tuple[gw.ExecutableStep, float]:
    if (k.sekundy is None) == (k.metre is None):
        raise ToolError("Každý krok musí mať buď sekundy, alebo metre.")
    target: Any = None
    speed = 2.8 if sport == "beh" else 7.0
    if k.tempo_od or k.tempo_do:
        if sport != "beh" or not (k.tempo_od and k.tempo_do) or k.tepova_zona:
            raise ToolError("Tempo je len pre beh, treba obe hranice a nedá sa spojiť s tepovou zónou.")
        a, b = sorted((pace_mps(k.tempo_od), pace_mps(k.tempo_do)))
        target, speed = gw.PaceTarget(lower_limit=a, upper_limit=b), (a + b) / 2
    elif k.tepova_zona:
        target = gw.HeartRateZoneTarget(zone_number=k.tepova_zona)
    if k.metre is not None:
        step = gw.create_targeted_distance_interval_step(k.metre, order, target)
        seconds = k.metre / speed
    else:
        step = gw.create_targeted_interval_step(k.sekundy, order, target)
        seconds = k.sekundy
    type_id, key = STEP_TYPES[k.typ]
    step.stepType = {"stepTypeId": type_id, "stepTypeKey": key, "displayOrder": type_id}
    return step, seconds


def build_workout(nazov: str, sport: str, bloky: list[Blok], popis: str | None) -> gw.BaseWorkout:
    order, total, steps = 1, 0.0, []
    for blok in bloky:
        group_order = order
        if blok.opakovania > 1:
            order += 1
        inner = []
        for k in blok.kroky:
            step, seconds = build_step(k, order, sport)
            inner.append(step)
            total += seconds * blok.opakovania
            order += 1
        if blok.opakovania > 1:
            steps.append(gw.create_repeat_group(blok.opakovania, inner, group_order))
        else:
            steps.extend(inner)
    cls = gw.RunningWorkout if sport == "beh" else gw.CyclingWorkout
    sport_type = cls.model_fields["sportType"].get_default(call_default_factory=True)
    return cls(
        workoutName=nazov,
        description=popis,
        estimatedDurationInSecs=round(total),
        workoutSegments=[gw.WorkoutSegment(segmentOrder=1, sportType=sport_type, workoutSteps=steps)],
    )


@mcp.tool(annotations=WRITE)
def vytvor_trening(
    nazov: Annotated[str, Field(min_length=1, max_length=80)],
    sport: Literal["beh", "bicykel"],
    bloky: Annotated[list[Blok], Field(min_length=1, max_length=30)],
    datum: Day | None = None,
    popis: Annotated[str, Field(max_length=500)] | None = None,
) -> str:
    """Vytvorí štruktúrovaný tréning v Garmin Connect a s dátumom ho naplánuje do kalendára.
    Do hodiniek sa dostane pri najbližšej synchronizácii. Interval 6x: jeden blok s opakovania=6 a krokmi interval, oddych."""
    if datum:
        days(datum, datum, 1)
    workout = build_workout(nazov, sport, bloky, popis)
    g = garmin()
    created = call(g.upload_workout, workout.to_dict())
    workout_id = created.get("workoutId")
    result = {"workoutId": workout_id, "nazov": nazov, "naplanovane": None}
    if datum:
        try:
            call(g.schedule_workout, workout_id, datum)
            result["naplanovane"] = datum
        except ToolError as e:
            result["chyba_planovania"] = f"Tréning je vytvorený, ale nie je v kalendári: {e}"
    return out(result)


@mcp.tool(annotations=DELETE)
def zmaz_trening(workout_id: Annotated[int, Field(gt=0)]) -> str:
    """Natrvalo zmaže uložený tréning z knižnice (nie zaznamenanú aktivitu). Iba na výslovnú žiadosť používateľa."""
    call(garmin().delete_workout, workout_id)
    return out({"zmazane": workout_id})


app = mcp.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")

if __name__ == "__main__":
    # Prístupový log je vypnutý, lebo adresy obsahujú jednorazové kódy.
    uvicorn.run(app, host="0.0.0.0", port=PORT, access_log=False)
