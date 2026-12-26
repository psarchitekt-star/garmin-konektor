# Garmin konektor pre Claude

Vlastný konektor (vzdialený MCP server), ktorý funguje v Claude na Androide, webe aj v počítači.

## Nasadenie z mobilu (Render, bezplatný plán)

1. V prehliadači otvor https://dashboard.render.com a prihlás sa cez GitHub.
2. **New → Blueprint** a vyber tento repozitár.
3. Do `ALLOWED_EMAIL` napíš e-mail, ktorým sa prihlasuješ do Garmin Connect. Nikto iný sa potom neprihlási.
4. Potvrď nasadenie a počkaj, kým bude služba **Live**.
5. Otvor adresu služby (`https://….onrender.com`). Stránka ukáže adresu pre Claude, končí sa na `/mcp`.

## Pripojenie v Claude

1. V prehliadači otvor https://claude.ai a v nastaveniach konektorov pridaj **vlastný konektor**.
2. Vlož adresu končiacu na `/mcp`, OAuth polia nechaj prázdne.
3. Ťukni na pripojenie, prihlás sa do Garminu a zadaj overovací kód, ak ho Garmin pošle.
4. Konektor sa objaví aj v aplikácii Claude na Androide.

## Bezpečnosť

- Heslo sa použije raz pri prihlásení, neukladá sa a nezapisuje do logov.
- Garmin tokeny sú zašifrované v tokenoch, ktoré drží Claude. Server nemá databázu.
- `SECRET_KEY` nikomu neukazuj. Keď ho zmeníš, všetky pripojenia prestanú platiť.

## Obmedzenia

- Garmin nemá pre jednotlivcov oficiálne API. Knižnica `garminconnect` používa neoficiálny prístup, ktorý môže prestať fungovať.
- Garmin môže blokovať prihlásenia z adries hostingu (chyba 429).
- Bezplatný Render po nečinnosti zaspí, prvá odpoveď potom môže trvať asi minútu.

## Testy

    pip install -r requirements.txt pytest httpx2 && pytest
