# Proxy-Rotator

Ein Docker-Container, der selbst als HTTP/HTTPS-Proxy arbeitet und jede eingehende Anfrage über einen rotierenden Pool kostenloser Proxys weiterleitet. Der Pool wird im Hintergrund gescraped, auf Anonymität, HTTPS-Fähigkeit und Latenz geprüft und nach Land sortiert. Ein internes Dashboard zeigt alles an und steuert es.

## Start

```bash
# Passwort in docker-compose.yml anpassen, dann:
docker compose up -d --build
docker compose logs -f
```

- Proxy: `http://localhost:8080` (HTTP und HTTPS über CONNECT)
- Dashboard: `http://localhost:8000`

Ohne `DASHBOARD_PASSWORD` wird ein Passwort generiert, ins Log geschrieben und unter `/data/dashboard_password.txt` gespeichert.

Nach dem Start dauert es ein paar Minuten, bis die ersten Proxys geprüft sind. Bis dahin antwortet der Proxy mit `503`.

## Verwendung

```bash
curl -x http://localhost:8080 https://api.ipify.org
```

Optionen pro Anfrage stehen im **Benutzernamen** des Proxy-Logins (Paare `schlüssel-wert`, verbunden mit `-`). Das Passwort ist `PROXY_PASSWORD`, oder beliebig, wenn keins gesetzt ist:

| Option | Beispiel | Wirkung |
|---|---|---|
| `country` | `country-de`, `country-de_at_ch`, `country-any` | Nur Proxys aus diesen Ländern (Exit-IP) |
| `rotate` | `rotate-request`, `rotate-time`, `rotate-sticky` | Rotationsmodus für diese Anfrage |
| `session` | `session-job42` | Sticky: gleiche Session = gleicher Proxy (setzt `rotate-sticky`) |
| `anon` | `anon-elite` | Mindest-Anonymität |
| `proto` | `proto-socks5`, `proto-http_socks5` | Nur diese Upstream-Typen |

```bash
curl -x http://country-de-session-abc:PASSWORT@localhost:8080 https://example.com
```

Alternativ gehen die Header `X-Proxy-Country`, `X-Proxy-Rotate`, `X-Proxy-Session`, `X-Proxy-Anon` und `X-Proxy-Protocol` (bei curl mit `--proxy-header`). Sie werden vor dem Weiterleiten entfernt. Ohne Optionen gelten die Standardwerte aus dem Dashboard.

## Verschleierte Quellen und mehrere Seiten

Beim Hinzufügen einer Quelle im Dashboard gibt es zwei Optionen:

- **Base64 / umgedreht dekodieren**: Sucht im Seiteninhalt nach Base64-Blöcken und probiert jeden auf vier Arten: normal dekodiert, umgedreht dekodiert, und jeweils das Ergebnis umgedreht. So werden Seiten erkannt, die `ip:port` z. B. als `base64(umgedreht)` ausliefern. Findet eine Quelle auf normalem Weg nichts, wird das automatisch versucht.
- **Seiten**: Mit `{page}` (Zählung ab 1) oder `{page0}` (ab 0) in der URL wird geblättert, z. B. `https://beispiel.at/api/proxies?page={page}`. Es geht bis zur eingestellten Seitenzahl (höchstens 5.000), mit einstellbarer **Pause** zwischen den Seiten (±30 % Zufall). Liefert eine Seite nichts Neues, wird abgebrochen. Gefundene Proxys werden bei Mehrseiten-Quellen nach jeder Seite gespeichert, und der Checker legt sofort los.
- **Über eigene Proxys ab Seite N**: Die Seiten davor werden direkt geladen, ab Seite N jede Seite über einen anderen geprüften Proxy aus dem eigenen Pool (bis zu 4 Versuche pro Seite). Bringt eine Seite über einen Proxy nichts, wird sie mit einem zweiten Proxy gegengeprüft, bevor das Ende angenommen wird. Sind noch keine geprüften Proxys im Pool, wartet der Scraper bis zu 10 Minuten. Danach hört er auf und macht beim nächsten Durchlauf weiter. Direkt weitergeladen wird nie.

Mit **Vorschau** testest du eine Quelle, ohne sie zu speichern. Die Vorschau lädt höchstens 3 Seiten.

Lädt eine Seite die Liste per JavaScript nach, trägst du die nachgeladene Adresse als Quelle ein und nicht die Seite selbst. Die Adresse findest du in den Browser-Entwicklertools unter Netzwerk.

## Rotationsmodi

- **Pro Anfrage**: Jede Verbindung geht über einen anderen Proxy. Schnelle Proxys werden bevorzugt.
- **Zeitbasiert**: Derselbe Proxy bleibt `rotation_interval_s` Sekunden aktiv (getrennt pro Filterkombination).
- **Sticky**: Pro Session-ID oder sonst pro Client-IP bleibt derselbe Proxy für `sticky_ttl_s` Sekunden.

Fällt ein Proxy aus, wird automatisch der nächste genommen (`max_retries`). Nach `dead_after_fails` Fehlern in Folge fliegt er aus dem Pool.

## So wird geprüft

1. **Scraper**: Holt alle aktivierten Quellen. Für jede Host-IP wird sofort per **Offline-GeoIP** das Land bestimmt. Proxys aus den **bevorzugten Ländern** (Einstellungen, Standard `AT`) kommen in der Warteschlange nach vorne.
2. **Vortest**: Ein schneller TCP-Verbindungstest (Standard: 1.500 parallel, 2,5 s Timeout). Der Großteil der Gratis-Proxys fällt hier schon raus, ohne die teure Prüfung zu belegen.
3. **Volle Prüfung** (nur bei offenem Port): Ein IP-Judge (`httpbin.org/get`, `azenv.net`) wird über den Proxy aufgerufen und mit der eigenen öffentlichen IP verglichen:
   - *transparent*: Deine echte IP ist sichtbar. Diese Proxys werden standardmäßig nie benutzt.
   - *anonymous*: Proxy-Header wie `Via` oder `X-Forwarded-For` sind sichtbar.
   - *elite*: Kein Hinweis auf einen Proxy.
   Danach folgt ein HTTPS-Test. Das Land der Exit-IP kommt aus der Offline-GeoIP, ip-api.com dient nur als Rückfall.
4. **Reihenfolge**: aktive Proxys (erneut prüfen) → bevorzugte Länder → alle anderen. Die Worker laufen durchgehend, ohne Pakete.
5. **Tote Proxys** werden nicht gelöscht, sondern nach `dead_backoff_h` erneut geprüft (Standard: nach 1, 3, dann alle 7 Tage). Erst wenn ein Proxy `purge_unlisted_days` Tage in keiner Quelle mehr auftaucht, wird er entfernt. Neu geprüft wird also fast nur, was wirklich neu ist.

Im Tab „Quellen“ zeigt die Spalte **Aktiv**, wie viele Proxys einer Quelle gerade funktionieren. Quellen mit 0 % kannst du abschalten.

### Pausieren und Zeitfenster

- **Schalter** in der Übersicht (Karte „Checker“): **Checker pausieren/fortsetzen** und **Scraper pausieren/fortsetzen**. Die Schalter wirken sofort und bleiben auch nach einem Neustart erhalten. Beim Pausieren werden wartende Einträge freigegeben und nach dem Fortsetzen sofort weiter geprüft. Ein pausierter Scraper bricht auch lange Mehrseiten-Quellen nach der aktuellen Seite ab. „Jetzt scrapen“ funktioniert trotzdem.
- **Zeitfenster** (Einstellungen): In den Fenstern (z. B. `23:00-06:00`, mehrere mit Komma, über Mitternacht möglich, gleiche Start- und Endzeit heißt ganztägig) gelten eigene, höhere Werte für Vortests und volle Prüfungen. Außerhalb gelten die normalen Werte. Optional:
  - **außerhalb nicht prüfen**: Der Checker läuft nur in den Fenstern.
  - **automatisch nur im Fenster scrapen**: Geplante Scrapes laufen nur in den Fenstern, manuelle jederzeit.
  Maßgeblich ist die eingestellte Zeitzone (Standard `Europe/Vienna`), unabhängig von der Zeitzone des Containers.

### Offline-GeoIP

Beim Start wird eine freie IPv4-Länderdatenbank nach `/data/geoip-country-ipv4.csv` geladen und wöchentlich erneuert. Standard ist DB-IP Lite über [sapics/ip-location-db](https://github.com/sapics/ip-location-db) mit mehreren Ausweichquellen. Die DB-IP-Daten stehen unter CC BY 4.0, IP-Geolocation by [DB-IP](https://db-ip.com). Eine eigene Quelle setzt du über `GEOIP_URL` (CSV `start,end,cc` als IPs oder Zahlen). Du kannst die Datei auch selbst ins Volume legen.

Das Land der Host-IP ist eine Schätzung vor der Prüfung. Maßgeblich für `country-xx` ist nach der Prüfung das Land der Exit-IP.

### Leistung

- `prefilter_concurrency` und `check_concurrency` regeln die Parallelität. Auf einem normalen Linux-Host sind 2.000 bis 3.000 Vortests möglich. Einfache Heimrouter können bei sehr vielen Verbindungen instabil werden.
- Die Compose-Datei setzt `ulimits.nofile` auf 65536.
- `uvloop` wird automatisch genutzt, wenn installiert (im Image enthalten).

## Umgebungsvariablen

| Variable | Standard | |
|---|---|---|
| `DASHBOARD_PASSWORD` | generiert | Login fürs Dashboard |
| `PROXY_PASSWORD` | leer | Wenn gesetzt, verlangt der Proxy einen Login (`407` ohne) |
| `PROXY_PORT` / `DASHBOARD_PORT` | 8080 / 8000 | |
| `SECRET_KEY` | generiert | Signiert das Session-Cookie |
| `DATA_DIR` | `/data` | SQLite-Datenbank und Secrets (Volume) |
| `LOG_LEVEL` | INFO | |
| `GEOIP_URL` | – | Eigene Quelle für die Offline-GeoIP-CSV |
| `DISABLE_UVLOOP` | – | `1` = Standard-asyncio statt uvloop verwenden (zur Fehlersuche) |

Alle anderen Einstellungen werden im Dashboard geändert und in der Datenbank gespeichert.

## Sicherheit

- **Kostenlose Proxys sind nicht vertrauenswürdig.** Der Betreiber kann unverschlüsselten `http://`-Traffic mitlesen und verändern. Schick Logins und Cookies nur über `https://`. Dort ist die Verbindung bis zum Ziel verschlüsselt (CONNECT-Tunnel).
- In der Compose-Datei sind die Ports standardmäßig nur an `127.0.0.1` gebunden. Wenn du sie fürs LAN öffnest, setze `PROXY_PASSWORD`. Ein offener Proxy im Internet wird sehr schnell missbraucht.
- Halte dich an die Nutzungsbedingungen der Quell- und Zielseiten.

## Aufbau

```
app/
  main.py          Startet alles in einem asyncio-Prozess
  proxy_server.py  Eingehender HTTP/HTTPS-Proxy, Retry, Statistik
  pool.py          Proxy-Pool, Filter, Rotationsmodi, Optionen aus Benutzername/Header
  upstream.py      HTTP CONNECT, SOCKS4/4a, SOCKS5, Mini-HTTP-Client
  scraper.py       Quellen holen und ip:port parsen
  checker.py       Anonymität, HTTPS, Latenz
  geoip.py         Offline-GeoIP (IPv4 → Land)
  geo.py           Land der Exit-IP (offline, Rückfall ip-api.com)
  dashboard.py     Starlette-App, Login, JSON-API
  static/          Dashboard-Oberfläche (Vanilla JS, keine externen Ressourcen)
```
