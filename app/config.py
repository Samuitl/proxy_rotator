"""Umgebungsvariablen und im Dashboard änderbare Einstellungen."""
import json
import logging
import os
import re
import secrets
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

log = logging.getLogger("config")

DATA_DIR = os.environ.get("DATA_DIR", "/data")
PROXY_HOST = os.environ.get("PROXY_HOST", "0.0.0.0")
PROXY_PORT = int(os.environ.get("PROXY_PORT", "8080"))
DASHBOARD_HOST = os.environ.get("DASHBOARD_HOST", "0.0.0.0")
DASHBOARD_PORT = int(os.environ.get("DASHBOARD_PORT", "8000"))
PROXY_PASSWORD = os.environ.get("PROXY_PASSWORD", "")


def _persisted_secret(env_name: str, filename: str, nbytes: int) -> str:
    val = os.environ.get(env_name)
    if val:
        return val
    path = os.path.join(DATA_DIR, filename)
    if os.path.exists(path):
        with open(path) as f:
            return f.read().strip()
    val = secrets.token_urlsafe(nbytes)
    with open(path, "w") as f:
        f.write(val)
    os.chmod(path, 0o600)
    return val


def load_secrets():
    os.makedirs(DATA_DIR, exist_ok=True)
    secret_key = _persisted_secret("SECRET_KEY", "secret.key", 32)
    generated = not os.environ.get("DASHBOARD_PASSWORD") and not os.path.exists(
        os.path.join(DATA_DIR, "dashboard_password.txt"))
    dash_pw = _persisted_secret("DASHBOARD_PASSWORD", "dashboard_password.txt", 12)
    if generated:
        log.warning("Kein DASHBOARD_PASSWORD gesetzt. Generiertes Passwort: %s "
                    "(gespeichert in %s/dashboard_password.txt)", dash_pw, DATA_DIR)
    return secret_key, dash_pw


ROTATION_MODES = ("request", "time", "sticky")
ANONYMITY_LEVELS = ("transparent", "anonymous", "elite")
PROTOCOLS = ("http", "socks4", "socks5")

DEFAULTS = {
    # Rotation
    "rotation_mode": "request",        # request | time | sticky
    "rotation_interval_s": 60,         # für "time"
    "sticky_ttl_s": 600,               # für "sticky"
    "max_retries": 3,                  # weitere Proxys bei Fehlern
    "connect_timeout_s": 10,
    "response_timeout_s": 25,
    # Filter für die Rotation (Standard, pro Anfrage überschreibbar)
    "default_countries": [],           # leer = alle
    "exclude_countries": [],
    "min_anonymity": "anonymous",
    "max_latency_ms": 0,               # 0 = egal
    "allowed_protocols": ["http", "socks4", "socks5"],
    # Hintergrundjobs
    "scrape_interval_min": 30,
    "recheck_interval_min": 15,
    "check_concurrency": 200,          # volle Prüfungen gleichzeitig
    "check_timeout_s": 10,
    "prefilter_concurrency": 1500,     # schnelle TCP-Vortests gleichzeitig
    "prefilter_timeout_s": 2.5,
    "dead_after_fails": 3,
    "dead_backoff_h": [24, 72, 168],   # tote Proxys erst nach 1, 3, 7 Tagen erneut prüfen
    "purge_unlisted_days": 7,          # nicht mehr gelistete, inaktive Proxys löschen
    "preferred_countries": ["AT"],     # zuerst prüfen (Land der Host-IP laut Offline-GeoIP)
    # Schalter
    "checker_paused": False,
    "scraper_paused": False,
    # Zeitfenster, in denen stärker gearbeitet werden darf (z. B. nachts)
    "schedule_enabled": False,
    "schedule_windows": ["23:00-06:00"],
    "timezone": "Europe/Vienna",
    "window_prefilter_concurrency": 3000,
    "window_check_concurrency": 400,
    "outside_window_pause_checker": False,  # außerhalb der Zeitfenster gar nicht prüfen
    "scrape_only_in_window": False,         # automatische Scrapes nur in den Zeitfenstern
    # IP-Checker
    "judges": [
        {"url": "http://httpbin.org/get", "type": "httpbin"},
        {"url": "http://azenv.net/", "type": "azenv"},
    ],
    "https_test_url": "https://httpbin.org/get",
}


def _countries(v):
    if isinstance(v, str):
        v = [x for x in v.replace(";", ",").replace(" ", ",").split(",")]
    out = []
    for c in v or []:
        c = str(c).strip().upper()
        if len(c) == 2 and c.isalpha() and c not in out:
            out.append(c)
    return out


class Settings:
    def __init__(self, db):
        self.db = db
        self._v = dict(DEFAULTS)
        for row in db.q("SELECT key, value FROM settings"):
            if row["key"] in DEFAULTS:
                try:
                    self._v[row["key"]] = json.loads(row["value"])
                except ValueError:
                    pass

    def __getattr__(self, name):
        v = self.__dict__.get("_v")
        if v is not None and name in v:
            return v[name]
        raise AttributeError(name)

    def all(self):
        return dict(self._v)

    def update(self, data: dict):
        errors = {}
        new = {}
        for k, v in data.items():
            if k not in DEFAULTS:
                continue
            d = DEFAULTS[k]
            try:
                if k == "rotation_mode":
                    if v not in ROTATION_MODES:
                        raise ValueError("ungültig")
                elif k == "min_anonymity":
                    if v not in ANONYMITY_LEVELS:
                        raise ValueError("ungültig")
                elif k in ("default_countries", "exclude_countries"):
                    v = _countries(v)
                elif k == "schedule_windows":
                    v = parse_windows(v)
                elif k == "timezone":
                    ZoneInfo(str(v))
                    v = str(v)
                elif k == "preferred_countries":
                    v = _countries(v)
                elif k == "dead_backoff_h":
                    if isinstance(v, str):
                        v = [x for x in v.replace(";", ",").replace(" ", ",").split(",") if x.strip()]
                    v = [float(x) for x in v]
                    v = [int(x) if x == int(x) else x for x in v]
                    if not v or any(x <= 0 for x in v):
                        raise ValueError("Liste positiver Stunden, z. B. 24, 72, 168")
                elif k == "allowed_protocols":
                    v = [p for p in v if p in PROTOCOLS]
                    if not v:
                        raise ValueError("mindestens ein Protokoll")
                elif k == "judges":
                    js = []
                    for j in v:
                        if j.get("type") not in ("httpbin", "azenv", "ip"):
                            raise ValueError(f"Typ unbekannt: {j.get('type')}")
                        if not str(j.get("url", "")).startswith("http://"):
                            raise ValueError("Judge-URLs müssen http:// sein (sonst sind Header nicht sichtbar)")
                        js.append({"url": j["url"], "type": j["type"]})
                    if not js:
                        raise ValueError("mindestens ein Judge")
                    v = js
                elif isinstance(d, bool):
                    v = v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "on", "ja", "yes")
                elif isinstance(d, int):
                    v = int(v)
                    if v < 0:
                        raise ValueError("muss >= 0 sein")
                elif isinstance(d, float):
                    v = float(v)
                elif isinstance(d, str):
                    v = str(v)
                new[k] = v
            except (ValueError, TypeError, AttributeError, KeyError) as e:
                errors[k] = str(e)
        if errors:
            return errors
        for k, v in new.items():
            self._v[k] = v
            self.db.x("INSERT INTO settings(key,value) VALUES(?,?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, json.dumps(v)))
        return {}


def prio_sql(settings):
    """SQL-Ausdruck für die Priorität nicht-aktiver Proxys (1 = bevorzugtes Land, 2 = sonstige)."""
    pref = list(settings.preferred_countries)
    if not pref:
        return "2", []
    return f"CASE WHEN geo_cc IN ({','.join('?' * len(pref))}) THEN 1 ELSE 2 END", pref


def backoff_seconds(settings, streak: int) -> float:
    steps = settings.dead_backoff_h or [24]
    return steps[min(max(streak, 1), len(steps)) - 1] * 3600


_WIN = re.compile(r"^\s*(\d{1,2})(?::(\d{2}))?\s*-\s*(\d{1,2})(?::(\d{2}))?\s*$")


def parse_windows(v):
    """'23:00-06:00, 12-13' oder Liste → ['23:00-06:00', '12:00-13:00']"""
    items = v if isinstance(v, list) else re.split(r"[,;\n]+", str(v))
    out = []
    for it in items:
        it = str(it).strip()
        if not it:
            continue
        m = _WIN.match(it)
        if not m:
            raise ValueError(f"Format HH:MM-HH:MM erwartet: {it!r}")
        h1, m1, h2, m2 = int(m[1]), int(m[2] or 0), int(m[3]), int(m[4] or 0)
        if not (0 <= h1 <= 24 and 0 <= h2 <= 24 and m1 < 60 and m2 < 60):
            raise ValueError(f"ungültige Uhrzeit: {it!r}")
        out.append(f"{h1 % 24:02d}:{m1:02d}-{h2 % 24:02d}:{m2:02d}")
    return out


def _minutes(hhmm):
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def schedule_state(settings, now=None):
    """Ist gerade ein Zeitfenster aktiv? Liefert auch, bis wann bzw. ab wann."""
    st = {"enabled": bool(settings.schedule_enabled), "in_window": False, "until": None, "next": None}
    wins = settings.schedule_windows or []
    if not st["enabled"] or not wins:
        return st
    try:
        tz = ZoneInfo(settings.timezone)
    except Exception:  # noqa: BLE001
        tz = ZoneInfo("UTC")
    local = now or datetime.now(tz)
    cur = local.hour * 60 + local.minute
    starts = []
    for w in wins:
        a, b = (_minutes(x) for x in w.split("-"))
        inside = (a == b) or (a < b and a <= cur < b) or (a > b and (cur >= a or cur < b))
        if inside:
            st["in_window"] = True
            st["until"] = "rund um die Uhr" if a == b else w.split("-")[1]
        starts.append((a - cur) % 1440 or 1440)
    if not st["in_window"]:
        nxt = local + timedelta(minutes=min(starts))
        st["next"] = nxt.strftime("%H:%M")
    return st


def workload(settings):
    """Was Checker und Scraper gerade dürfen (Schalter + Zeitfenster)."""
    sch = schedule_state(settings)
    boost = sch["in_window"]
    reason = None
    if settings.checker_paused:
        reason = "manuell pausiert"
    elif sch["enabled"] and not boost and settings.outside_window_pause_checker:
        reason = "außerhalb der Zeitfenster"
    return {
        "schedule": sch,
        "boost": boost,
        "checker_paused": reason is not None,
        "checker_reason": reason,
        "prefilter": settings.window_prefilter_concurrency if boost else settings.prefilter_concurrency,
        "check": settings.window_check_concurrency if boost else settings.check_concurrency,
        "scrape_allowed": not settings.scraper_paused and not (sch["enabled"] and settings.scrape_only_in_window
                                                               and not boost),
        "scraper_reason": "manuell pausiert" if settings.scraper_paused else (
            "nur im Zeitfenster" if sch["enabled"] and settings.scrape_only_in_window and not boost else None),
    }
