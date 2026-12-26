"""Sammelt Proxys von kostenlosen Listen im Hintergrund."""
import asyncio
import base64
import random
import binascii
import ipaddress
import logging
import re
import time
import urllib.request

from .config import workload
from .pool import Opts
from .upstream import UA, http_get_via

log = logging.getLogger("scraper")

GH = "https://raw.githubusercontent.com"
DEFAULT_SOURCES = [
    (f"{GH}/TheSpeedX/PROXY-List/master/http.txt", "http"),
    (f"{GH}/TheSpeedX/PROXY-List/master/socks4.txt", "socks4"),
    (f"{GH}/TheSpeedX/PROXY-List/master/socks5.txt", "socks5"),
    (f"{GH}/monosans/proxy-list/main/proxies/http.txt", "http"),
    (f"{GH}/monosans/proxy-list/main/proxies/socks4.txt", "socks4"),
    (f"{GH}/monosans/proxy-list/main/proxies/socks5.txt", "socks5"),
    (f"{GH}/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt", "http"),
    (f"{GH}/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt", "socks4"),
    (f"{GH}/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt", "socks5"),
    (f"{GH}/roosterkid/openproxylist/main/HTTPS_RAW.txt", "http"),
    (f"{GH}/roosterkid/openproxylist/main/SOCKS4_RAW.txt", "socks4"),
    (f"{GH}/roosterkid/openproxylist/main/SOCKS5_RAW.txt", "socks5"),
    (f"{GH}/hookzof/socks5_list/master/proxy.txt", "socks5"),
    ("https://vakhov.github.io/fresh-proxy-list/http.txt", "http"),
    ("https://vakhov.github.io/fresh-proxy-list/socks5.txt", "socks5"),
    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http"
     "&proxy_format=ipport&format=text", "http"),
    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks4"
     "&proxy_format=ipport&format=text", "socks4"),
    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks5"
     "&proxy_format=ipport&format=text", "socks5"),
    ("https://free-proxy-list.net/", "http"),
    ("https://www.sslproxies.org/", "http"),
    ("https://www.us-proxy.org/", "http"),
]

# Erkennt "ip:port", "proto://ip:port" und HTML-Tabellen "<td>ip</td><td>port</td>"
PATTERN = re.compile(
    r"(?:(https?|socks4a?|socks5h?)://)?"
    r"\b(\d{1,3}(?:\.\d{1,3}){3})\b"
    r"(?::|\s*</td>\s*<td[^>]*>\s*|[ \t]+)"
    r"(\d{2,5})\b", re.I)
PROTO_MAP = {"http": "http", "https": "http", "socks4": "socks4", "socks4a": "socks4",
             "socks5": "socks5", "socks5h": "socks5"}
MAX_BYTES = 20 * 1024 * 1024

# Veraltete Standard-URLs in bestehenden Datenbanken automatisch ersetzen
RENAMED_SOURCES = {
    f"{GH}/vakhov/fresh-proxy-lists/master/http.txt": "https://vakhov.github.io/fresh-proxy-list/http.txt",
    f"{GH}/vakhov/fresh-proxy-lists/master/socks5.txt": "https://vakhov.github.io/fresh-proxy-list/socks5.txt",
}


def parse(text: str, default_proto: str):
    out = set()
    for scheme, ip, port in PATTERN.findall(text):
        try:
            port = int(port)
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not (0 < port < 65536) or not addr.is_global:
            continue
        out.add((ip, port, PROTO_MAP.get(scheme.lower(), default_proto) if scheme else default_proto))
    return out


# Base64-kodierte (ggf. umgedrehte) Einträge, wie sie manche Seiten zur Verschleierung nutzen
B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
MAX_PAGES = 5000


def _b64(token: str):
    t = token.strip("=").replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(t, validate=True)
        return raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def decode_obfuscated(text: str) -> str:
    """Probiert jeden Base64-artigen Block: dekodieren, umgedreht dekodieren, Ergebnis umdrehen."""
    text = text.replace("\\/", "/")
    out = []
    for tok in set(B64_TOKEN.findall(text)):
        for t in (tok, tok[::-1]):
            d = _b64(t)
            if d and d.isprintable():
                out.append(d)
                out.append(d[::-1])
    return "\n".join(out)


ROW_PROTO = re.compile(r">\s*(socks5|socks4|https|http)\s*<", re.I)


def _parse_chunk(text: str, default_proto: str, decode: bool):
    found = parse(text, default_proto)
    if decode or not found:
        found |= parse(decode_obfuscated(text), default_proto)
    return found


def parse_text(text: str, default_proto: str, decode: bool):
    """Normales Parsen; mit decode=True (oder wenn nichts gefunden wurde) zusätzlich Base64/umgedreht.
    In HTML-Tabellen wird ein Typ wie "SOCKS5" aus derselben Zeile als Protokoll übernommen."""
    if "<tr" not in text:
        return _parse_chunk(text, default_proto, decode)
    found = set()
    for row in re.split(r"<tr[\s>]", text):
        m = ROW_PROTO.search(row)
        proto = PROTO_MAP[m.group(1).lower()] if m else default_proto
        found |= _parse_chunk(row, proto, decode)
    return found


def page_urls(url: str, pages: int):
    if "{page}" not in url and "{page0}" not in url:
        return [url]
    pages = max(1, min(int(pages or 1), MAX_PAGES))
    return [url.replace("{page}", str(i + 1)).replace("{page0}", str(i)) for i in range(pages)]


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read(MAX_BYTES).decode("utf-8", "replace")


class Scraper:
    def __init__(self, db, settings, checker, geoip=None, pool=None):
        self.pool = pool
        self.db = db
        self.s = settings
        self.checker = checker
        self.geoip = geoip
        self.wake = asyncio.Event()
        self._manual = False
        self.status = {"paused": False, "paused_reason": None,
                       "running": False, "last_run": None, "next_run": None, "last_new": 0, "last_found": 0,
                       "current": {}}

    def seed(self):
        if self.db.scalar("SELECT COUNT(*) FROM sources") == 0:
            self.db.many("INSERT OR IGNORE INTO sources(url, protocol) VALUES(?,?)", DEFAULT_SOURCES)
        for old, new in RENAMED_SOURCES.items():
            if self.db.scalar("SELECT COUNT(*) FROM sources WHERE url=?", (new,)):
                self.db.x("DELETE FROM sources WHERE url=?", (old,))
            else:
                self.db.x("UPDATE sources SET url=?, last_error=NULL WHERE url=?", (new, old))

    async def _fetch_via_proxy(self, url, exclude):
        """Seite über einen Proxy aus dem eigenen Pool laden (bis zu 4 verschiedene Proxys)."""
        https = url.startswith("https://")
        opts = Opts(rotate="request")
        for _ in range(4):
            p = self.pool.select(opts, "scraper", tunnel=https, exclude=exclude)
            if not p:
                break
            exclude.add(p.id)
            try:
                st, _, body = await http_get_via(p, url, 25, max_body=MAX_BYTES)
                if st == 200 and body:
                    return body.decode("utf-8", "replace"), p
            except (Exception, asyncio.TimeoutError):  # noqa: BLE001
                continue  # nicht als Proxy-Fehler werten – die Seite kann einzelne Proxys auch blocken
        return None, None

    async def fetch_source(self, src, page_limit=None, on_page=None, wait_for_pool=0):
        """Holt alle Seiten einer Quelle und gibt (gefundene Proxys, Anzahl Seiten, Hinweis) zurück.

        Mit via_proxy werden nach den ersten direct_pages Seiten alle weiteren über Proxys aus dem
        eigenen Pool geladen (pro Seite ein anderer). Gibt es noch keine, wird bis zu wait_for_pool Sekunden
        gewartet (direkt geladene Seiten werden über on_page sofort gespeichert und vom Checker geprüft).
        Danach wird abgebrochen statt direkt weiterzumachen; der Rest folgt beim nächsten Scrape.
        """
        found = set()
        urls = page_urls(src["url"], src.get("max_pages") or 1)
        if page_limit:
            urls = urls[:page_limit]
        via = bool(src.get("via_proxy")) and self.pool is not None
        direct = max(0, int(src.get("direct_pages") or 0))
        delay = max(0.0, float(src.get("page_delay") if src.get("page_delay") is not None else 1))
        https = src["url"].startswith("https://")
        pages, fails, note = 0, 0, None
        for i, url in enumerate(urls):
            if self.s.scraper_paused and not page_limit:
                note = f"nach {pages} Seite(n) angehalten: Scraper pausiert"
                break
            self.status["current"][src["url"]] = {"page": i + 1, "of": len(urls)}
            use_proxy = via and i >= direct
            if use_proxy and self.pool.count(Opts(), tunnel=https) == 0:
                waited = 0
                while waited < wait_for_pool and self.pool.count(Opts(), tunnel=https) == 0:
                    self.status["current"][src["url"]] = {"page": i + 1, "of": len(urls), "waiting": True}
                    await asyncio.sleep(15)
                    waited += 15
                if self.pool.count(Opts(), tunnel=https) == 0:
                    note = f"nach {pages} Seite(n) angehalten: noch keine Proxys im Pool"
                    break
            tried = set()
            text = None
            for attempt in range(2):  # leere Seite über Proxy: einmal mit anderem Proxy gegenprüfen
                if use_proxy:
                    text, _ = await self._fetch_via_proxy(url, tried)
                else:
                    try:
                        text = await asyncio.to_thread(fetch, url)
                    except Exception:  # noqa: BLE001
                        if i == 0:
                            raise
                        text = None
                if text is None:
                    break
                new = await asyncio.to_thread(parse_text, text, src["protocol"], bool(src.get("decode")))
                new -= found
                if new or not use_proxy:
                    break
            if text is None:
                fails += 1
                if not use_proxy or fails >= 3:
                    note = (f"nach {pages} Seite(n) beendet: Seite {i + 1} nicht ladbar"
                            if use_proxy else None)
                    break
                continue
            fails = 0
            pages += 1
            if not new:
                break  # Ende der Liste
            found |= new
            if on_page:
                await on_page(new)
            if i + 1 < len(urls) and delay:
                await asyncio.sleep(delay * random.uniform(0.7, 1.3))  # Seite nicht überlasten
        self.status["current"].pop(src["url"], None)
        return found, pages, note

    async def save(self, found, url):
        rows = await asyncio.to_thread(self._build_rows, {k: url for k in found}, time.time())
        await self.db.many_chunked(
            "INSERT INTO proxies(host,port,protocol,source,first_seen,last_seen,geo_cc,prio,next_check) "
            "VALUES(?,?,?,?,?,?,?,?,0) ON CONFLICT(host,port,protocol) "
            "DO UPDATE SET last_seen=excluded.last_seen, geo_cc=COALESCE(proxies.geo_cc, excluded.geo_cc)",
            rows)
        self.checker.wake.set()

    async def scrape_source(self, src, alive):
        try:
            on_page = None
            if src.get("via_proxy") or (src.get("max_pages") or 1) > 1:
                async def on_page(new):  # Mehrseiten-Quellen laufend speichern, damit der Checker früh startet
                    await self.save(new, src["url"])
            found, pages, note = await self.fetch_source(src, on_page=on_page, wait_for_pool=600)
            n_alive = len(found & alive)
            self.db.x("UPDATE sources SET last_fetch=?, last_count=?, last_alive=?, last_error=? WHERE id=?",
                      (time.time(), len(found), n_alive, note, src["id"]))
            return found
        except Exception as e:  # noqa: BLE001
            self.db.x("UPDATE sources SET last_fetch=?, last_error=? WHERE id=?",
                      (time.time(), str(e)[:300], src["id"]))
            log.warning("Quelle fehlgeschlagen %s: %s", src["url"], e)
            return set()

    def _build_rows(self, merged: dict, now: float):
        pref = set(self.s.preferred_countries)
        geo = self.geoip if self.geoip and self.geoip.ready else None
        cache = {}
        rows = []
        for (ip, port, proto), url in merged.items():
            cc = None
            if geo:
                cc = cache.get(ip)
                if cc is None:
                    cc = cache[ip] = geo.lookup(ip) or "ZZ"
            rows.append((ip, port, proto, url[:200], now, now, cc, 1 if cc in pref else 2))
        return rows

    async def scrape_all(self):
        self.status["running"] = True
        try:
            sources = self.db.q("SELECT * FROM sources WHERE enabled=1")
            alive = {(r["host"], r["port"], r["protocol"]) for r in
                     self.db.q("SELECT host, port, protocol FROM proxies WHERE status='alive'")}
            sem = asyncio.Semaphore(6)
            before = self.db.scalar("SELECT COUNT(*) FROM proxies")
            total = {"rows": 0}

            async def one(src):
                async with sem:
                    found = await self.scrape_source(src, alive)
                await self.save(found, src["url"])  # sofort speichern, nicht auf alle Quellen warten
                total["rows"] += len(found)

            await asyncio.gather(*(one(s) for s in sources))
            now = time.time()
            new = self.db.scalar("SELECT COUNT(*) FROM proxies") - before
            self.status.update(last_run=now, last_found=total["rows"], last_new=new)  # inkl. Duplikate
            log.info("Scrape: %d Proxys gefunden, %d neu aus %d Quellen", total["rows"], new, len(sources))
            await self.checker.backfill_geo()
            self.checker.wake.set()
        finally:
            self.status["running"] = False

    def trigger(self):
        """Manueller Scrape (Knopf im Dashboard) – läuft auch, wenn automatische Scrapes gerade nicht dürfen."""
        self._manual = True
        self.wake.set()

    async def run(self):
        self.seed()
        while True:
            w = workload(self.s)
            interval = max(1, self.s.scrape_interval_min) * 60
            last = self.status["last_run"]
            due = last is None or time.time() - last >= interval
            manual, self._manual = self._manual, False
            self.status.update(paused=not w["scrape_allowed"], paused_reason=w["scraper_reason"])
            if manual or (w["scrape_allowed"] and due):
                try:
                    await self.scrape_all()
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001
                    log.exception("Scraper-Fehler")
                last = self.status["last_run"] or time.time()
            self.status["next_run"] = (last + interval) if (w["scrape_allowed"] and last) else None
            try:  # jede Minute neu bewerten (Zeitfenster, Schalter), sofort bei manuellem Start
                await asyncio.wait_for(self.wake.wait(), 60)
            except asyncio.TimeoutError:
                pass
            self.wake.clear()
