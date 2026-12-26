"""Offline-GeoIP (IPv4 → Ländercode) aus einer frei verfügbaren CSV-Datenbank.

Wird genutzt, um das Land eines Proxys schon VOR der Prüfung zu kennen (Host-IP) und um Exit-IPs
ohne Online-Anfragen einem Land zuzuordnen. Format der CSV: start,end,cc – als IP-Adressen oder als Zahlen.
"""
import asyncio
import bisect
import logging
import os
import socket
import struct
import time
import urllib.request
from array import array

log = logging.getLogger("geoip")

# Mehrere Quellen, die erste funktionierende gewinnt (alle frei nutzbar, siehe README)
DEFAULT_URLS = [
    "https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-country/dbip-country-ipv4-num.csv",
    "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv4-num.csv",
    "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv4.csv",
    "https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-country/dbip-country-ipv4.csv",
    "https://cdn.jsdelivr.net/npm/@ip-location-db/geolite2-country/geolite2-country-ipv4.csv",
]
MAX_AGE_DAYS = 7
MAX_BYTES = 200 * 1024 * 1024


def ip_to_int(ip: str):
    try:
        return struct.unpack("!I", socket.inet_aton(ip))[0]
    except OSError:
        return None


def _parse_csv(path):
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split(",")
            if len(parts) < 3:
                continue
            a, b, cc = parts[0], parts[1], parts[2].strip().upper()
            if len(cc) != 2:
                continue
            if "." in a:
                a, b = ip_to_int(a), ip_to_int(b)
                if a is None or b is None:
                    continue
            else:
                try:
                    a, b = int(a), int(b)
                except ValueError:
                    continue
                if b > 0xFFFFFFFF:
                    continue
            rows.append((a, b, cc))
    rows.sort()
    starts, ends = array("I"), array("I")
    codes = []
    intern = {}
    for a, b, cc in rows:
        starts.append(a)
        ends.append(b)
        codes.append(intern.setdefault(cc, cc))
    return starts, ends, codes


class GeoIP:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "geoip-country-ipv4.csv")
        self.starts, self.ends, self.codes = array("I"), array("I"), []
        self.status = {"loaded": False, "entries": 0, "source": None, "file_age_days": None, "error": None}
        urls = os.environ.get("GEOIP_URL")
        self.urls = [urls] if urls else DEFAULT_URLS
        self.on_loaded = []

    @property
    def ready(self):
        return bool(self.codes)

    def lookup(self, ip: str):
        n = ip_to_int(ip)
        if n is None or not self.codes:
            return None
        i = bisect.bisect_right(self.starts, n) - 1
        if i >= 0 and n <= self.ends[i]:
            cc = self.codes[i]
            return None if cc == "ZZ" else cc
        return None

    def _download(self):
        last_err = None
        for url in self.urls:
            tmp = self.path + ".tmp"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "proxy-rotator"})
                with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
                    total = 0
                    while chunk := r.read(1 << 20):
                        total += len(chunk)
                        if total > MAX_BYTES:
                            raise ValueError("Datei zu groß")
                        f.write(chunk)
                starts, _, _ = _parse_csv(tmp)
                if len(starts) < 10000:
                    raise ValueError(f"nur {len(starts)} Einträge – kein gültiges Format")
                os.replace(tmp, self.path)
                return url
            except Exception as e:  # noqa: BLE001
                last_err = f"{url}: {e}"
                log.warning("GeoIP-Download fehlgeschlagen: %s", last_err)
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        raise RuntimeError(last_err or "keine Quelle")

    def _load(self):
        starts, ends, codes = _parse_csv(self.path)
        self.starts, self.ends, self.codes = starts, ends, codes
        self.status.update(loaded=True, entries=len(codes), error=None,
                           file_age_days=round((time.time() - os.path.getmtime(self.path)) / 86400, 1))

    async def ensure(self, force=False):
        """Datei laden; fehlt sie oder ist sie älter als 7 Tage, neu herunterladen."""
        exists = os.path.exists(self.path)
        if exists and not self.ready:
            try:
                await asyncio.to_thread(self._load)
                log.info("GeoIP geladen: %d Bereiche", self.status["entries"])
                await self._notify()
            except Exception as e:  # noqa: BLE001
                self.status["error"] = str(e)
        stale = not exists or time.time() - os.path.getmtime(self.path) > MAX_AGE_DAYS * 86400
        if force or stale:
            try:
                src = await asyncio.to_thread(self._download)
                await asyncio.to_thread(self._load)
                self.status["source"] = src
                log.info("GeoIP aktualisiert aus %s: %d Bereiche", src, self.status["entries"])
                await self._notify()
            except Exception as e:  # noqa: BLE001
                self.status["error"] = str(e)[:300]
                if not self.ready:
                    log.warning("Keine GeoIP-Datenbank verfügbar – Länder-Vorrang beim Prüfen ist inaktiv")

    async def _notify(self):
        for cb in self.on_loaded:
            try:
                await cb()
            except Exception:  # noqa: BLE001
                log.exception("GeoIP-Callback fehlgeschlagen")

    async def run(self):
        while True:
            await self.ensure()
            await asyncio.sleep(6 * 3600)
