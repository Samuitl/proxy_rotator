"""Prüft Proxys auf Erreichbarkeit, Anonymität, HTTPS-Fähigkeit und Latenz."""
import asyncio
import ipaddress
import json
import logging
import random
import time
import urllib.request
from collections import deque

from .config import backoff_seconds, prio_sql, workload

from .pool import Proxy
from .upstream import http_get_via

log = logging.getLogger("checker")

REVEALING = {"x-forwarded-for", "via", "forwarded", "x-real-ip", "proxy-connection", "x-proxy-id",
             "client-ip", "x-client-ip", "x-forwarded-host", "x-originating-ip", "x-proxy-connection",
             "x-forwarded-proto", "x-forwarded-server", "x-bluecoat-via", "proxy-agent"}
REAL_IP_URLS = ["https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip",
                "https://checkip.amazonaws.com"]


def _valid_ip(s):
    try:
        return str(ipaddress.ip_address(s.strip()))
    except ValueError:
        return None


def classify(jtype: str, body: bytes, real_ip: str | None):
    """Gibt (anonymity, exit_ip) zurück oder (None, None) wenn die Antwort unbrauchbar ist."""
    text = body.decode("utf-8", "replace")
    origin, hdrs = [], set()
    if jtype == "httpbin":
        try:
            d = json.loads(text)
        except ValueError:
            return None, None
        origin = [x.strip() for x in str(d.get("origin", "")).split(",") if x.strip()]
        hdrs = {k.lower() for k in (d.get("headers") or {})}
    elif jtype == "azenv":
        env = {}
        for ln in text.splitlines():
            if " = " in ln:
                k, v = ln.split(" = ", 1)
                env[k.strip().upper()] = v.strip()
        if "REMOTE_ADDR" not in env:
            return None, None
        origin = [x.strip() for x in env.get("HTTP_X_FORWARDED_FOR", "").split(",") if x.strip()]
        origin.append(env["REMOTE_ADDR"])
        hdrs = {k[5:].lower().replace("_", "-") for k in env if k.startswith("HTTP_")}
    elif jtype == "ip":
        origin = [text.strip()]
    origin = [ip for ip in (_valid_ip(o) for o in origin) if ip]
    if not origin:
        return None, None
    exit_ip = origin[-1]
    if real_ip and real_ip in text:
        return "transparent", exit_ip
    if hdrs & REVEALING or len(set(origin)) > 1:
        return "anonymous", exit_ip
    return "elite", exit_ip


class Checker:
    """Prüf-Pipeline: schneller TCP-Vortest → volle Prüfung (Judge + HTTPS) → Ergebnis in die DB.

    Laufende Worker statt Pakete; die Reihenfolge kommt aus der Spalte prio
    (0 = aktive Proxys neu prüfen, 1 = bevorzugte Länder, 2 = sonstige) und next_check.
    """
    LEASE_S = 1800

    def __init__(self, db, settings, pool, geo, geoip=None):
        self.db = db
        self.s = settings
        self.pool = pool
        self.geo = geo
        self.geoip = geoip
        self.real_ip = None
        self.real_ip_ts = 0
        self.wake = asyncio.Event()
        self.q_tcp: asyncio.Queue | None = None
        self.q_full: asyncio.Queue | None = None
        self._results = []
        self._tcp_workers, self._full_workers = [], []
        self._done_log = deque()       # Zeitstempel erledigter Prüfungen (Rate)
        self._last_reload = 0.0
        self._paused = False
        self._targets = {"prefilter": settings.prefilter_concurrency, "check": settings.check_concurrency}
        self.status = {"running": False, "checked_total": 0, "alive_found": 0, "prefilter_total": 0,
                       "prefilter_pass": 0, "tcp_busy": 0, "full_busy": 0, "rate": 0.0,
                       "queued": 0, "last_flush": None,
                       "paused": False, "paused_reason": None, "boost": False, "workers": {},
                       "tcp_waiting": 0, "q_tcp": 0, "q_full": 0, "worker_restarts": 0}
        self._stall_ticks = 0

    def _fetch_real_ip(self):
        for url in REAL_IP_URLS:
            try:
                with urllib.request.urlopen(url, timeout=10) as r:
                    ip = _valid_ip(r.read().decode())
                    if ip:
                        return ip
            except Exception:  # noqa: BLE001
                continue
        return None

    async def refresh_real_ip(self, force=False):
        max_age = 3600 if self.real_ip else 300
        if force or time.time() - self.real_ip_ts > max_age:
            self.real_ip_ts = time.time()
            ip = await asyncio.to_thread(self._fetch_real_ip)
            if ip:
                if ip != self.real_ip:
                    log.info("Eigene öffentliche IP: %s", ip)
                self.real_ip = ip
            elif not self.real_ip:
                log.warning("Eigene IP nicht ermittelbar – transparente Proxys werden nur über Header erkannt")

    async def check(self, row: dict) -> dict:
        p = Proxy(row["id"], row["host"], row["port"], row["protocol"], "", "", 0, 0, "")
        timeout = self.s.check_timeout_s
        judge = random.choice(self.s.judges)
        t0 = time.monotonic()
        res = {"id": row["id"], "ok": False}
        try:
            status, _, body = await http_get_via(p, judge["url"], timeout)
        except (Exception, asyncio.TimeoutError) as e:  # noqa: BLE001
            res["error"] = type(e).__name__
            return res
        latency = (time.monotonic() - t0) * 1000
        if status != 200:
            res["error"] = f"HTTP {status}"
            return res
        anon, exit_ip = classify(judge["type"], body, self.real_ip)
        if not anon:
            res["error"] = "Antwort unbrauchbar"
            return res
        https = 0
        try:
            st, _, _ = await http_get_via(p, self.s.https_test_url, timeout)
            https = 1 if st == 200 else 0
        except (Exception, asyncio.TimeoutError):  # noqa: BLE001
            pass
        res.update(ok=True, anonymity=anon, exit_ip=exit_ip, latency_ms=round(latency, 1), https=https)
        return res

    # ---------- Ergebnisse ----------
    def _result(self, row, res):
        self._results.append((row, res))
        self._done_log.append(time.monotonic())
        self.status["checked_total"] += 1
        if res["ok"]:
            self.status["alive_found"] += 1

    def _rate(self):
        now = time.monotonic()
        while self._done_log and now - self._done_log[0] > 60:
            self._done_log.popleft()
        span = min(60.0, max(1.0, now - self._done_log[0])) if self._done_log else 60.0
        return round(len(self._done_log) / span, 1)

    async def flush(self):
        if not self._results:
            return
        batch, self._results = self._results, []
        now = time.time()
        pref = set(self.s.preferred_countries)
        recheck = self.s.recheck_interval_min * 60
        ok_rows, alive_fail, dead_rows = [], [], []
        new_exit = False
        for row, r in batch:
            if r["ok"]:
                keep = 1 if row.get("exit_ip") == r["exit_ip"] else 0
                new_exit = new_exit or not keep
                ok_rows.append((r["anonymity"], r["exit_ip"], r["latency_ms"], r["https"], now, now,
                                now + recheck * random.uniform(0.9, 1.1), keep, keep, row["id"]))
            elif row["status"] == "alive" and (row.get("check_fails") or 0) + 1 < max(1, self.s.dead_after_fails):
                alive_fail.append((now, now + 120, row["id"]))  # bald nochmal versuchen
            else:
                streak = (row.get("dead_streak") or 0) + 1
                nxt = now + backoff_seconds(self.s, streak) * random.uniform(0.9, 1.1)
                prio = 1 if row.get("geo_cc") in pref else 2
                dead_rows.append((now, streak, nxt, prio, row["id"]))
        await self.db.many_chunked(
            "UPDATE proxies SET status='alive', anonymity=?, exit_ip=?, latency_ms=?, https=?, "
            "last_checked=?, last_ok=?, next_check=?, prio=0, check_fails=0, dead_streak=0, "
            "checks_ok=checks_ok+1, checks_total=checks_total+1, "
            "country_code=CASE WHEN ? THEN country_code ELSE NULL END, "
            "country=CASE WHEN ? THEN country ELSE NULL END WHERE id=?", ok_rows)
        await self.db.many_chunked(
            "UPDATE proxies SET last_checked=?, next_check=?, check_fails=check_fails+1, "
            "checks_total=checks_total+1 WHERE id=?", alive_fail)
        await self.db.many_chunked(
            "UPDATE proxies SET status='dead', last_checked=?, dead_streak=?, next_check=?, prio=?, "
            "check_fails=check_fails+1, checks_total=checks_total+1 WHERE id=?", dead_rows)
        self.status["last_flush"] = now
        changed = ok_rows or any(row["status"] == "alive" for row, r in batch if not r["ok"])
        if changed and time.monotonic() - self._last_reload > 5:
            self._last_reload = time.monotonic()
            self.pool.reload()
        if new_exit:
            self._kick_geo()

    # ---------- Warteschlange ----------
    def _lease(self, n):
        """Fällige Proxys holen (Priorität, dann Fälligkeit) und für 30 min reservieren."""
        now = time.time()
        rows = []
        for prio in (0, 1, 2):
            if len(rows) >= n:
                break
            rows += self.db.q(
                "SELECT id, host, port, protocol, status, exit_ip, geo_cc, dead_streak, check_fails "
                "FROM proxies WHERE prio=? AND next_check<=? ORDER BY next_check LIMIT ?",
                (prio, now, n - len(rows)))
        if rows:
            self.db.many("UPDATE proxies SET next_check=? WHERE id=?",
                         [(now + self.LEASE_S, r["id"]) for r in rows])
        return rows

    async def _feeder(self):
        while True:
            try:
                if self._paused:
                    await asyncio.sleep(2)
                    continue
                pre = max(1, self._targets["prefilter"])
                low = max(200, pre * 2)
                if self.q_tcp.qsize() < low:
                    rows = await asyncio.to_thread(self._lease, max(500, pre * 4))
                    if not rows:
                        self.status["running"] = self.status["tcp_busy"] + self.status["full_busy"] > 0
                        try:
                            await asyncio.wait_for(self.wake.wait(), 15)
                        except asyncio.TimeoutError:
                            pass
                        self.wake.clear()
                        continue
                    self.status["running"] = True
                    for r in rows:
                        if r["status"] == "alive":
                            await self.q_full.put(r)   # aktive brauchen keinen Vortest
                        else:
                            self.q_tcp.put_nowait(r)
                else:
                    await asyncio.sleep(0.5)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("Feeder-Fehler")
                await asyncio.sleep(5)

    @staticmethod
    def _cancelled_by_us():
        """True, wenn der Worker selbst abgebrochen wird (Pause/Herunterskalieren) – nicht nur eine innere Operation."""
        t = asyncio.current_task()
        return bool(t and t.cancelling())

    async def _tcp_worker(self):
        while True:
            row = await self.q_tcp.get()
            self.status["tcp_busy"] += 1
            busy = True
            try:
                ok = await self.tcp_probe(row["host"], row["port"], self.s.prefilter_timeout_s)
                self.status["prefilter_total"] += 1
                if ok:
                    self.status["prefilter_pass"] += 1
                    self.status["tcp_busy"] -= 1
                    busy = False
                    self.status["tcp_waiting"] += 1   # wartet auf einen freien Platz in der vollen Prüfung
                    try:
                        await self.q_full.put(row)
                    finally:
                        self.status["tcp_waiting"] -= 1
                    continue
                self._result(row, {"ok": False, "error": "TCP"})
            except asyncio.CancelledError:
                if self._cancelled_by_us():
                    raise
                self._result(row, {"ok": False, "error": "Abbruch"})  # nie den Worker sterben lassen
            except Exception:  # noqa: BLE001
                self._result(row, {"ok": False, "error": "TCP"})
            finally:
                if busy:
                    self.status["tcp_busy"] -= 1

    async def _full_worker(self):
        while True:
            row = await self.q_full.get()
            self.status["full_busy"] += 1
            try:
                self._result(row, await self.check(row))
            except asyncio.CancelledError:
                if self._cancelled_by_us():
                    raise
                self._result(row, {"ok": False, "error": "Abbruch"})  # nie den Worker sterben lassen
            except Exception as e:  # noqa: BLE001
                self._result(row, {"ok": False, "error": type(e).__name__})
            finally:
                self.status["full_busy"] -= 1

    @staticmethod
    async def tcp_probe(host, port, timeout):
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        except (OSError, asyncio.TimeoutError, ValueError):
            return False
        w.close()
        return True

    def _drain(self):
        """Beim Pausieren: wartende Einträge freigeben, damit sie nach dem Fortsetzen sofort wieder fällig sind."""
        ids = []
        for q in (self.q_tcp, self.q_full):
            while not q.empty():
                ids.append(q.get_nowait()["id"])
        if ids:
            now = time.time()
            self.db.many("UPDATE proxies SET next_check=? WHERE id=?", [(now, i) for i in ids])

    def _prune(self, workers, name):
        """Beendete Worker entfernen (werden von _scale ersetzt) und den Grund protokollieren."""
        dead = [t for t in workers if t.done()]
        for t in dead:
            workers.remove(t)
            self.status["worker_restarts"] += 1
            if not t.cancelled() and t.exception():
                log.error("%s-Worker beendet, wird neu gestartet", name, exc_info=t.exception())
            else:
                log.warning("%s-Worker unerwartet beendet, wird neu gestartet", name)

    def _watchdog(self):
        """Volle Prüfung nimmt nichts mehr ab, obwohl ihre Warteschlange voll ist → Worker neu starten."""
        if self._paused or not self._full_workers:
            self._stall_ticks = 0
            return
        stalled = self.q_full.full() and self.status["full_busy"] == 0
        self._stall_ticks = self._stall_ticks + 1 if stalled else 0
        if self._stall_ticks >= 5:  # ~10 s
            log.warning("Volle Prüfung hängt (Warteschlange voll, niemand prüft) – Worker werden neu gestartet")
            for t in self._full_workers:
                t.cancel()
            self._full_workers.clear()
            self.status["worker_restarts"] += 1
            self._stall_ticks = 0

    def _scale(self, workers, target, factory):
        while len(workers) < target:
            workers.append(asyncio.create_task(factory()))
        while len(workers) > target:
            workers.pop().cancel()   # reservierte Einträge werden nach Ablauf der Reservierung erneut geholt

    async def _supervisor(self):
        while True:
            await self.refresh_real_ip()
            self._prune(self._tcp_workers, "Vortest")
            self._prune(self._full_workers, "Prüf")
            self._watchdog()
            w = workload(self.s)
            if w["checker_paused"]:
                if not self._paused:
                    log.info("Checker pausiert (%s)", w["checker_reason"])
                self._paused = True
                self._scale(self._tcp_workers, 0, self._tcp_worker)
                self._scale(self._full_workers, 0, self._full_worker)
                await asyncio.to_thread(self._drain)
            else:
                if self._paused:
                    log.info("Checker läuft wieder")
                    self.wake.set()
                self._paused = False
                self._targets = {"prefilter": max(1, w["prefilter"]), "check": max(1, w["check"])}
                self._scale(self._tcp_workers, self._targets["prefilter"], self._tcp_worker)
                self._scale(self._full_workers, self._targets["check"], self._full_worker)
            self.status.update(paused=self._paused, paused_reason=w["checker_reason"], boost=w["boost"],
                               schedule=w["schedule"],
                               workers={"prefilter": len(self._tcp_workers), "check": len(self._full_workers)})
            self.status["rate"] = self._rate()
            self.status["queued"] = self.q_tcp.qsize() + self.q_full.qsize()
            self.status["q_tcp"], self.status["q_full"] = self.q_tcp.qsize(), self.q_full.qsize()
            await self.flush()
            await asyncio.sleep(2)

    async def check_one_and_store(self, pid: int):
        row = self.db.one("SELECT * FROM proxies WHERE id=?", (pid,))
        if not row:
            return None
        await self.refresh_real_ip()
        res = await self.check(row)
        self._result(row, res)
        await self.flush()
        if res["ok"]:
            await self.geo.resolve_pending()
        self.pool.reload()
        return res

    def _kick_geo(self):
        if self.geo.busy:
            return

        async def job():
            await self.geo.resolve_pending()
            self.pool.reload()
        self._geo_task = asyncio.create_task(job())

    # ---------- Priorität / GeoIP ----------
    def _recompute_prio_sync(self):
        expr, args = prio_sql(self.s)
        max_id = self.db.scalar("SELECT MAX(id) FROM proxies") or 0
        for a in range(0, max_id + 1, 50000):
            self.db.x(f"UPDATE proxies SET prio={expr} WHERE status!='alive' AND id BETWEEN ? AND ?",
                      (*args, a, a + 49999))

    async def recompute_prio(self):
        await asyncio.to_thread(self._recompute_prio_sync)
        self.wake.set()

    def _backfill_geo_sync(self):
        """Host-IPs ohne Offline-Land nachtragen (z. B. nachdem die GeoIP-DB erstmals geladen wurde)."""
        if not self.geoip or not self.geoip.ready:
            return 0
        pref = set(self.s.preferred_countries)
        last, total = 0, 0
        while True:
            rows = self.db.q("SELECT id, host, status FROM proxies WHERE geo_cc IS NULL AND id>? "
                             "ORDER BY id LIMIT 20000", (last,))
            if not rows:
                return total
            upd = []
            for r in rows:
                cc = self.geoip.lookup(r["host"]) or "ZZ"
                prio = 0 if r["status"] == "alive" else (1 if cc in pref else 2)
                upd.append((cc, prio, r["id"]))
            self.db.many("UPDATE proxies SET geo_cc=?, prio=? WHERE id=?", upd)
            last = rows[-1]["id"]
            total += len(rows)

    async def backfill_geo(self):
        n = await asyncio.to_thread(self._backfill_geo_sync)
        if n:
            log.info("Offline-Land für %d Proxys nachgetragen", n)
            self.wake.set()

    async def run(self):
        await self.refresh_real_ip(force=True)
        self.q_tcp = asyncio.Queue()
        self.q_full = asyncio.Queue(maxsize=max(500, self.s.check_concurrency * 4,
                                                self.s.window_check_concurrency * 4))
        feeder = asyncio.create_task(self._feeder())
        try:
            while True:
                try:
                    await self._supervisor()
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001
                    log.exception("Checker-Fehler")
                    await asyncio.sleep(5)
        finally:
            feeder.cancel()
            for t in self._tcp_workers + self._full_workers:
                t.cancel()
