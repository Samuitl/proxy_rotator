"""Internes Dashboard (Starlette) mit Login und JSON-API."""
import asyncio
import hmac
import os
import time

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from . import config

STATIC = os.path.join(os.path.dirname(__file__), "static")
SORTS = {"latency": "latency_ms ASC", "checked": "last_checked DESC", "country": "country_code ASC",
         "seen": "first_seen DESC", "success": "req_ok DESC", "anonymity": "anonymity DESC"}


def _read(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as f:
        return f.read()


def create_app(ctx):
    db, settings, stats, pool = ctx["db"], ctx["settings"], ctx["stats"], ctx["pool"]
    checker, scraper, geoip = ctx["checker"], ctx["scraper"], ctx.get("geoip")
    stats_cache = {"ts": 0, "data": None}
    dash_pw = ctx["dashboard_password"]
    pages = {"index": _read("index.html"), "login": _read("login.html")}
    failed_logins = {}

    def authed(fn):
        async def wrapper(request: Request):
            if not request.session.get("auth"):
                return JSONResponse({"error": "nicht angemeldet"}, status_code=401)
            if request.method != "GET" and request.headers.get("x-requested-with") != "dashboard":
                return JSONResponse({"error": "CSRF-Schutz"}, status_code=403)
            return await fn(request)
        return wrapper

    async def index(request):
        if not request.session.get("auth"):
            return RedirectResponse("/login", 303)
        return HTMLResponse(pages["index"])

    async def login_page(request):
        return HTMLResponse(pages["login"])

    async def login(request):
        ip = request.client.host if request.client else "?"
        n, ts = failed_logins.get(ip, (0, 0))
        if n >= 5 and time.time() - ts < 300:
            return JSONResponse({"error": "Zu viele Versuche, bitte 5 Minuten warten"}, status_code=429)
        try:
            data = await request.json()
        except ValueError:
            data = {}
        if hmac.compare_digest(str(data.get("password", "")).encode(), dash_pw.encode()):
            failed_logins.pop(ip, None)
            request.session["auth"] = True
            return JSONResponse({"ok": True})
        failed_logins[ip] = (n + 1, time.time())
        await asyncio.sleep(1)
        return JSONResponse({"error": "Falsches Passwort"}, status_code=401)

    async def logout(request):
        request.session.clear()
        return RedirectResponse("/login", 303)

    @authed
    async def api_stats(request):
        if time.time() - stats_cache["ts"] > 3:  # große DB: nicht bei jedem Aufruf neu zählen
            stats_cache["data"] = await asyncio.to_thread(_db_stats)
            stats_cache["ts"] = time.time()
        d = stats_cache["data"]
        return JSONResponse({
            **d,
            "pool": pool.stats(),
            "usable": {"http": pool.count(_opts(), False), "https": pool.count(_opts(), True)},
            "traffic": {"total": stats.total, "ok": stats.ok, "fail": stats.fail, "no_proxy": stats.no_proxy,
                        "bytes_up": stats.bytes_up, "bytes_down": stats.bytes_down, "active": stats.active,
                        "series": stats.series()},
            "checker": {**checker.status, "real_ip": checker.real_ip, "geo_error": checker.geo.last_error,
                        "geo_busy": checker.geo.busy},
            "geoip": geoip.status if geoip else None,
            "scraper": {**scraper.status, **_scraper_live()},
            "uptime": time.time() - stats.started,
            "proxy_port": config.PROXY_PORT, "proxy_auth": bool(config.PROXY_PASSWORD),
            "rotation_mode": settings.rotation_mode,
            "switches": {"checker_paused": settings.checker_paused, "scraper_paused": settings.scraper_paused},
        })

    def _scraper_live():
        w = config.workload(settings)
        return {"paused": not w["scrape_allowed"], "paused_reason": w["scraper_reason"]}

    def _db_stats():
        now = time.time()
        by = lambda col: db.q(f"SELECT {col} AS k, COUNT(*) AS n FROM proxies WHERE status='alive' "  # noqa: E731
                              f"GROUP BY {col} ORDER BY n DESC")
        counts = {r["status"]: r["n"] for r in db.q("SELECT status, COUNT(*) n FROM proxies GROUP BY status")}
        countries = db.q("SELECT COALESCE(country_code,'ZZ') AS code, COUNT(*) AS n, SUM(anonymity='elite') AS elite, "
                         "SUM(https) AS https, ROUND(AVG(latency_ms)) AS latency FROM proxies WHERE status='alive' "
                         "GROUP BY COALESCE(country_code,'ZZ') ORDER BY n DESC")
        due = {r["prio"]: r["n"] for r in db.q(
            "SELECT prio, COUNT(*) n FROM proxies WHERE next_check<=? AND status!='alive' GROUP BY prio", (now,))}
        waiting = db.scalar("SELECT COUNT(*) FROM proxies WHERE status='dead' AND next_check>?", (now,))
        preferred = []
        for cc in settings.preferred_countries:
            preferred.append({
                "code": cc,
                "known": db.scalar("SELECT COUNT(*) FROM proxies WHERE geo_cc=?", (cc,)),
                "due": db.scalar("SELECT COUNT(*) FROM proxies WHERE geo_cc=? AND status!='alive' "
                                 "AND next_check<=?", (cc, now)),
                "alive": db.scalar("SELECT COUNT(*) FROM proxies WHERE status='alive' AND country_code=?", (cc,)),
            })
        return {
            "counts": {"alive": counts.get("alive", 0), "new": counts.get("new", 0),
                       "dead": counts.get("dead", 0), "total": sum(counts.values())},
            "queue": {"preferred_due": due.get(1, 0), "other_due": due.get(2, 0), "dead_waiting": waiting},
            "preferred": preferred,
            "anonymity": by("anonymity"), "protocols": by("protocol"), "countries": countries,
            "sources": {"enabled": db.scalar("SELECT COUNT(*) FROM sources WHERE enabled=1"),
                        "errors": db.scalar("SELECT COUNT(*) FROM sources WHERE enabled=1 AND last_error IS NOT NULL")},
        }

    def _opts():
        from .pool import Opts
        return Opts()

    def _proxy_filter(qp):
        where, args = [], []
        if qp.get("status"):
            where.append("status=?")
            args.append(qp["status"])
        if qp.get("country"):
            cs = [c.strip().upper() for c in qp["country"].split(",") if c.strip()]
            where.append(f"COALESCE(country_code,'ZZ') IN ({','.join('?' * len(cs))})")
            args += cs
        if qp.get("protocol"):
            where.append("protocol=?")
            args.append(qp["protocol"])
        if qp.get("anonymity"):
            where.append("anonymity=?")
            args.append(qp["anonymity"])
        if qp.get("https") == "1":
            where.append("https=1")
        if qp.get("q"):
            where.append("(host LIKE ? OR exit_ip LIKE ?)")
            args += [f"%{qp['q']}%"] * 2
        return (" WHERE " + " AND ".join(where)) if where else "", args

    @authed
    async def api_proxies(request):
        qp = request.query_params
        w, args = _proxy_filter(qp)
        order = SORTS.get(qp.get("sort", "latency"), SORTS["latency"])
        limit = min(int(qp.get("limit", 100)), 1000)
        offset = int(qp.get("offset", 0))
        total = db.scalar(f"SELECT COUNT(*) FROM proxies{w}", args)
        rows = db.q(f"SELECT * FROM proxies{w} ORDER BY {order} NULLS LAST, id LIMIT ? OFFSET ?",
                    args + [limit, offset])
        return JSONResponse({"total": total, "items": rows})

    @authed
    async def api_export(request):
        w, args = _proxy_filter(request.query_params)
        rows = db.q(f"SELECT protocol, host, port FROM proxies{w} ORDER BY latency_ms NULLS LAST", args)
        text = "\n".join(f"{r['protocol']}://{r['host']}:{r['port']}" for r in rows) + "\n"
        return PlainTextResponse(text, headers={"Content-Disposition": "attachment; filename=proxies.txt"})

    @authed
    async def api_proxy_item(request):
        pid = int(request.path_params["pid"])
        if request.method == "DELETE":
            db.x("DELETE FROM proxies WHERE id=?", (pid,))
            pool.reload()
            return JSONResponse({"ok": True})
        res = await checker.check_one_and_store(pid)
        if res is None:
            return JSONResponse({"error": "nicht gefunden"}, status_code=404)
        return JSONResponse({"result": res, "proxy": db.one("SELECT * FROM proxies WHERE id=?", (pid,))})

    @authed
    async def api_settings(request):
        if request.method == "POST":
            old_pref = list(settings.preferred_countries)
            errors = settings.update(await request.json())
            if errors:
                return JSONResponse({"errors": errors}, status_code=400)
            pool.reload()
            if list(settings.preferred_countries) != old_pref:
                ctx["_prio_task"] = asyncio.create_task(checker.recompute_prio())
            checker.wake.set()
        return JSONResponse(settings.all())

    @authed
    async def api_sources(request):
        if request.method == "POST":
            data = await request.json()
            url = str(data.get("url", "")).strip()
            proto = data.get("protocol")
            if not url.startswith(("http://", "https://")) or proto not in config.PROTOCOLS:
                return JSONResponse({"error": "URL (http/https) und Protokoll nötig"}, status_code=400)
            db.x("INSERT OR IGNORE INTO sources(url, protocol, decode, max_pages, via_proxy, direct_pages, page_delay) "
                 "VALUES(?,?,?,?,?,?,?)",
                 (url, proto, 1 if data.get("decode") else 0, _pages(data.get("max_pages")),
                  1 if data.get("via_proxy") else 0, _int(data.get("direct_pages"), 3, 0, 5000),
                  _float(data.get("page_delay"), 1.0, 0, 120)))
        return JSONResponse(db.q("SELECT * FROM sources ORDER BY protocol, url"))

    @authed
    async def api_source_item(request):
        sid = int(request.path_params["sid"])
        if request.method == "DELETE":
            db.x("DELETE FROM sources WHERE id=?", (sid,))
        else:
            data = await request.json()
            if "enabled" in data:
                db.x("UPDATE sources SET enabled=? WHERE id=?", (1 if data["enabled"] else 0, sid))
            if data.get("protocol") in config.PROTOCOLS:
                db.x("UPDATE sources SET protocol=? WHERE id=?", (data["protocol"], sid))
            if "decode" in data:
                db.x("UPDATE sources SET decode=? WHERE id=?", (1 if data["decode"] else 0, sid))
            if "max_pages" in data:
                db.x("UPDATE sources SET max_pages=? WHERE id=?", (_pages(data["max_pages"]), sid))
            if "via_proxy" in data:
                db.x("UPDATE sources SET via_proxy=? WHERE id=?", (1 if data["via_proxy"] else 0, sid))
            if "direct_pages" in data:
                db.x("UPDATE sources SET direct_pages=? WHERE id=?", (_int(data["direct_pages"], 3, 0, 5000), sid))
            if "page_delay" in data:
                db.x("UPDATE sources SET page_delay=? WHERE id=?", (_float(data["page_delay"], 1.0, 0, 120), sid))
        return JSONResponse({"ok": True})

    def _int(v, default, lo, hi):
        try:
            return max(lo, min(int(v), hi))
        except (TypeError, ValueError):
            return default

    def _float(v, default, lo, hi):
        try:
            return max(lo, min(float(v), hi))
        except (TypeError, ValueError):
            return default

    def _pages(v):
        from .scraper import MAX_PAGES
        return _int(v or 1, 1, 1, MAX_PAGES)

    @authed
    async def api_source_preview(request):
        """Quelle testen, ohne etwas zu speichern."""
        data = await request.json()
        url = str(data.get("url", "")).strip()
        if not url.startswith(("http://", "https://")):
            return JSONResponse({"error": "URL (http/https) nötig"}, status_code=400)
        src = {"url": url, "protocol": data.get("protocol") if data.get("protocol") in config.PROTOCOLS else "http",
               "decode": bool(data.get("decode")), "max_pages": _pages(data.get("max_pages")),
               "via_proxy": bool(data.get("via_proxy")), "direct_pages": _int(data.get("direct_pages"), 3, 0, 5000),
               "page_delay": _float(data.get("page_delay"), 1.0, 0, 120)}
        try:
            found, pages, note = await scraper.fetch_source(src, page_limit=3)  # Vorschau: max. 3 Seiten
        except Exception as e:  # noqa: BLE001
            return JSONResponse({"error": f"Abruf fehlgeschlagen: {e}"}, status_code=502)
        sample = sorted(found)[:15]
        return JSONResponse({"count": len(found), "pages": pages, "note": note,
                             "sample": [f"{p}://{h}:{port}" for h, port, p in sample]})

    @authed
    async def api_action(request):
        action = request.path_params["action"]
        if action == "scrape":
            scraper.trigger()
        elif action in ("pause-checker", "resume-checker", "pause-scraper", "resume-scraper"):
            what = "checker_paused" if action.endswith("checker") else "scraper_paused"
            settings.update({what: action.startswith("pause")})
            (checker.wake if what == "checker_paused" else scraper.wake).set()
        elif action == "recheck":
            db.x("UPDATE proxies SET next_check=0 WHERE status='alive'")
            checker.wake.set()
        elif action == "retry-dead":
            n, _ = await asyncio.to_thread(db.x, "UPDATE proxies SET status='new', check_fails=0, dead_streak=0, "
                                                 "next_check=0 WHERE status='dead'")
            checker.wake.set()
            return JSONResponse({"ok": True, "count": n})
        elif action == "retry-preferred":
            pref = list(settings.preferred_countries)
            if not pref:
                return JSONResponse({"ok": True, "count": 0})
            n, _ = await asyncio.to_thread(
                db.x, f"UPDATE proxies SET next_check=0 WHERE status='dead' AND geo_cc IN ({','.join('?' * len(pref))})",
                pref)
            checker.wake.set()
            return JSONResponse({"ok": True, "count": n})
        elif action == "purge-dead":
            n, _ = await asyncio.to_thread(db.x, "DELETE FROM proxies WHERE status='dead'")
            return JSONResponse({"ok": True, "count": n})
        elif action == "geoip-update":
            if geoip:
                ctx["_geoip_task"] = asyncio.create_task(geoip.ensure(force=True))
        elif action == "reset-sessions":
            pool._sticky.clear()
            pool._time_pins.clear()
        else:
            return JSONResponse({"error": "unbekannte Aktion"}, status_code=404)
        return JSONResponse({"ok": True})

    @authed
    async def api_log(request):
        return JSONResponse(list(reversed(stats.log))[:200])

    async def health(request):
        return JSONResponse({"ok": True, "alive": len(pool.items)})

    async def favicon(request):
        return Response(status_code=204)

    routes = [
        Route("/", index), Route("/login", login_page), Route("/login", login, methods=["POST"]),
        Route("/logout", logout), Route("/health", health), Route("/favicon.ico", favicon),
        Route("/api/stats", api_stats), Route("/api/proxies", api_proxies), Route("/api/export", api_export),
        Route("/api/proxies/{pid:int}", api_proxy_item, methods=["DELETE", "POST"]),
        Route("/api/settings", api_settings, methods=["GET", "POST"]),
        Route("/api/sources", api_sources, methods=["GET", "POST"]),
        Route("/api/sources/preview", api_source_preview, methods=["POST"]),
        Route("/api/sources/{sid:int}", api_source_item, methods=["DELETE", "PATCH"]),
        Route("/api/actions/{action}", api_action, methods=["POST"]),
        Route("/api/log", api_log),
    ]
    middleware = [Middleware(SessionMiddleware, secret_key=ctx["secret_key"], same_site="strict",
                             session_cookie="prdash", max_age=7 * 86400, https_only=False)]
    return Starlette(routes=routes, middleware=middleware)
