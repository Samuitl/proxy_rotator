"""Startpunkt: Proxy-Server, Hintergrundjobs und Dashboard in einem Prozess."""
import asyncio
import logging
import os
import time

import uvicorn

try:  # schnellere Event-Loop, falls installiert (abschaltbar mit DISABLE_UVLOOP=1)
    import uvloop
    if os.environ.get("DISABLE_UVLOOP", "").lower() in ("1", "true", "yes"):
        uvloop = None
except ImportError:
    uvloop = None

from . import config
from .checker import Checker
from .dashboard import create_app
from .db import DB
from .geo import Geo
from .geoip import GeoIP
from .pool import Pool
from .proxy_server import ProxyServer, Stats
from .scraper import Scraper

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
log = logging.getLogger("main")


async def maintenance(db, settings, pool):
    while True:
        await asyncio.sleep(300)
        try:
            # Inaktive Proxys löschen, die keine Quelle mehr listet (tote mit Backoff bleiben sonst erhalten)
            cutoff = time.time() - settings.purge_unlisted_days * 86400

            def purge():
                total = 0
                while True:
                    n, _ = db.x("DELETE FROM proxies WHERE id IN (SELECT id FROM proxies WHERE status!='alive' "
                                "AND last_seen < ? LIMIT 20000)", (cutoff,))
                    total += n
                    if n < 20000:
                        return total
            n = await asyncio.to_thread(purge)
            if n:
                log.info("%d nicht mehr gelistete Proxys entfernt", n)
            pool.reload()
        except Exception:  # noqa: BLE001
            log.exception("Wartungsfehler")


async def main():
    secret_key, dash_pw = config.load_secrets()
    db = DB(os.path.join(config.DATA_DIR, "proxies.db"))
    settings = config.Settings(db)
    stats = Stats()
    pool = Pool(db, settings)
    pool.reload()
    geoip = GeoIP(config.DATA_DIR)
    geo = Geo(db, geoip)
    checker = Checker(db, settings, pool, geo, geoip)
    scraper = Scraper(db, settings, checker, geoip, pool)
    geoip.on_loaded.append(checker.backfill_geo)

    proxy = ProxyServer(pool, settings, stats)
    await proxy.start(config.PROXY_HOST, config.PROXY_PORT)

    tasks = [asyncio.create_task(geoip.run(), name="geoip"),
             asyncio.create_task(scraper.run(), name="scraper"),
             asyncio.create_task(checker.run(), name="checker"),
             asyncio.create_task(maintenance(db, settings, pool), name="maintenance")]

    app = create_app({"db": db, "settings": settings, "stats": stats, "pool": pool, "checker": checker,
                      "scraper": scraper, "geoip": geoip, "secret_key": secret_key, "dashboard_password": dash_pw})
    server = uvicorn.Server(uvicorn.Config(app, host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT,
                                           log_level="warning", access_log=False))
    log.info("Dashboard auf http://%s:%s (Event-Loop: %s)", config.DASHBOARD_HOST, config.DASHBOARD_PORT,
             "uvloop" if uvloop else "asyncio")
    try:
        await server.serve()
    finally:
        for t in tasks:
            t.cancel()
        proxy.server.close()


if __name__ == "__main__":
    if uvloop:
        uvloop.run(main())
    else:
        asyncio.run(main())
