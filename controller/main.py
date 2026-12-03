"""Universal Tor Proxy controller: scheduler, recovery logic, web panel."""
import asyncio
import logging
import os
import time
from collections import deque

from aiohttp import web

from bridges import Pool, TYPES
from tester import tcp_check, bootstrap_test
from torctl import MainTor

log = logging.getLogger("controller")

DATA_DIR = os.environ.get("DATA_DIR", "/data")
SOCKS_PORT = int(os.environ.get("SOCKS_PORT", "9050"))
PANEL_PORT = int(os.environ.get("PANEL_PORT", "8080"))
CONTROL_PORT = int(os.environ.get("CONTROL_PORT", "9051"))
BRIDGES_IN_TORRC = int(os.environ.get("BRIDGES_IN_TORRC", "8"))
CHECK_INTERVAL = int(os.environ.get("CHECK_INTERVAL_MIN", "60")) * 60
PULL_INTERVAL = int(os.environ.get("PULL_INTERVAL_H", "24")) * 3600
TEST_PARALLEL = int(os.environ.get("TEST_PARALLEL", "4"))
BOOTSTRAP_TIMEOUT = float(os.environ.get("BOOTSTRAP_TIMEOUT_S", "60"))
TOTAL_BLOCK_RETRY = int(os.environ.get("TOTAL_BLOCK_RETRY_MIN", "10")) * 60
STALE_TTL_D = int(os.environ.get("STALE_TTL_D", "7"))
HOST_IP = os.environ.get("HOST_IP", "")

DEFAULT_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/TOR-BRIDGES/TOR_BRIDGES_WEBTUNNEL.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/TOR-BRIDGES/TOR_BRIDGES_OBFS4.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/TOR-BRIDGES/TOR_BRIDGES_VANILLA.txt",
]

STATUS_RU = {
    "OK": "OK",
    "DEGRADED": "Частичная деградация",
    "RECOVERING": "Восстановление…",
    "TOTAL_BLOCK": "TOR тотально заблокирован",
    "STARTING": "Запуск…",
}


def load_sources() -> list:
    f = os.path.join(DATA_DIR, "sources.txt")
    try:
        with open(f) as fh:
            srcs = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
            if srcs:
                return srcs
    except OSError:
        pass
    env = os.environ.get("SOURCES", "")
    if env.strip():
        return [s.strip() for s in env.split(",") if s.strip()]
    return DEFAULT_SOURCES


class App:
    def __init__(self):
        self.pool = Pool(os.path.join(DATA_DIR, "pool.json"), STALE_TTL_D)
        self.sources = load_sources()
        self.tor = MainTor(
            data_dir=os.path.join(DATA_DIR, "tor"),
            run_dir=DATA_DIR,
            socks_port=SOCKS_PORT,
            control_port=CONTROL_PORT,
        )
        self.status = "STARTING"
        self.events = deque(maxlen=50)
        self.active_keys = []  # pool keys of bridges in main torrc
        self.refresh_lock = asyncio.Lock()
        self.last_check = 0.0
        self.last_pull = 0.0

    def event(self, msg: str):
        log.info(msg)
        self.events.appendleft({"ts": time.time(), "msg": msg})

    # ---------- sources ----------

    async def pull_sources(self):
        """Fetch all sources and merge into the local pool."""
        self.event(f"Пулл источников ({len(self.sources)})…")
        for url in self.sources:
            try:
                async with aiohttp_client_get(url) as text:
                    added = self.pool.merge(text.splitlines(), url)
                self.event(f"Источник {short_url(url)}: +{added} новых")
            except Exception as e:  # noqa: BLE001
                self.pool.source_failed(url, str(e))
                self.event(f"Источник {short_url(url)}: ошибка: {e}")
        removed = self.pool.mark_stale_and_gc()
        if removed:
            self.event(f"Удалено устаревших мостов: {removed}")
        self.pool.save()
        self.last_pull = time.time()

    # ---------- active set ----------

    def active_lines(self):
        return [self.pool.bridges[k]["line"] for k in self.active_keys if k in self.pool.bridges]

    async def apply_active(self):
        """Write torrc and (re)load main tor if the set changed."""
        lines = self.active_lines()
        if lines == self.tor.active_lines and await self.tor.running():
            return
        self.tor.write_torrc(lines)
        self._save_active_keys()
        if await self.tor.running():
            self.event("Состав мостов изменён — перезагрузка tor")
            await self.tor.reload()
        else:
            await self.tor.start()
        await self._wait_bootstrapped(90)

    def _save_active_keys(self):
        try:
            with open(os.path.join(DATA_DIR, "active.json"), "w") as f:
                import json
                json.dump(self.active_keys, f)
        except OSError:
            pass

    def _load_active_keys(self):
        try:
            import json
            with open(os.path.join(DATA_DIR, "active.json")) as f:
                self.active_keys = [k for k in json.load(f) if k in self.pool.bridges]
        except (OSError, ValueError):
            self.active_keys = []

    async def _wait_bootstrapped(self, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if await self.tor.bootstrapped():
                return True
            await asyncio.sleep(2)
        return False

    async def refill_active(self, want_all: bool = False):
        """Test candidates and refill the active set up to BRIDGES_IN_TORRC."""
        need = BRIDGES_IN_TORRC - len(self.active_keys) if not want_all else BRIDGES_IN_TORRC
        if need <= 0:
            return
        cand = self.pool.candidates(exclude_keys=set(self.active_keys))
        if len(cand) < need * 3:
            # second chance for bridges blocked >24h ago (blocks can be temporary)
            retry = [k for k in self.pool.blocked_retryable()
                     if k not in self.active_keys]
            for k in retry:
                self.pool.set_status(k, "new")
            if retry:
                self.event(f"Второй шанс для {len(retry)} ранее заблокированных мостов")
                cand = self.pool.candidates(exclude_keys=set(self.active_keys))
        if not cand:
            self.event("Нет кандидатов в пуле")
            return
        self.event(f"Тестирование кандидатов (нужно {need}, кандидатов {len(cand)})…")
        # TCP prefilter in bulk
        sem_tcp = asyncio.Semaphore(64)

        async def pre(b):
            async with sem_tcp:
                rec = self.pool.bridges[b]
                return b, await tcp_check(rec.get("probe") or rec["addr"])

        results = await asyncio.gather(*(pre(b) for b in cand[:200]))
        alive = [b for b, ok in results if ok]
        self.event(f"TCP-префильтр: {len(alive)}/{len(results)} доступны")
        # full bootstrap tests
        sem = asyncio.Semaphore(TEST_PARALLEL)
        found = []

        async def test(b):
            if len(found) >= need:
                return
            async with sem:
                if len(found) >= need:
                    return
                line = self.pool.bridges[b]["line"]
                ok = await bootstrap_test(line, BOOTSTRAP_TIMEOUT)
                self.pool.set_status(b, "verified" if ok else "blocked", ok=ok)
                if ok:
                    found.append(b)
                    self.event(f"Мост работает: {short_bridge(line)}")
                else:
                    self.event(f"Мост не прошёл тест: {short_bridge(line)}")

        tasks = [asyncio.create_task(test(b)) for b in alive]
        await asyncio.gather(*tasks)
        self.active_keys.extend(k for k in found if k not in self.active_keys)
        self.pool.save()

    # ---------- main check cycle ----------

    async def check_cycle(self, manual: bool = False):
        if self.refresh_lock.locked():
            self.event("Цикл уже выполняется — пропуск")
            return
        async with self.refresh_lock:
            self.last_check = time.time()
            prev_status = self.status
            if self.status != "TOTAL_BLOCK":
                self.status = "RECOVERING"
            try:
                await self._check_cycle_inner(manual)
            finally:
                self.pool.save()

    async def _check_cycle_inner(self, manual: bool):
        alive = await self.tor.session_alive()
        if alive:
            self._update_ok_status()
            if manual:
                self.event("Сессия жива; ручной запуск — обновляю запас мостов")
                await self.refill_active()
                await self.apply_active()
            return
        self.event("Сессия через tor не работает — проверяю активные мосты")
        # per-bridge retest of the active set (parallel, limited)
        sem = asyncio.Semaphore(TEST_PARALLEL)

        async def retest(k):
            async with sem:
                line = self.pool.bridges[k]["line"]
                ok = await bootstrap_test(line, BOOTSTRAP_TIMEOUT)
                self.pool.set_status(k, "verified" if ok else "blocked", ok=ok)
                return k, ok

        results = await asyncio.gather(*(retest(k) for k in list(self.active_keys)))
        dead = [k for k, ok in results if not ok]
        for k in dead:
            self.active_keys.remove(k)
            self.event(f"Мост заблокирован: {short_bridge(self.pool.bridges[k]['line'])}")

        await self.refill_active()
        if not self.active_keys:
            self.event("Все мосты пула заблокированы — внеочередной пулл источников")
            await self.pull_sources()
            await self.refill_active()
        if not self.active_keys:
            self.status = "TOTAL_BLOCK"
            self.event("TOR тотально заблокирован")
            return
        await self.apply_active()
        if await self.tor.session_alive(timeout=40):
            self._update_ok_status()
            self.event("Сессия восстановлена")
        else:
            self.status = "DEGRADED"
            self.event("Не удалось восстановить сессию")

    def _update_ok_status(self):
        blocked = sum(
            1 for k in self.active_keys
            if self.pool.bridges.get(k, {}).get("status") == "blocked"
        )
        self.status = "DEGRADED" if blocked else "OK"

    # ---------- schedulers ----------

    async def scheduler(self):
        os.makedirs(os.path.join(DATA_DIR, "tor"), mode=0o700, exist_ok=True)
        self._load_active_keys()
        # initial pull if pool empty
        if not self.pool.bridges:
            await self.pull_sources()
        if not self.active_keys:
            await self.refill_active()
        await self.apply_active()
        if self.status == "STARTING":
            self.status = "RECOVERING"
        last_total_retry = 0.0
        while True:
            await asyncio.sleep(30)
            now = time.time()
            try:
                if now - self.last_pull > PULL_INTERVAL:
                    await self.pull_sources()
                if self.status == "TOTAL_BLOCK":
                    if now - last_total_retry > TOTAL_BLOCK_RETRY:
                        last_total_retry = now
                        await self.pull_sources()
                        await self.check_cycle()
                elif now - self.last_check > CHECK_INTERVAL:
                    await self.check_cycle()
            except Exception:
                log.exception("scheduler cycle failed")
                self.event("Внутренняя ошибка цикла (см. логи)")


# ---------- helpers ----------

def short_url(url: str) -> str:
    return url.rsplit("/", 1)[-1] or url


def short_bridge(line: str) -> str:
    parts = line.split()
    return " ".join(parts[:2]) if len(parts) >= 2 else line


class aiohttp_client_get:
    def __init__(self, url):
        self.url = url

    async def __aenter__(self):
        import aiohttp
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30),
            headers={"User-Agent": "universal-tor-proxy"},
        )
        try:
            self.resp = await self.session.get(self.url)
            if self.resp.status != 200:
                raise RuntimeError(f"HTTP {self.resp.status}")
            return await self.resp.text()
        except BaseException:
            await self.session.close()
            raise

    async def __aexit__(self, *exc):
        await self.session.close()
        return False


# ---------- web panel ----------

PAGE = """<!doctype html>
<html lang=ru><head><meta charset=utf-8>
<meta http-equiv=refresh content=10>
<title>Universal Tor Proxy</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:760px;margin:2em auto;padding:0 1em;background:#111;color:#ddd}}
h1{{font-size:1.4em}} .card{{background:#1c1c1c;border:1px solid #333;border-radius:8px;padding:1em;margin:1em 0}}
.status{{font-size:1.3em;font-weight:600}} .OK{{color:#4caf50}} .DEGRADED{{color:#ff9800}}
.RECOVERING,.STARTING{{color:#2196f3}} .TOTAL_BLOCK{{color:#f44336}}
code{{background:#000;padding:2px 6px;border-radius:4px}}
table{{border-collapse:collapse;width:100%}} td,th{{padding:4px 8px;border-bottom:1px solid #2a2a2a;text-align:left;font-size:.9em}}
button{{background:#2196f3;color:#fff;border:0;border-radius:6px;padding:.6em 1.2em;font-size:1em;cursor:pointer}}
button:disabled{{opacity:.5}} .ev{{font-size:.85em;color:#aaa}} .ev div{{padding:2px 0;border-bottom:1px solid #222}}
</style></head><body>
<h1>🧅 Universal Tor Proxy</h1>
<div class=card>
  <div class="status {status_cls}">{status_ru}</div>
  <p>SOCKS5 для локальной сети: <code>socks5://{socks_addr}</code></p>
  <p>Последняя проверка: {last_check} &nbsp;·&nbsp; последний пулл: {last_pull}</p>
  <form method=post action=/refresh><button {btn_disabled}>Проверить и обновить мосты сейчас</button></form>
</div>
<div class=card><b>Активные мосты ({n_active})</b>
<table><tr><th>Тип</th><th>Адрес</th><th>Статус</th><th>Последний успех</th></tr>{active_rows}</table></div>
<div class=card><b>Пул мостов</b>: всего {p_total} · verified {p_verified} · new {p_new} · blocked {p_blocked} · stale {p_stale}
<table><tr><th>Источник</th><th>Последний успех</th><th>Мостов</th><th>Ошибка</th></tr>{source_rows}</table></div>
<div class=card><b>События</b><div class=ev>{events}</div></div>
</body></html>"""


def fmt_ts(ts) -> str:
    if not ts:
        return "—"
    return time.strftime("%d.%m %H:%M:%S", time.localtime(ts))


async def handle_index(request: web.Request):
    app: App = request.app["app"]
    host = HOST_IP or request.host.split(":")[0]
    active_rows = "".join(
        "<tr><td>{t}</td><td>{a}</td><td>{s}</td><td>{ok}</td></tr>".format(
            t=b["type"], a=b.get("probe") or b["addr"], s=b["status"], ok=fmt_ts(b.get("last_ok"))
        )
        for b in (app.pool.bridges.get(k) for k in app.active_keys)
        if b
    )
    source_rows = "".join(
        "<tr><td>{u}</td><td>{ok}</td><td>{n}</td><td>{e}</td></tr>".format(
            u=short_url(u), ok=fmt_ts(s.get("last_ok")), n=s.get("last_count", 0),
            e=s.get("last_error") or "",
        )
        for u, s in app.pool.sources.items()
    )
    events = "".join(
        f"<div>{fmt_ts(e['ts'])} — {e['msg']}</div>" for e in app.events
    )
    stats = app.pool.stats()
    html = PAGE.format(
        status_cls=app.status,
        status_ru=STATUS_RU.get(app.status, app.status),
        socks_addr=f"{host}:{SOCKS_PORT}",
        last_check=fmt_ts(app.last_check),
        last_pull=fmt_ts(app.last_pull),
        btn_disabled="disabled" if app.refresh_lock.locked() else "",
        n_active=len(app.active_keys),
        active_rows=active_rows or "<tr><td colspan=4>—</td></tr>",
        p_total=stats.get("total", 0), p_verified=stats.get("verified", 0),
        p_new=stats.get("new", 0), p_blocked=stats.get("blocked", 0),
        p_stale=stats.get("stale", 0),
        source_rows=source_rows or "<tr><td colspan=4>—</td></tr>",
        events=events or "—",
    )
    return web.Response(text=html, content_type="text/html")


async def handle_refresh(request: web.Request):
    app: App = request.app["app"]
    asyncio.get_event_loop().create_task(app.check_cycle(manual=True))
    raise web.HTTPTemporaryRedirect("/")


async def handle_api_status(request: web.Request):
    app: App = request.app["app"]
    host = HOST_IP or request.host.split(":")[0]
    return web.json_response({
        "status": app.status,
        "socks5": f"{host}:{SOCKS_PORT}",
        "active_bridges": [
            {"type": b["type"], "addr": b["addr"], "status": b["status"]}
            for b in (app.pool.bridges.get(k) for k in app.active_keys) if b
        ],
        "pool": app.pool.stats(),
        "sources": app.pool.sources,
        "last_check": app.last_check,
        "last_pull": app.last_pull,
    })


async def handle_api_refresh(request: web.Request):
    app: App = request.app["app"]
    asyncio.get_event_loop().create_task(app.check_cycle(manual=True))
    return web.json_response({"started": True})


async def handle_api_events(request: web.Request):
    app: App = request.app["app"]
    return web.json_response(list(app.events))


async def on_startup(app_web: web.Application):
    app: App = app_web["app"]
    app_web["sched"] = asyncio.get_event_loop().create_task(app.scheduler())


async def on_cleanup(app_web: web.Application):
    app_web["sched"].cancel()
    await app_web["app"].tor.stop()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s")
    os.makedirs(DATA_DIR, exist_ok=True)
    app = App()
    webapp = web.Application()
    webapp["app"] = app
    webapp.router.add_get("/", handle_index)
    webapp.router.add_post("/refresh", handle_refresh)
    webapp.router.add_get("/api/status", handle_api_status)
    webapp.router.add_post("/api/refresh", handle_api_refresh)
    webapp.router.add_get("/api/events", handle_api_events)
    webapp.on_startup.append(on_startup)
    webapp.on_cleanup.append(on_cleanup)
    web.run_app(webapp, host="0.0.0.0", port=PANEL_PORT, print=None)


if __name__ == "__main__":
    main()
