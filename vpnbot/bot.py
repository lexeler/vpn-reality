#!/usr/bin/env python3
"""Personal VPN management bot (single owner).

Manages Xray (VLESS+REALITY: XHTTP + gRPC) device keys and serves a
multi-transport subscription (XHTTP / gRPC / Hysteria2) for auto-failover
in V2RayTun. Owner-locked: only the claimed Telegram account is served.
"""
import asyncio
import base64
import io
import json
import os
import re
import secrets
import time
import uuid
from urllib.parse import quote

import segno
from aiohttp import web
from aiogram import Bot, Dispatcher, BaseMiddleware
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.filters import Command, CommandObject
from aiogram.types import Message, BufferedInputFile, Update

# ---------------------------------------------------------------- config
ENV = os.environ
BOT_TOKEN = ENV["BOT_TOKEN"]
CLAIM_SECRET = ENV.get("CLAIM_SECRET", "")
STATE_PATH = ENV.get("STATE_PATH", "/opt/vpnbot/state.json")
XRAY_CONFIG = ENV.get("XRAY_CONFIG", "/usr/local/etc/xray/config.json")
XRAY_BIN = ENV.get("XRAY_BIN", "/usr/local/bin/xray")
HY2_CONFIG = ENV.get("HY2_CONFIG", "/etc/hysteria/config.yaml")
SUB_HOST = ENV.get("SUB_HOST", "0.0.0.0")
SUB_PORT = int(ENV.get("SUB_PORT", "8090"))
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,30}$")

_state_lock = asyncio.Lock()


def load_state() -> dict:
    with open(STATE_PATH) as f:
        return json.load(f)


def save_state(st: dict) -> None:
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=2)
    os.replace(tmp, STATE_PATH)
    os.chmod(STATE_PATH, 0o600)


# ---------------------------------------------------------------- links
def xhttp_link(st, dev, label):
    d = st["devices"][dev]
    return (f"vless://{d['uuid']}@{st['server_ip']}:{st['xhttp']['port']}"
            f"?type=xhttp&security=reality&encryption=none&pbk={st['reality']['pbk']}"
            f"&sid={d['sid']}&sni={st['sni']}&fp=chrome"
            f"&path={quote(st['xhttp']['path'], safe='')}&mode=auto#{quote(label)}")


def grpc_link(st, dev, label):
    d = st["devices"][dev]
    return (f"vless://{d['uuid']}@{st['server_ip']}:{st['grpc']['port']}"
            f"?type=grpc&security=reality&encryption=none&pbk={st['reality']['pbk']}"
            f"&sid={d['sid']}&sni={st['sni']}&fp=chrome"
            f"&serviceName={st['grpc']['service']}&mode=gun#{quote(label)}")


def hy2_link(st, label):
    h = st["hy2"]
    pin = quote(h["pin"], safe="")
    return (f"hysteria2://{h['password']}@{st['server_ip']}:{h['port']}"
            f"?mport={h['hop']}&insecure=1&obfs=salamander&obfs-password={h['obfs']}"
            f"&pinSHA256={pin}&sni={st['sni']}#{quote(label)}")


def device_links(st, dev):
    return [
        xhttp_link(st, dev, f"{dev}-XHTTP"),
        grpc_link(st, dev, f"{dev}-gRPC"),
        hy2_link(st, f"{dev}-HY2"),
    ]


def subscription_b64(st, dev):
    return base64.b64encode("\n".join(device_links(st, dev)).encode()).decode()


def sub_url(st, dev):
    return f"http://{st['server_ip']}:{SUB_PORT}/sub/{st['sub_token']}/{dev}"


def qr_png(text: str) -> bytes:
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="png", scale=8, border=3)
    return buf.getvalue()


# ---------------------------------------------------------------- xray render
def render_xray(st) -> dict:
    clients = [{"id": d["uuid"], "email": name} for name, d in st["devices"].items()]
    sids = [""] + [d["sid"] for d in st["devices"].values()]
    reality = {
        "dest": f"{st['sni']}:443",
        "serverNames": [st["sni"]],
        "privateKey": st["reality"]["priv"],
        "shortIds": sids,
    }
    sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [
            {"listen": "0.0.0.0", "port": st["xhttp"]["port"], "protocol": "vless", "tag": "xhttp-in",
             "settings": {"clients": clients, "decryption": "none"},
             "streamSettings": {"network": "xhttp", "security": "reality", "realitySettings": reality,
                                "xhttpSettings": {"path": st["xhttp"]["path"], "mode": "auto"}},
             "sniffing": sniff},
            {"listen": "0.0.0.0", "port": st["grpc"]["port"], "protocol": "vless", "tag": "grpc-in",
             "settings": {"clients": clients, "decryption": "none"},
             "streamSettings": {"network": "grpc", "security": "reality", "realitySettings": reality,
                                "grpcSettings": {"serviceName": st["grpc"]["service"], "multiMode": False}},
             "sniffing": sniff},
        ],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]},
    }


async def run(*args, timeout=30):
    proc = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "timeout"
    return proc.returncode, out.decode(errors="replace")


async def apply_xray(st) -> tuple[bool, str]:
    """Render config, validate, restart. Returns (ok, message)."""
    cfg = render_xray(st)
    # temp must end in .json so `xray -test` detects the format; keep it in the
    # bot dir (same filesystem as XRAY_CONFIG -> os.replace is atomic).
    tmp = os.path.join(os.path.dirname(STATE_PATH), ".config_pending.json")
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    rc, out = await run(XRAY_BIN, "-test", "-config", tmp)
    if rc != 0:
        return False, f"xray -test упал:\n{out[-500:]}"
    os.replace(tmp, XRAY_CONFIG)
    os.chmod(XRAY_CONFIG, 0o644)
    rc, out = await run("systemctl", "restart", "xray")
    if rc != 0:
        return False, f"restart xray упал:\n{out[-300:]}"
    return True, "xray обновлён"


async def set_hy2_bandwidth(down, up) -> tuple[bool, str]:
    with open(HY2_CONFIG) as f:
        lines = [l for l in f.read().splitlines()
                 if not l.startswith(("bandwidth:", "  up:", "  down:"))]
    if down or up:
        # hysteria up = server->client (user download); down = client->server (user upload)
        insert = ["bandwidth:", f"  up: {int(down)} mbps", f"  down: {int(up)} mbps"]
        out = []
        for l in lines:
            out.append(l)
            if l.startswith("listen:"):
                out.extend(insert)
        body = "\n".join(out) + "\n"
        note = f"Brutal: {down}↓/{up}↑ Mbit"
    else:
        body = "\n".join(lines) + "\n"
        note = "BBR (без лимита)"
    with open(HY2_CONFIG, "w") as f:
        f.write(body)
    rc, o = await run("systemctl", "restart", "hysteria-server")
    if rc != 0:
        return False, f"restart hysteria упал:\n{o[-300:]}"
    return True, note


# ---------------------------------------------------------------- monitoring
RU_NODES = ["ru1.node.check-host.net", "ru2.node.check-host.net",
            "ru3.node.check-host.net", "ru4.node.check-host.net"]
LBL = {"xray": "Xray (REALITY)", "hysteria": "Hysteria2",
       "ru_server": "Сервер доступен из РФ"}
_mon_last: dict = {}
_mon_fail: dict = {}
_ch_lock = asyncio.Lock()  # serialize check-host.net calls (avoid self rate-limit)


async def check_ru(ip, port):
    """(reachable_nodes, total) from RU via check-host.net, or None on error."""
    q = "&".join(f"node={n}" for n in RU_NODES)
    url = f"https://check-host.net/check-tcp?host={ip}:{port}&{q}"
    try:
        async with aiohttp.ClientSession(headers={"Accept": "application/json"}) as s:
            async with s.get(url, timeout=aiohttp.ClientTimeout(total=20)) as r:
                rid = (await r.json()).get("request_id")
            if not rid:
                return None
            res = {}
            for _ in range(7):
                await asyncio.sleep(4)
                async with s.get(f"https://check-host.net/check-result/{rid}",
                                 timeout=aiohttp.ClientTimeout(total=20)) as r:
                    res = await r.json()
                if res and all(v is not None for v in res.values()):
                    break
    except Exception:
        return None
    reach = total = 0
    for v in res.values():
        if v is None:
            continue
        total += 1
        if isinstance(v, list) and v and isinstance(v[0], dict) and "time" in v[0]:
            reach += 1
    return (reach, total) if total else None


async def run_checks(st):
    out = {}
    _, a = await run("systemctl", "is-active", "xray", "hysteria-server")
    acts = a.split()
    out["xray"] = len(acts) > 0 and acts[0] == "active"
    out["hysteria"] = len(acts) > 1 and acts[1] == "active"
    async with _ch_lock:
        rr = await check_ru(st["server_ip"], st["xhttp"]["port"])
    if rr is not None:  # None => couldn't determine (e.g. rate-limit) -> skip, no false alarm
        out["ru_server"] = rr[0] >= 1  # reachable if >=1 RU node connects
    return out


async def monitor_loop(bot):
    await asyncio.sleep(25)
    first = True
    while True:
        st = load_state()
        if not st.get("monitor", {}).get("enabled", True):
            await asyncio.sleep(60)
            continue
        try:
            res = await run_checks(st)
        except Exception:
            await asyncio.sleep(120)
            continue
        alerts = []
        for k, now in res.items():
            if now == _mon_last.get(k):
                _mon_fail[k] = 0
                continue
            if not now and k.startswith("ru_"):  # debounce flaky RU "down"
                _mon_fail[k] = _mon_fail.get(k, 0) + 1
                if _mon_fail[k] < 2:
                    continue
            _mon_fail[k] = 0
            _mon_last[k] = now
            if first and now:
                continue  # healthy at startup: record, don't announce
            alerts.append((k, now))
        if alerts:
            lines = [("🟢 " if now else "🔴 ") + LBL.get(k, k) + " — "
                     + ("снова работает" if now else
                        ("недоступен из РФ (похоже на блок ТСПУ)" if k.startswith("ru_") else "СЕРВИС УПАЛ"))
                     for k, now in alerts]
            try:
                await bot.send_message(st["owner_id"], "⚠️ <b>Мониторинг VPN</b>\n" + "\n".join(lines))
            except Exception:
                pass
        first = False
        await asyncio.sleep(st.get("monitor", {}).get("interval_min", 5) * 60)


# ---------------------------------------------------------------- auth
class OwnerOnly(BaseMiddleware):
    async def __call__(self, handler, event: Update, data):
        st = load_state()
        owner = st.get("owner_id")
        uid = None
        for attr in ("message", "edited_message", "callback_query"):
            sub = getattr(event, attr, None)
            if sub and getattr(sub, "from_user", None):
                uid = sub.from_user.id
                break
        if owner is None:
            if event.message and (event.message.text or "").startswith("/claim"):
                return await handler(event, data)
            if event.message:
                await event.message.answer("Бот не активирован. Отправь: /claim <секрет>")
            return
        if uid != owner:
            return  # silently drop strangers
        return await handler(event, data)


# ---------------------------------------------------------------- handlers
dp = Dispatcher()


@dp.message(Command("claim"))
async def cmd_claim(m: Message, command: CommandObject):
    async with _state_lock:
        st = load_state()
        if st.get("owner_id") is not None:
            return
        if not CLAIM_SECRET or not secrets.compare_digest((command.args or "").strip(), CLAIM_SECRET):
            await m.answer("Неверный секрет.")
            return
        st["owner_id"] = m.from_user.id
        save_state(st)
    await m.answer("✅ Готово, ты владелец. /help — список команд.")


@dp.message(Command("start", "help"))
async def cmd_help(m: Message):
    await m.answer(
        "<b>Управление VPN</b>\n\n"
        "/list — устройства и статус\n"
        "/add <code>имя</code> — новый ключ → одна ссылка-подписка + QR\n"
        "/del <code>имя</code> — удалить ключ\n"
        "/sub <code>имя</code> — подписка устройства (одна ссылка + QR)\n"
        "/links <code>имя</code> — 3 отдельных конфига (вручную, редко надо)\n"
        "/status — что живо\n"
        "/check — проверить доступность сервера из РФ (детект блока ТСПУ)\n"
        "/monitor <code>on|off|мин</code> — авто-слежение + алерты\n"
        "/bw <code>down up</code> — скорость Hysteria2 (Mbit), <code>/bw 0 0</code> = BBR\n"
        "/restart — перезапуск Xray+Hysteria")


@dp.message(Command("list"))
async def cmd_list(m: Message):
    st = load_state()
    rc, act = await run("systemctl", "is-active", "xray", "hysteria-server")
    lines = ["<b>Устройства:</b>"]
    for name in st["devices"]:
        lines.append(f"• <code>{name}</code>")
    lines.append(f"\nСервисы: <code>{act.split() }</code>")
    await m.answer("\n".join(lines))


async def _send_device(m: Message, st, dev):
    url = sub_url(st, dev)
    await m.answer(
        f"<b>{dev}</b> — подписка (одна ссылка, внутри все 3 транспорта):\n"
        f"<code>{url}</code>\n\n"
        "В V2RayTun: «+» → <b>Добавить подписку</b> → вставь эту ссылку (или скан QR ниже).\n"
        "Появится группа из 3 конфигов → включи режим «<b>авто</b>» → клиент сам "
        "держит рабочий и переключается, если один ляжет.\n"
        "Отдельные ссылки конфигов (обычно не нужны): /links " + dev)
    await m.answer_photo(BufferedInputFile(qr_png(url), f"{dev}-sub.png"),
                         caption=f"{dev}: QR подписки")


@dp.message(Command("add"))
async def cmd_add(m: Message, command: CommandObject):
    name = (command.args or "").strip().lower()
    if not NAME_RE.match(name):
        await m.answer("Имя: латиница/цифры/-/_ , до 31 символа. Пример: <code>/add ipad</code>")
        return
    async with _state_lock:
        st = load_state()
        if name in st["devices"]:
            await m.answer("Такое имя уже есть.")
            return
        st["devices"][name] = {"uuid": str(uuid.uuid4()), "sid": secrets.token_hex(8)}
        ok, msg = await apply_xray(st)
        if not ok:
            await m.answer(f"❌ {msg}")
            return
        save_state(st)
    await m.answer(f"✅ Создан ключ <b>{name}</b>.")
    await _send_device(m, load_state(), name)


@dp.message(Command("del"))
async def cmd_del(m: Message, command: CommandObject):
    name = (command.args or "").strip().lower()
    async with _state_lock:
        st = load_state()
        if name not in st["devices"]:
            await m.answer("Нет такого устройства. /list")
            return
        if len(st["devices"]) <= 1:
            await m.answer("Нельзя удалить последнее устройство.")
            return
        del st["devices"][name]
        ok, msg = await apply_xray(st)
        if not ok:
            await m.answer(f"❌ {msg}")
            return
        save_state(st)
    await m.answer(f"🗑 Ключ <b>{name}</b> удалён и отозван.")


@dp.message(Command("sub"))
async def cmd_sub(m: Message, command: CommandObject):
    name = (command.args or "").strip().lower()
    st = load_state()
    if name not in st["devices"]:
        await m.answer("Нет такого устройства. /list")
        return
    await _send_device(m, st, name)


@dp.message(Command("links"))
async def cmd_links(m: Message, command: CommandObject):
    name = (command.args or "").strip().lower()
    st = load_state()
    if name not in st["devices"]:
        await m.answer("Нет такого устройства. /list")
        return
    labels = ["XHTTP (основной)", "gRPC (запасной)", "Hysteria2 (скоростной)"]
    links = device_links(st, name)
    await m.answer(f"<b>{name}</b> — отдельные конфиги (если нужны вручную; обычно хватает /sub):\n\n"
                   + "\n\n".join(f"{lbl}:\n<code>{l}</code>" for lbl, l in zip(labels, links)))


@dp.message(Command("status"))
async def cmd_status(m: Message):
    rc, act = await run("systemctl", "is-active", "xray", "hysteria-server", "vpnbot")
    rc, ports = await run("bash", "-c",
                          "ss -tuln | grep -oE ':(8443|2053|39000) ' | sort -u | tr '\\n' ' '")
    st = load_state()
    await m.answer(f"<b>Статус</b>\nxray/hysteria/bot: <code>{act.split()}</code>\n"
                   f"порты: <code>{ports.strip()}</code>\nустройств: {len(st['devices'])}")


@dp.message(Command("bw"))
async def cmd_bw(m: Message, command: CommandObject):
    args = (command.args or "").split()
    try:
        down = int(args[0]); up = int(args[1])
        assert 0 <= down <= 1000 and 0 <= up <= 1000
    except Exception:
        await m.answer("Формат: <code>/bw download upload</code> в Mbit, напр. <code>/bw 100 20</code>. "
                       "<code>/bw 0 0</code> = BBR (без лимита, безопасно).")
        return
    ok, note = await set_hy2_bandwidth(down, up)
    await m.answer(("✅ Hysteria2: " + note + "\n⚠️ Если выше реального канала — будет хуже, ставь ~80% от реальной скорости.")
                   if ok else f"❌ {note}")


@dp.message(Command("restart"))
async def cmd_restart(m: Message):
    rc1, _ = await run("systemctl", "restart", "xray")
    rc2, _ = await run("systemctl", "restart", "hysteria-server")
    await m.answer(f"♻️ xray={'ok' if rc1==0 else 'fail'}, hysteria={'ok' if rc2==0 else 'fail'}")


@dp.message(Command("check"))
async def cmd_check(m: Message):
    await m.answer("Проверяю сервисы и доступность из РФ… (10–30с)")
    res = await run_checks(load_state())
    order = ["xray", "hysteria", "ru_server"]
    lines = [("🟢 " if res[k] else "🔴 ") + LBL.get(k, k) for k in order if k in res]
    await m.answer("\n".join(lines) or "нет данных")


@dp.message(Command("monitor"))
async def cmd_monitor(m: Message, command: CommandObject):
    arg = (command.args or "").strip().lower()
    async with _state_lock:
        st = load_state()
        mon = st.setdefault("monitor", {"enabled": True, "interval_min": 5})
        if arg in ("on", "off"):
            mon["enabled"] = arg == "on"
        elif arg.isdigit() and 1 <= int(arg) <= 60:
            mon["interval_min"] = int(arg)
        save_state(st)
        mon = st["monitor"]
    await m.answer(f"Мониторинг: <b>{'вкл' if mon.get('enabled', True) else 'выкл'}</b>, "
                   f"каждые {mon.get('interval_min', 5)} мин.\n"
                   "Управление: <code>/monitor on</code> · <code>/monitor off</code> · "
                   "<code>/monitor 10</code> (интервал) · <code>/check</code> — проверить сейчас.")


# ---------------------------------------------------------------- subscription server
async def sub_handler(request: web.Request):
    st = load_state()
    if not secrets.compare_digest(request.match_info["token"], st["sub_token"]):
        return web.Response(status=404)
    dev = request.match_info["dev"]
    if dev not in st["devices"]:
        return web.Response(status=404)
    return web.Response(text=subscription_b64(st, dev), content_type="text/plain",
                        headers={"profile-title": f"ms-{dev}", "profile-update-interval": "12"})


async def start_sub_server():
    app = web.Application()
    app.router.add_get("/sub/{token}/{dev}", sub_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, SUB_HOST, SUB_PORT).start()


async def main():
    await start_sub_server()
    dp.update.outer_middleware(OwnerOnly())
    bot = Bot(BOT_TOKEN, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
    await bot.delete_webhook(drop_pending_updates=True)
    asyncio.create_task(monitor_loop(bot))
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
