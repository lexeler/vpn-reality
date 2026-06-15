import asyncio, sys, json, aiohttp
sys.path.insert(0, "/opt/vpnbot")
import bot


async def go(ip, port):
    q = "&".join(f"node={n}" for n in bot.RU_NODES)
    url = f"https://check-host.net/check-tcp?host={ip}:{port}&{q}"
    try:
        async with aiohttp.ClientSession(headers={"Accept": "application/json"}) as s:
            async with s.get(url, timeout=aiohttp.ClientTimeout(total=20)) as r:
                txt = await r.text()
            print("REQ http", r.status, "body:", txt[:180])
            j = json.loads(txt)
            rid = j.get("request_id")
            print("rid:", rid)
            if not rid:
                return
            for i in range(7):
                await asyncio.sleep(4)
                async with s.get(f"https://check-host.net/check-result/{rid}",
                                 timeout=aiohttp.ClientTimeout(total=20)) as r:
                    res = await r.json()
                print(f"poll{i}:", str(res)[:160])
                if res and all(v is not None for v in res.values()):
                    print("DONE early")
                    break
    except Exception as e:
        print("EXCEPTION:", repr(e))


asyncio.run(go("65.21.49.140", 8443))
