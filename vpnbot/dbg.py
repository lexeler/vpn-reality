import asyncio, sys, aiohttp
sys.path.insert(0, "/opt/vpnbot")
import bot


async def t():
    for port in [8443, 2053]:
        q = "&".join(f"node={n}" for n in bot.RU_NODES)
        url = f"https://check-host.net/check-tcp?host=65.21.49.140:{port}&{q}"
        async with aiohttp.ClientSession(headers={"Accept": "application/json"}) as s:
            async with s.get(url, timeout=aiohttp.ClientTimeout(total=20)) as r:
                j = await r.json()
            print(port, "REQ:", str(j)[:160])
            rid = j.get("request_id")
            if not rid:
                continue
            res = {}
            for i in range(7):
                await asyncio.sleep(4)
                async with s.get(f"https://check-host.net/check-result/{rid}",
                                 timeout=aiohttp.ClientTimeout(total=20)) as r:
                    res = await r.json()
                if res and all(v is not None for v in res.values()):
                    break
            print(port, "RESULT:", str(res)[:200])
        await asyncio.sleep(3)


asyncio.run(t())
