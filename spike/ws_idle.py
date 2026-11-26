# /// script
# dependencies = ["websockets>=13"]
# ///
"""SPIKE: open marimo's websocket through ingress -> gateway -> pod with the
spike cookie, then sit idle and report how long the connection survives and
which frames marimo sends (does it keep the connection alive itself?)."""
import asyncio, ssl, sys, time, uuid
import websockets

url, cookie, limit = sys.argv[1], sys.argv[2], float(sys.argv[3])

async def main():
    t0 = time.time()
    hdrs = {"Cookie": f"allodium_spike_tool={cookie}"}
    async with websockets.connect(
        url + f"?session_id=idle-{uuid.uuid4().hex[:8]}",
        additional_headers=hdrs, origin="https://tools.lakehouse.localhost",
        ping_interval=None, ssl=ssl.create_default_context(), max_size=None,
    ) as ws:
        print(f"open {ws.response.status_code} after {time.time()-t0:.2f}s", flush=True)
        n = 0
        try:
            while time.time() - t0 < limit:
                msg = await asyncio.wait_for(ws.recv(), timeout=limit)
                n += 1
                if n <= 3 or n % 20 == 0:
                    print(f"t={time.time()-t0:7.1f}s frame #{n} {str(msg)[:90]!r}", flush=True)
        except Exception as e:
            print(f"closed at t={time.time()-t0:.1f}s after {n} frames: {type(e).__name__}: {e}", flush=True)
            return
    print(f"still open at t={time.time()-t0:.1f}s after {n} frames", flush=True)

asyncio.run(main())
