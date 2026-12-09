"""One MCP session through the gateway with the official Python SDK.

Connects to https://<host>/mcp over streamable HTTP, trusting only the gateway
CA, lists the tools and calls one. Prints one JSON line: the outcome, and for
an error the JSON-RPC code and message the SDK raised. With "wait" first, it
retries one plain ping until the gateway answers, for a processor that just
restarted. "ping" sends that ping once, with no MCP header and an accept of JSON
only, and prints the answer; "plain" sends a GET with no MCP shape.

There is no redirect in the integration stack, so this client does its job:
*.example.com resolves to 127.0.0.1, where entrypoint.sh relays port 443 to
GATEWAY_ADDR (Envoy's redirect listener). The URL, SNI and Host header stay the
server's.
"""
import asyncio
import json
import os
import socket
import sys
import time

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

CA = os.environ.get("GATEWAY_CA", "/certs/ca.crt")
_getaddrinfo = socket.getaddrinfo


def redirected(host, port, *args, **kwargs):
    name = host.decode() if isinstance(host, bytes) else host  # anyio passes the name IDNA-encoded
    if isinstance(name, str) and name.endswith(".example.com"):
        return _getaddrinfo("127.0.0.1", port, *args, **kwargs)
    return _getaddrinfo(host, port, *args, **kwargs)


socket.getaddrinfo = redirected


async def session(host):
    transport = streamable_http_client(f"https://{host}/mcp", http_client=httpx2.AsyncClient(verify=CA, timeout=20))
    async with Client(transport, read_timeout_seconds=20) as c:
        tools = await c.list_tools()
        res = await c.call_tool("echo", {})
        return {"tools": [t.name for t in tools.tools], "text": res.content[0].text}


def wait(host):
    deadline = time.monotonic() + 60
    with httpx2.Client(verify=CA, timeout=5) as c:
        while True:
            try:
                r = c.post(f"https://{host}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
                if r.status_code == 200:
                    return
            except httpx2.HTTPError:
                pass
            if time.monotonic() > deadline:
                sys.exit(f"{host}: the gateway did not answer in 60s")
            time.sleep(1)


def ping(host):
    with httpx2.Client(verify=CA, timeout=10) as c:
        r = c.post(f"https://{host}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers={"accept": "application/json"})
        try:
            body = r.json()
        except ValueError:
            body = r.text[:200]
        print(json.dumps({"host": host, "status": r.status_code, "body": body}), flush=True)


def plain(host):
    with httpx2.Client(verify=CA, timeout=10) as c:
        print(json.dumps({"host": host, "status": c.get(f"https://{host}/").status_code}), flush=True)


def relay_up():
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", 443), timeout=1).close()
            return
        except OSError:
            time.sleep(0.1)


def main():
    relay_up()
    if sys.argv[1] in ("wait", "ping", "plain"):
        {"wait": wait, "ping": ping, "plain": plain}[sys.argv[1]](sys.argv[2])
        return
    host = sys.argv[1]
    out = {"host": host}
    start = time.monotonic()
    try:
        out.update(asyncio.run(session(host)))
        out["outcome"] = "ok"
    except BaseException as e:  # noqa: BLE001 - report whatever the SDK raised
        err = e
        while isinstance(err, BaseExceptionGroup) and err.exceptions:
            err = err.exceptions[0]
        out["outcome"] = type(err).__name__
        if isinstance(err, MCPError):
            out["code"], out["message"] = err.code, err.message
        else:
            out["message"] = str(err)[:200]
    out["seconds"] = round(time.monotonic() - start, 2)
    print(json.dumps(out), flush=True)


main()
