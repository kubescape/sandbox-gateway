"""One MCP session through the gateway with the official Python SDK.

Connects to https://<host>/mcp over streamable HTTP, trusting only the gateway
CA, lists the tools and calls one. Prints one JSON line: the outcome, and for
an error the JSON-RPC code and message the SDK raised. With "wait" first, it
retries one plain ping until the gateway answers, for a processor that just
restarted.

There is no redirect in the integration stack, so this client does its job:
connections to *.example.com on port 443 go to GATEWAY_ADDR (Envoy's redirect
listener). The URL, SNI and Host header stay the server's.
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
GW_HOST, GW_PORT = os.environ.get("GATEWAY_ADDR", "envoy:18443").rsplit(":", 1)
_getaddrinfo = socket.getaddrinfo


def redirected(host, port, *args, **kwargs):
    if isinstance(host, str) and host.endswith(".example.com") and int(port) == 443:
        return _getaddrinfo(GW_HOST, int(GW_PORT), *args, **kwargs)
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


def main():
    if sys.argv[1] == "wait":
        wait(sys.argv[2])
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
