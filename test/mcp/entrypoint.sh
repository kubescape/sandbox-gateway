#!/bin/sh
# A local relay from port 443 to the gateway: the SDK's transport keeps the port it asked for.
socat TCP-LISTEN:443,fork,reuseaddr,bind=127.0.0.1 "TCP:${GATEWAY_ADDR:-envoy:18443}" &
exec python /mcp/mcp_client.py "$@"
