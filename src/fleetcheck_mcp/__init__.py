"""fleetcheck-mcp — MCP server for network & service diagnostics.

Gives Claude safe, read-only diagnostic tools: ping, DNS lookups, HTTP
health checks, TLS certificate expiry, single-port TCP checks, traceroute,
and whole-fleet sweeps.

This tool is intended for diagnosing infrastructure you operate or have
explicit permission to test. It is not a scanner: port checks are limited
to a single port per call and fleet sweeps are capped at 50 hosts.
"""

__version__ = "0.1.0"
