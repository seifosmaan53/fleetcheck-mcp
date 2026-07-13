"""fleetcheck MCP server — network & service diagnostics for Claude.

Exposes safe, read-only diagnostic tools over the Model Context Protocol:
ping, DNS lookup, HTTP health, TCP port check, TLS certificate expiry,
traceroute, and whole-fleet sweeps. Born from keeping 890 retail stores'
registers and networks online — these are the first-call checks an ops
person runs when a store says "the internet is down".

Use fleetcheck only against infrastructure you operate or have explicit
permission to test. Rails baked in: whitelist host validation (no shell
metacharacters, subprocess args are always lists), clamped numeric
inputs, per-call timeouts, single-port checks only, and a 50-host cap on
sweeps. Tool failures are returned as structured data
(``{"ok": false, "error": ...}``), never raised.
"""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from . import checks

mcp = FastMCP(
    "fleetcheck",
    instructions=(
        "Read-only network & service diagnostics: ping, DNS, HTTP health, "
        "TCP port, TLS expiry, traceroute, and fleet-wide sweeps. Use only "
        "on infrastructure the user operates or has permission to test. "
        "Every tool returns a dict; failures come back as "
        '{"ok": false, "error": "..."} rather than exceptions.'
    ),
)


def _guard(result_factory: str, error: Exception) -> dict[str, Any]:
    return {"ok": False, "error": f"unexpected {type(error).__name__} in {result_factory}: {error}"}


@mcp.tool()
async def ping_host(host: str, count: int = 4) -> dict[str, Any]:
    """Ping a host with ICMP echo requests and report packet loss and latency.

    Answers: "Is this machine reachable at the network level, and how lossy
    or slow is the path?" Uses the system ping binary (unprivileged), so it
    works out of the box on macOS and Linux.

    Args:
        host: Hostname, IPv4, or IPv6 address (e.g. "store-042.example.com",
            "10.1.42.1"). Validated strictly; shell metacharacters rejected.
        count: Number of echo requests to send, clamped to 1..10 (default 4).

    Returns:
        On success: {"ok": true, "host", "count", "reachable",
        "packets_sent", "packets_received", "packet_loss_percent",
        "rtt_ms": {"min", "avg", "max"} | null}.
        On failure (unknown host, timeout, ping missing):
        {"ok": false, "error": "..."}.
    """
    try:
        return await checks.ping_host(host, count)
    except Exception as exc:  # noqa: BLE001 — failures must be data, never raised
        return _guard("ping_host", exc)


@mcp.tool()
async def dns_lookup(name: str, record_type: str = "A") -> dict[str, Any]:
    """Resolve DNS records for a name and report how long resolution took.

    Answers: "Does this name resolve, to what, and is DNS itself slow or
    broken?" A/AAAA lookups go through the system resolver
    (socket.getaddrinfo) so they reflect what applications on this machine
    actually see; CNAME/MX/TXT/NS use dnspython.

    Args:
        name: The DNS name to resolve (e.g. "vpn.example.com").
        record_type: One of A, AAAA, CNAME, MX, TXT, NS (default "A").

    Returns:
        On success: {"ok": true, "name", "record_type", "records": [...],
        "record_count", "resolution_time_ms"}. MX records are
        {"priority", "exchange"} dicts; other types are strings.
        On failure (NXDOMAIN, no answer, timeout):
        {"ok": false, "error": "..."}.
    """
    try:
        return await checks.dns_lookup(name, record_type)
    except Exception as exc:  # noqa: BLE001
        return _guard("dns_lookup", exc)


@mcp.tool()
async def http_health(url: str, timeout: float = 10.0) -> dict[str, Any]:
    """GET an http(s) URL, following redirects, and report response health.

    Answers: "Is this web endpoint up, how fast does it answer, and where
    do its redirects land?" Only http:// and https:// URLs are accepted.

    Args:
        url: Full URL to check (e.g. "https://portal.example.com/health").
        timeout: Total request timeout in seconds, clamped to 1..30
            (default 10).

    Returns:
        On success: {"ok": true, "url", "status_code", "healthy" (true when
        status is 2xx/3xx), "latency_ms", "final_url", "redirect_count",
        "redirect_chain": [{"status_code", "url", "location"}], "server",
        "content_type", "response_bytes"}.
        On failure (timeout, connection error, bad scheme):
        {"ok": false, "error": "..."}.
    """
    try:
        return await checks.http_health(url, timeout)
    except Exception as exc:  # noqa: BLE001
        return _guard("http_health", exc)


@mcp.tool()
async def tcp_port_check(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    """Check whether ONE TCP port on a host accepts connections.

    Answers: "Is the service listening?" — e.g. 443 on a payment gateway,
    22 on a store server, 5432 on a database. This is deliberately a
    single-port diagnostic, not a scanner: exactly one integer port per
    call; ranges and lists are rejected.

    Args:
        host: Hostname, IPv4, or IPv6 address.
        port: A single TCP port, integer 1..65535.
        timeout: Connect timeout in seconds, clamped to 1..30 (default 5).

    Returns:
        On success: {"ok": true, "host", "port", "state":
        "open" | "closed" | "timeout", "latency_ms" (connect time for
        open/closed, null on timeout)}.
        On failure (unresolvable host, invalid port):
        {"ok": false, "error": "..."}.
    """
    try:
        return await checks.tcp_port_check(host, port, timeout)
    except Exception as exc:  # noqa: BLE001
        return _guard("tcp_port_check", exc)


@mcp.tool()
async def tls_cert_check(host: str, port: int = 443) -> dict[str, Any]:
    """Inspect the TLS certificate a host serves and flag looming expiry.

    Answers: "Is this cert about to expire, who issued it, and which names
    does it cover?" Performs a verified TLS handshake using the system
    trust store; a cert that fails verification (expired, self-signed,
    wrong chain) is reported as an error with the verification reason.

    Args:
        host: Hostname or IP to connect to (SNI uses this hostname).
        port: TCP port, integer 1..65535 (default 443).

    Returns:
        On success: {"ok": true, "host", "port", "subject" (CN),
        "issuer_org", "issuer_cn", "not_before", "not_after",
        "days_until_expiry", "expiring_soon" (true when fewer than 30 days
        remain), "sans": [...], "tls_version"}.
        On failure: {"ok": false, "error": "..."}.
    """
    try:
        return await checks.tls_cert_check(host, port)
    except Exception as exc:  # noqa: BLE001
        return _guard("tls_cert_check", exc)


@mcp.tool()
async def traceroute_host(host: str, max_hops: int = 15) -> dict[str, Any]:
    """Trace the network path to a host, hop by hop, with per-hop latency.

    Answers: "Where along the path does traffic slow down or die?" Uses the
    system traceroute binary (one probe per hop, 2s wait). If neither
    traceroute nor tracert exists on this system, that is returned as an
    error in the result, not raised.

    Args:
        host: Hostname, IPv4, or IPv6 address.
        max_hops: Maximum hops to probe, clamped to 1..30 (default 15).

    Returns:
        On success: {"ok": true, "host", "max_hops", "hop_count",
        "hops": [{"hop", "host" (name/IP or null when the hop timed out),
        "address", "rtt_ms"}]}.
        On failure: {"ok": false, "error": "..."}.
    """
    try:
        return await checks.traceroute_host(host, max_hops)
    except Exception as exc:  # noqa: BLE001
        return _guard("traceroute_host", exc)


@mcp.tool()
async def fleet_sweep(
    hosts: list[str],
    check: str = "ping",
    port: int | None = None,
) -> dict[str, Any]:
    """Run one diagnostic check across a whole fleet of hosts, concurrently.

    The signature tool. Answers: "Which of my stores/gateways/servers are
    down right now, and which is the slowest?" Runs the chosen check on
    every host (up to 10 at a time) and returns a per-host results table
    plus an up/down summary.

    Args:
        hosts: List of hostnames/IPs — capped at 50 per call; longer lists
            are rejected. For check="http", entries may be full URLs or
            bare hostnames (bare names are checked as https://<host>).
        check: One of "ping" (2 ICMP probes per host), "port" (single TCP
            connect), or "http" (GET following redirects). Default "ping".
        port: Required when check="port": a single TCP port, integer
            1..65535, used for every host. Ignored otherwise.

    Returns:
        On success: {"ok": true, "check", "results": [{"host", "up",
        "latency_ms", "detail": <full per-host check result>}],
        "summary": {"up", "down", "total", "worst_latency_host"}}.
        A host that fails validation or its check counts as down, with the
        reason in its "detail". On bad input (too many hosts, missing
        port, unknown check): {"ok": false, "error": "..."}.
    """
    try:
        return await checks.fleet_sweep(hosts, check, port)
    except Exception as exc:  # noqa: BLE001
        return _guard("fleet_sweep", exc)


def main() -> None:
    """Console entry point: run the fleetcheck MCP server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
