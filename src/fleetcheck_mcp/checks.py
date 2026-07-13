"""Network diagnostic check implementations for fleetcheck-mcp.

These are the actual checks, separated from the MCP wiring in
``server.py`` so they can be unit-tested directly. Every check is an
async function that returns a structured dict; expected failures (host
down, DNS miss, timeout, bad input) are returned as data — e.g.
``{"ok": false, "error": "..."}`` — never raised.

This module is for diagnosing infrastructure you operate or have explicit
permission to test. Guard rails: hosts/URLs are whitelist-validated,
subprocess arguments are always passed as argument lists (never
``shell=True``), every numeric input is clamped, every call has a
timeout, port checks accept exactly one port, and fleet sweeps are capped
at 50 hosts.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import socket
import ssl
import time
from typing import Any

import dns.exception
import dns.resolver
import httpx

from .validators import (
    MAX_SWEEP_HOSTS,
    clamp_float,
    clamp_int,
    validate_host,
    validate_port,
    validate_record_type,
    validate_url,
)

USER_AGENT = "fleetcheck-mcp (+https://github.com/seifosmaan53/fleetcheck-mcp)"

# Number of probes sent per host during a ping fleet sweep (kept low so a
# 50-host sweep finishes quickly).
SWEEP_PING_COUNT = 2

# Maximum concurrent checks during a fleet sweep.
SWEEP_CONCURRENCY = 10

_EXTRA_BIN_DIRS = ("/sbin", "/usr/sbin", "/bin", "/usr/bin")


def _find_binary(name: str) -> str | None:
    """Locate a system binary, checking PATH plus common sbin locations."""
    found = shutil.which(name)
    if found:
        return found
    for directory in _EXTRA_BIN_DIRS:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


# ---------------------------------------------------------------------------
# ping
# ---------------------------------------------------------------------------

# Matches both macOS ("4 packets transmitted, 4 packets received, 0.0% packet
# loss") and Linux ("4 packets transmitted, 4 received, 0% packet loss, time
# 3004ms" — possibly with "+N errors," in between).
_PING_STATS_RE = re.compile(
    r"(?P<sent>\d+) packets transmitted,\s*(?P<received>\d+)\s*(?:packets\s+)?received"
    r".*?(?P<loss>[\d.]+)%\s*packet loss"
)

# Matches macOS "round-trip min/avg/max/stddev = a/b/c/d ms" and Linux
# "rtt min/avg/max/mdev = a/b/c/d ms".
_PING_RTT_RE = re.compile(
    r"(?:round-trip|rtt)\s+min/avg/max(?:/(?:stddev|mdev))?\s*=\s*"
    r"(?P<min>[\d.]+)/(?P<avg>[\d.]+)/(?P<max>[\d.]+)"
)


def parse_ping_output(output: str) -> dict[str, Any]:
    """Parse ping statistics from macOS or Linux ``ping`` output.

    Returns a dict with ``packets_sent``, ``packets_received``,
    ``packet_loss_percent`` and ``rtt_ms`` (a min/avg/max dict, or ``None``
    when no replies were received).

    Raises:
        ValueError: if no statistics block is found in the output.
    """
    stats_match = _PING_STATS_RE.search(output)
    if not stats_match:
        raise ValueError("no ping statistics found in output")
    result: dict[str, Any] = {
        "packets_sent": int(stats_match.group("sent")),
        "packets_received": int(stats_match.group("received")),
        "packet_loss_percent": float(stats_match.group("loss")),
        "rtt_ms": None,
    }
    rtt_match = _PING_RTT_RE.search(output)
    if rtt_match:
        result["rtt_ms"] = {
            "min": float(rtt_match.group("min")),
            "avg": float(rtt_match.group("avg")),
            "max": float(rtt_match.group("max")),
        }
    return result


async def ping_host(host: str, count: int = 4) -> dict[str, Any]:
    """ICMP-ping a host using the system ping binary (works unprivileged)."""
    try:
        host = validate_host(host)
        count = clamp_int(count, 1, 10)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    ping_bin = _find_binary("ping")
    if ping_bin is None:
        return {"ok": False, "host": host, "error": "ping binary not found on this system"}

    args = [ping_bin, "-c", str(count), host]
    timeout_s = count * 2 + 10
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        return {"ok": False, "host": host, "error": f"failed to run ping: {exc}"}

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        return {"ok": False, "host": host, "error": f"ping timed out after {timeout_s}s"}

    output = stdout.decode(errors="replace") + "\n" + stderr.decode(errors="replace")
    try:
        stats = parse_ping_output(output)
    except ValueError:
        detail = output.strip().splitlines()
        message = detail[-1] if detail else "no output"
        return {
            "ok": False,
            "host": host,
            "error": f"ping failed (exit code {proc.returncode}): {message[:300]}",
        }

    return {
        "ok": True,
        "host": host,
        "count": count,
        "reachable": stats["packets_received"] > 0,
        **stats,
    }


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------


async def dns_lookup(name: str, record_type: str = "A") -> dict[str, Any]:
    """Resolve DNS records for a name (A/AAAA via the system resolver,
    CNAME/MX/TXT/NS via dnspython)."""
    try:
        name = validate_host(name)
        record_type = validate_record_type(record_type)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    start = time.perf_counter()
    records: list[Any]

    if record_type in ("A", "AAAA"):
        family = socket.AF_INET if record_type == "A" else socket.AF_INET6
        try:
            infos = await asyncio.wait_for(
                asyncio.to_thread(
                    socket.getaddrinfo, name, None, family, socket.SOCK_STREAM
                ),
                timeout=10,
            )
        except socket.gaierror as exc:
            return {"ok": False, "name": name, "record_type": record_type, "error": f"resolution failed: {exc}"}
        except asyncio.TimeoutError:
            return {"ok": False, "name": name, "record_type": record_type, "error": "resolution timed out after 10s"}
        seen: dict[str, None] = {}
        for info in infos:
            seen.setdefault(info[4][0], None)
        records = list(seen)
    else:
        def _resolve() -> Any:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = 5.0
            return resolver.resolve(name, record_type)

        try:
            answer = await asyncio.to_thread(_resolve)
        except dns.resolver.NXDOMAIN:
            return {"ok": False, "name": name, "record_type": record_type, "error": f"NXDOMAIN: {name} does not exist"}
        except dns.resolver.NoAnswer:
            return {"ok": False, "name": name, "record_type": record_type, "error": f"no {record_type} records for {name}"}
        except dns.resolver.NoNameservers as exc:
            return {"ok": False, "name": name, "record_type": record_type, "error": f"no nameservers could answer: {exc}"}
        except dns.exception.Timeout:
            return {"ok": False, "name": name, "record_type": record_type, "error": "resolution timed out after 5s"}
        except dns.exception.DNSException as exc:
            return {"ok": False, "name": name, "record_type": record_type, "error": f"DNS error: {exc}"}

        if record_type == "MX":
            records = [
                {"priority": rdata.preference, "exchange": str(rdata.exchange).rstrip(".")}
                for rdata in answer
            ]
        elif record_type == "TXT":
            records = [
                b"".join(rdata.strings).decode(errors="replace") for rdata in answer
            ]
        else:  # CNAME, NS
            records = [str(rdata).rstrip(".") for rdata in answer]

    elapsed_ms = (time.perf_counter() - start) * 1000
    return {
        "ok": True,
        "name": name,
        "record_type": record_type,
        "records": records,
        "record_count": len(records),
        "resolution_time_ms": round(elapsed_ms, 2),
    }


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


async def http_health(url: str, timeout: float = 10.0) -> dict[str, Any]:
    """GET an http(s) URL (following redirects) and report health details."""
    try:
        url = validate_url(url)
        timeout = clamp_float(timeout, 1.0, 30.0)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=timeout,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            response = await client.get(url)
            body = response.content
    except httpx.TimeoutException:
        return {"ok": False, "url": url, "error": f"request timed out after {timeout}s"}
    except httpx.HTTPError as exc:
        return {"ok": False, "url": url, "error": f"{type(exc).__name__}: {exc}"}

    latency_ms = (time.perf_counter() - start) * 1000
    redirect_chain = [
        {
            "status_code": hop.status_code,
            "url": str(hop.url),
            "location": hop.headers.get("location"),
        }
        for hop in response.history
    ]
    return {
        "ok": True,
        "url": url,
        "status_code": response.status_code,
        "healthy": 200 <= response.status_code < 400,
        "latency_ms": round(latency_ms, 2),
        "final_url": str(response.url),
        "redirect_count": len(redirect_chain),
        "redirect_chain": redirect_chain,
        "server": response.headers.get("server"),
        "content_type": response.headers.get("content-type"),
        "response_bytes": len(body),
    }


# ---------------------------------------------------------------------------
# TCP port
# ---------------------------------------------------------------------------


async def tcp_port_check(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    """Check whether a single TCP port accepts connections."""
    try:
        host = validate_host(host)
        port = validate_port(port)
        timeout = clamp_float(timeout, 1.0, 30.0)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    start = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except asyncio.TimeoutError:
        return {
            "ok": True,
            "host": host,
            "port": port,
            "state": "timeout",
            "latency_ms": None,
            "timeout_s": timeout,
        }
    except ConnectionRefusedError:
        latency_ms = (time.perf_counter() - start) * 1000
        return {
            "ok": True,
            "host": host,
            "port": port,
            "state": "closed",
            "latency_ms": round(latency_ms, 2),
        }
    except socket.gaierror as exc:
        return {"ok": False, "host": host, "port": port, "error": f"could not resolve {host}: {exc}"}
    except OSError as exc:
        return {"ok": False, "host": host, "port": port, "error": f"{type(exc).__name__}: {exc}"}

    latency_ms = (time.perf_counter() - start) * 1000
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return {
        "ok": True,
        "host": host,
        "port": port,
        "state": "open",
        "latency_ms": round(latency_ms, 2),
    }


# ---------------------------------------------------------------------------
# TLS certificate
# ---------------------------------------------------------------------------


def _fetch_peer_cert(host: str, port: int, timeout: float) -> dict[str, Any]:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            return {"cert": cert or {}, "tls_version": tls.version()}


async def tls_cert_check(host: str, port: int = 443) -> dict[str, Any]:
    """Inspect the TLS certificate served on host:port and report expiry."""
    try:
        host = validate_host(host)
        port = validate_port(port)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    timeout = 10.0
    try:
        fetched = await asyncio.wait_for(
            asyncio.to_thread(_fetch_peer_cert, host, port, timeout),
            timeout=timeout + 5,
        )
    except ssl.SSLCertVerificationError as exc:
        return {
            "ok": False,
            "host": host,
            "port": port,
            "error": f"certificate verification failed: {exc.verify_message or exc}",
        }
    except ssl.SSLError as exc:
        return {"ok": False, "host": host, "port": port, "error": f"TLS error: {exc}"}
    except (asyncio.TimeoutError, socket.timeout):
        return {"ok": False, "host": host, "port": port, "error": f"connection timed out after {timeout}s"}
    except socket.gaierror as exc:
        return {"ok": False, "host": host, "port": port, "error": f"could not resolve {host}: {exc}"}
    except OSError as exc:
        return {"ok": False, "host": host, "port": port, "error": f"{type(exc).__name__}: {exc}"}

    cert = fetched["cert"]
    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")
    if not not_after:
        return {"ok": False, "host": host, "port": port, "error": "peer did not present a parseable certificate"}

    expires_at = ssl.cert_time_to_seconds(not_after)
    days_until_expiry = int((expires_at - time.time()) // 86400)
    subject = {key: value for field in cert.get("subject", ()) for key, value in field}
    issuer = {key: value for field in cert.get("issuer", ()) for key, value in field}
    sans = [value for _kind, value in cert.get("subjectAltName", ())]

    return {
        "ok": True,
        "host": host,
        "port": port,
        "subject": subject.get("commonName"),
        "issuer_org": issuer.get("organizationName"),
        "issuer_cn": issuer.get("commonName"),
        "not_before": not_before,
        "not_after": not_after,
        "days_until_expiry": days_until_expiry,
        "expiring_soon": days_until_expiry < 30,
        "sans": sans,
        "tls_version": fetched["tls_version"],
    }


# ---------------------------------------------------------------------------
# traceroute
# ---------------------------------------------------------------------------

_HOP_LINE_RE = re.compile(r"^\s*(\d+)\s+(.*)$")
_RTT_RE = re.compile(r"([\d.]+)\s*ms")
_PAREN_ADDR_RE = re.compile(r"\(([^)]+)\)")


def parse_traceroute_output(output: str) -> list[dict[str, Any]]:
    """Parse traceroute output into a list of per-hop dicts.

    Each hop dict carries ``hop`` (1-based number), ``host`` (name or IP,
    ``None`` when the hop did not respond), ``address`` (IP in parentheses
    when present) and ``rtt_ms`` (first round-trip time, or ``None``).
    """
    hops: list[dict[str, Any]] = []
    for line in output.splitlines():
        match = _HOP_LINE_RE.match(line)
        if not match:
            continue
        hop_number = int(match.group(1))
        rest = match.group(2).strip()
        rtts = [float(value) for value in _RTT_RE.findall(rest)]
        tokens = rest.split()
        hop_host: str | None = None
        if tokens and tokens[0] != "*":
            hop_host = tokens[0]
        paren = _PAREN_ADDR_RE.search(rest)
        hops.append(
            {
                "hop": hop_number,
                "host": hop_host,
                "address": paren.group(1) if paren else hop_host,
                "rtt_ms": rtts[0] if rtts else None,
            }
        )
    return hops


async def traceroute_host(host: str, max_hops: int = 15) -> dict[str, Any]:
    """Trace the network path to a host using the system traceroute binary."""
    try:
        host = validate_host(host)
        max_hops = clamp_int(max_hops, 1, 30)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    trace_bin = _find_binary("traceroute")
    if trace_bin is not None:
        args = [trace_bin, "-m", str(max_hops), "-q", "1", "-w", "2", host]
    else:
        tracert_bin = _find_binary("tracert")
        if tracert_bin is None:
            return {
                "ok": False,
                "host": host,
                "error": "neither traceroute nor tracert was found on this system",
            }
        args = [tracert_bin, "-h", str(max_hops), "-w", "2000", host]

    timeout_s = max_hops * 4 + 15
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        return {"ok": False, "host": host, "error": f"failed to run traceroute: {exc}"}

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        return {"ok": False, "host": host, "error": f"traceroute timed out after {timeout_s}s"}

    output = stdout.decode(errors="replace")
    hops = parse_traceroute_output(output)
    if not hops:
        message = (stderr.decode(errors="replace").strip() or output.strip() or "no output")
        return {
            "ok": False,
            "host": host,
            "error": f"traceroute produced no hops (exit code {proc.returncode}): {message[:300]}",
        }
    return {
        "ok": True,
        "host": host,
        "max_hops": max_hops,
        "hop_count": len(hops),
        "hops": hops,
    }


# ---------------------------------------------------------------------------
# fleet sweep
# ---------------------------------------------------------------------------

SWEEP_CHECKS = ("ping", "port", "http")


async def fleet_sweep(
    hosts: list[str],
    check: str = "ping",
    port: int | None = None,
) -> dict[str, Any]:
    """Run one check (ping | port | http) across a list of hosts concurrently."""
    if not isinstance(hosts, (list, tuple)):
        return {"ok": False, "error": f"hosts must be a list of strings, got {type(hosts).__name__}"}
    if len(hosts) == 0:
        return {"ok": False, "error": "hosts list is empty"}
    if len(hosts) > MAX_SWEEP_HOSTS:
        return {
            "ok": False,
            "error": f"fleet_sweep is capped at {MAX_SWEEP_HOSTS} hosts per call, got {len(hosts)}",
        }
    if not isinstance(check, str) or check.strip().lower() not in SWEEP_CHECKS:
        return {"ok": False, "error": f"check must be one of {', '.join(SWEEP_CHECKS)}, got {check!r}"}
    check = check.strip().lower()

    if check == "port":
        if port is None:
            return {"ok": False, "error": "port is required when check='port'"}
        try:
            port = validate_port(port)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    semaphore = asyncio.Semaphore(SWEEP_CONCURRENCY)

    async def run_one(target: object) -> dict[str, Any]:
        async with semaphore:
            up = False
            latency_ms: float | None = None
            if check == "ping":
                detail = await ping_host(target, count=SWEEP_PING_COUNT)  # type: ignore[arg-type]
                up = bool(detail.get("ok")) and detail.get("packets_received", 0) > 0
                rtt = detail.get("rtt_ms")
                if up and isinstance(rtt, dict):
                    latency_ms = rtt.get("avg")
            elif check == "port":
                detail = await tcp_port_check(target, port)  # type: ignore[arg-type]
                up = detail.get("state") == "open"
                if up:
                    latency_ms = detail.get("latency_ms")
            else:  # http
                if isinstance(target, str) and target.strip().lower().startswith(("http://", "https://")):
                    url = target.strip()
                else:
                    try:
                        url = f"https://{validate_host(target)}"
                    except ValueError as exc:
                        return {"host": target, "up": False, "latency_ms": None, "detail": {"ok": False, "error": str(exc)}}
                detail = await http_health(url)
                up = bool(detail.get("ok"))
                if up:
                    latency_ms = detail.get("latency_ms")
            return {"host": target, "up": up, "latency_ms": latency_ms, "detail": detail}

    results = list(await asyncio.gather(*(run_one(target) for target in hosts)))

    up_count = sum(1 for entry in results if entry["up"])
    with_latency = [entry for entry in results if entry["up"] and entry["latency_ms"] is not None]
    worst = max(with_latency, key=lambda entry: entry["latency_ms"], default=None)

    summary: dict[str, Any] = {
        "up": up_count,
        "down": len(results) - up_count,
        "total": len(results),
        "worst_latency_host": worst["host"] if worst else None,
    }
    response: dict[str, Any] = {
        "ok": True,
        "check": check,
        "results": results,
        "summary": summary,
    }
    if check == "port":
        response["port"] = port
    return response
