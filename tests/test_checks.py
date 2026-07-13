"""Tests for the check implementations. Only ever touches localhost —
no external network dependence."""

import socket

import pytest

from fleetcheck_mcp import checks


@pytest.fixture
def listening_port():
    """Open a real listening TCP socket on 127.0.0.1 and yield its port."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]
    yield port
    server.close()


@pytest.fixture
def closed_port():
    """Find a port that is (almost certainly) not listening."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


class TestTcpPortCheck:
    async def test_open_port(self, listening_port):
        result = await checks.tcp_port_check("127.0.0.1", listening_port)
        assert result["ok"] is True
        assert result["state"] == "open"
        assert result["host"] == "127.0.0.1"
        assert result["port"] == listening_port
        assert isinstance(result["latency_ms"], float)
        assert result["latency_ms"] >= 0

    async def test_closed_port(self, closed_port):
        result = await checks.tcp_port_check("127.0.0.1", closed_port)
        assert result["ok"] is True
        assert result["state"] == "closed"

    async def test_rejects_port_range_string(self):
        result = await checks.tcp_port_check("127.0.0.1", "80-443")
        assert result["ok"] is False
        assert "error" in result

    async def test_rejects_port_list(self):
        result = await checks.tcp_port_check("127.0.0.1", [80, 443])
        assert result["ok"] is False

    async def test_rejects_out_of_range_port(self):
        result = await checks.tcp_port_check("127.0.0.1", 0)
        assert result["ok"] is False
        result = await checks.tcp_port_check("127.0.0.1", 70000)
        assert result["ok"] is False

    async def test_rejects_bad_host(self):
        result = await checks.tcp_port_check("127.0.0.1; whoami", 80)
        assert result["ok"] is False
        assert "invalid host" in result["error"]


class TestPingHost:
    async def test_ping_localhost(self):
        result = await checks.ping_host("127.0.0.1", count=1)
        assert result["ok"] is True
        assert result["reachable"] is True
        assert result["packets_sent"] == 1
        assert result["packets_received"] >= 1
        assert result["rtt_ms"] is not None
        assert result["rtt_ms"]["avg"] >= 0

    async def test_count_is_clamped_low(self):
        result = await checks.ping_host("127.0.0.1", count=0)
        assert result["ok"] is True
        assert result["count"] == 1  # clamped up from 0
        assert result["packets_sent"] == 1

    async def test_rejects_shell_metacharacters(self):
        result = await checks.ping_host("127.0.0.1; rm -rf /")
        assert result["ok"] is False
        assert "invalid host" in result["error"]

    async def test_rejects_flag_like_host(self):
        result = await checks.ping_host("-c9999")
        assert result["ok"] is False


class TestFleetSweep:
    async def test_port_sweep_localhost(self, listening_port):
        result = await checks.fleet_sweep(["127.0.0.1"], check="port", port=listening_port)
        assert result["ok"] is True
        assert result["check"] == "port"
        assert result["summary"] == {
            "up": 1,
            "down": 0,
            "total": 1,
            "worst_latency_host": "127.0.0.1",
        }
        entry = result["results"][0]
        assert entry["host"] == "127.0.0.1"
        assert entry["up"] is True
        assert entry["detail"]["state"] == "open"

    async def test_port_sweep_down_host(self, closed_port):
        result = await checks.fleet_sweep(["127.0.0.1"], check="port", port=closed_port)
        assert result["ok"] is True
        assert result["summary"]["up"] == 0
        assert result["summary"]["down"] == 1
        assert result["summary"]["worst_latency_host"] is None

    async def test_ping_sweep_localhost(self):
        result = await checks.fleet_sweep(["127.0.0.1"], check="ping")
        assert result["ok"] is True
        assert result["check"] == "ping"
        assert result["summary"]["total"] == 1
        assert result["summary"]["up"] == 1
        assert result["results"][0]["host"] == "127.0.0.1"
        assert result["results"][0]["latency_ms"] is not None

    async def test_rejects_more_than_50_hosts(self):
        result = await checks.fleet_sweep([f"10.0.0.{i}" for i in range(51)])
        assert result["ok"] is False
        assert "capped at 50" in result["error"]

    async def test_accepts_exactly_50_hosts_validation(self, listening_port):
        # 50 identical localhost entries — exercises the cap boundary and the
        # semaphore-limited concurrency without leaving the machine.
        result = await checks.fleet_sweep(
            ["127.0.0.1"] * 50, check="port", port=listening_port
        )
        assert result["ok"] is True
        assert result["summary"]["total"] == 50

    async def test_port_check_requires_port(self):
        result = await checks.fleet_sweep(["127.0.0.1"], check="port")
        assert result["ok"] is False
        assert "port is required" in result["error"]

    async def test_rejects_unknown_check(self):
        result = await checks.fleet_sweep(["127.0.0.1"], check="nmap")
        assert result["ok"] is False

    async def test_rejects_empty_and_non_list(self):
        assert (await checks.fleet_sweep([]))["ok"] is False
        assert (await checks.fleet_sweep("127.0.0.1"))["ok"] is False

    async def test_invalid_host_counts_as_down(self, listening_port):
        result = await checks.fleet_sweep(
            ["127.0.0.1", "bad host; id"], check="port", port=listening_port
        )
        assert result["ok"] is True
        assert result["summary"]["total"] == 2
        assert result["summary"]["up"] == 1
        assert result["summary"]["down"] == 1


class TestInputRailsWithoutNetwork:
    """Validation failures short-circuit before any network activity."""

    async def test_http_health_rejects_non_http_scheme(self):
        result = await checks.http_health("ftp://example.com")
        assert result["ok"] is False
        assert "scheme" in result["error"]

    async def test_http_health_rejects_garbage(self):
        result = await checks.http_health("not a url")
        assert result["ok"] is False

    async def test_dns_lookup_rejects_unknown_record_type(self):
        result = await checks.dns_lookup("example.com", "ANY")
        assert result["ok"] is False
        assert "record_type" in result["error"]

    async def test_dns_lookup_rejects_bad_name(self):
        result = await checks.dns_lookup("example.com; id")
        assert result["ok"] is False

    async def test_tls_cert_check_rejects_bad_host(self):
        result = await checks.tls_cert_check("example.com|cat")
        assert result["ok"] is False

    async def test_tls_cert_check_rejects_bad_port(self):
        result = await checks.tls_cert_check("example.com", "443-8443")
        assert result["ok"] is False

    async def test_traceroute_rejects_bad_host(self):
        result = await checks.traceroute_host("$(reboot)")
        assert result["ok"] is False
