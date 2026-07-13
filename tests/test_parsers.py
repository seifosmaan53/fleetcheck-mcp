"""Unit tests for the ping and traceroute output parsers (canned outputs,
no network required)."""

import pytest

from fleetcheck_mcp.checks import parse_ping_output, parse_traceroute_output

MACOS_PING_OUTPUT = """\
PING 8.8.8.8 (8.8.8.8): 56 data bytes
64 bytes from 8.8.8.8: icmp_seq=0 ttl=117 time=14.532 ms
64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.101 ms
64 bytes from 8.8.8.8: icmp_seq=2 ttl=117 time=15.031 ms
64 bytes from 8.8.8.8: icmp_seq=3 ttl=117 time=14.466 ms

--- 8.8.8.8 ping statistics ---
4 packets transmitted, 4 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 14.101/14.532/15.031/0.330 ms
"""

LINUX_PING_OUTPUT = """\
PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.
64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.5 ms
64 bytes from 8.8.8.8: icmp_seq=2 ttl=117 time=14.1 ms
64 bytes from 8.8.8.8: icmp_seq=3 ttl=117 time=15.0 ms
64 bytes from 8.8.8.8: icmp_seq=4 ttl=117 time=14.4 ms

--- 8.8.8.8 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3004ms
rtt min/avg/max/mdev = 14.101/14.532/15.031/0.330 ms
"""

LINUX_PING_TOTAL_LOSS = """\
PING 10.99.99.99 (10.99.99.99) 56(84) bytes of data.

--- 10.99.99.99 ping statistics ---
4 packets transmitted, 0 received, 100% packet loss, time 3061ms
"""

MACOS_PING_PARTIAL_LOSS = """\
PING 10.1.42.1 (10.1.42.1): 56 data bytes
64 bytes from 10.1.42.1: icmp_seq=0 ttl=64 time=2.113 ms
Request timeout for icmp_seq 1
64 bytes from 10.1.42.1: icmp_seq=2 ttl=64 time=1.902 ms
64 bytes from 10.1.42.1: icmp_seq=3 ttl=64 time=2.441 ms

--- 10.1.42.1 ping statistics ---
4 packets transmitted, 3 packets received, 25.0% packet loss
round-trip min/avg/max/stddev = 1.902/2.152/2.441/0.222 ms
"""

LINUX_PING_WITH_ERRORS = """\
PING 10.99.99.99 (10.99.99.99) 56(84) bytes of data.
From 10.0.0.1 icmp_seq=1 Destination Host Unreachable

--- 10.99.99.99 ping statistics ---
4 packets transmitted, 0 received, +4 errors, 100% packet loss, time 3082ms
"""

TRACEROUTE_OUTPUT = """\
traceroute to example.com (93.184.216.34), 15 hops max, 40 byte packets
 1  gateway (192.168.1.1)  1.234 ms
 2  *
 3  10.10.0.1 (10.10.0.1)  8.421 ms
 4  93.184.216.34 (93.184.216.34)  22.005 ms
"""


class TestParsePingOutput:
    def test_macos_format(self):
        stats = parse_ping_output(MACOS_PING_OUTPUT)
        assert stats["packets_sent"] == 4
        assert stats["packets_received"] == 4
        assert stats["packet_loss_percent"] == 0.0
        assert stats["rtt_ms"] == {"min": 14.101, "avg": 14.532, "max": 15.031}

    def test_linux_format(self):
        stats = parse_ping_output(LINUX_PING_OUTPUT)
        assert stats["packets_sent"] == 4
        assert stats["packets_received"] == 4
        assert stats["packet_loss_percent"] == 0.0
        assert stats["rtt_ms"] == {"min": 14.101, "avg": 14.532, "max": 15.031}

    def test_linux_total_loss_has_no_rtt(self):
        stats = parse_ping_output(LINUX_PING_TOTAL_LOSS)
        assert stats["packets_sent"] == 4
        assert stats["packets_received"] == 0
        assert stats["packet_loss_percent"] == 100.0
        assert stats["rtt_ms"] is None

    def test_macos_partial_loss(self):
        stats = parse_ping_output(MACOS_PING_PARTIAL_LOSS)
        assert stats["packets_sent"] == 4
        assert stats["packets_received"] == 3
        assert stats["packet_loss_percent"] == 25.0
        assert stats["rtt_ms"]["avg"] == 2.152

    def test_linux_with_errors_segment(self):
        # "+4 errors," sits between the received count and the loss percent.
        stats = parse_ping_output(LINUX_PING_WITH_ERRORS)
        assert stats["packets_sent"] == 4
        assert stats["packets_received"] == 0
        assert stats["packet_loss_percent"] == 100.0

    def test_unparseable_output_raises(self):
        with pytest.raises(ValueError):
            parse_ping_output("ping: cannot resolve nosuchhost: Unknown host")


class TestParseTracerouteOutput:
    def test_parses_hops(self):
        hops = parse_traceroute_output(TRACEROUTE_OUTPUT)
        assert len(hops) == 4
        assert hops[0] == {
            "hop": 1,
            "host": "gateway",
            "address": "192.168.1.1",
            "rtt_ms": 1.234,
        }

    def test_silent_hop_is_null(self):
        hops = parse_traceroute_output(TRACEROUTE_OUTPUT)
        assert hops[1]["hop"] == 2
        assert hops[1]["host"] is None
        assert hops[1]["rtt_ms"] is None

    def test_header_line_is_ignored(self):
        hops = parse_traceroute_output(TRACEROUTE_OUTPUT)
        assert all(hop["hop"] in (1, 2, 3, 4) for hop in hops)

    def test_empty_output_yields_no_hops(self):
        assert parse_traceroute_output("") == []
