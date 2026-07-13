"""Unit tests for fleetcheck_mcp.validators."""

import pytest

from fleetcheck_mcp.validators import (
    clamp_float,
    clamp_int,
    validate_host,
    validate_port,
    validate_record_type,
    validate_url,
)


class TestValidateHost:
    @pytest.mark.parametrize(
        "host",
        [
            "example.com",
            "store-042.example.com",
            "internal_svc.corp.local",
            "10.0.0.1",
            "192.168.1.254",
            "::1",
            "2001:db8::8a2e:370:7334",
            "localhost",
            "a",
        ],
    )
    def test_accepts_valid_hosts(self, host):
        assert validate_host(host) == host

    def test_strips_whitespace(self):
        assert validate_host("  example.com  ") == "example.com"

    @pytest.mark.parametrize(
        "host",
        [
            "example.com; rm -rf /",
            "example.com && whoami",
            "$(curl evil)",
            "`id`",
            "host|cat",
            "host name",
            "host\nname",
            "host>out",
            "host<in",
            "'quoted'",
            '"quoted"',
        ],
    )
    def test_rejects_shell_metacharacters(self, host):
        with pytest.raises(ValueError):
            validate_host(host)

    def test_rejects_flag_injection(self):
        # A leading dash could be parsed as a flag by ping/traceroute.
        with pytest.raises(ValueError):
            validate_host("-c5")

    def test_rejects_empty(self):
        with pytest.raises(ValueError):
            validate_host("")
        with pytest.raises(ValueError):
            validate_host("   ")

    def test_rejects_overlong(self):
        with pytest.raises(ValueError):
            validate_host("a" * 254)

    def test_rejects_non_string(self):
        with pytest.raises(ValueError):
            validate_host(123)
        with pytest.raises(ValueError):
            validate_host(["example.com"])


class TestValidatePort:
    @pytest.mark.parametrize("port", [1, 22, 443, 65535])
    def test_accepts_valid_ports(self, port):
        assert validate_port(port) == port

    def test_accepts_integral_float(self):
        # JSON numbers may arrive as floats.
        assert validate_port(443.0) == 443

    @pytest.mark.parametrize("port", [0, -1, 65536, 999999])
    def test_rejects_out_of_range(self, port):
        with pytest.raises(ValueError):
            validate_port(port)

    @pytest.mark.parametrize("port", ["80-443", "1-65535", [80, 443], (22,), "443", None, True, 8.5])
    def test_rejects_ranges_lists_and_non_ints(self, port):
        # Single port only — this is a diagnostics tool, not a scanner.
        with pytest.raises(ValueError):
            validate_port(port)


class TestValidateUrl:
    @pytest.mark.parametrize(
        "url",
        ["http://example.com", "https://example.com/health?x=1", "https://10.0.0.1:8443/"],
    )
    def test_accepts_http_https(self, url):
        assert validate_url(url) == url

    @pytest.mark.parametrize(
        "url",
        ["ftp://example.com", "file:///etc/passwd", "gopher://x", "example.com", "https://", ""],
    )
    def test_rejects_other_schemes_and_garbage(self, url):
        with pytest.raises(ValueError):
            validate_url(url)


class TestValidateRecordType:
    @pytest.mark.parametrize("rtype", ["A", "AAAA", "CNAME", "MX", "TXT", "NS"])
    def test_accepts_supported_types(self, rtype):
        assert validate_record_type(rtype) == rtype

    def test_normalizes_case(self):
        assert validate_record_type("mx") == "MX"

    @pytest.mark.parametrize("rtype", ["PTR", "SOA", "ANY", "", 5])
    def test_rejects_unsupported_types(self, rtype):
        with pytest.raises(ValueError):
            validate_record_type(rtype)


class TestClamp:
    def test_clamp_int_within_bounds(self):
        assert clamp_int(4, 1, 10) == 4

    def test_clamp_int_clamps_low_and_high(self):
        assert clamp_int(0, 1, 10) == 1
        assert clamp_int(-5, 1, 10) == 1
        assert clamp_int(100, 1, 10) == 10

    def test_clamp_int_coerces_numeric_strings_and_floats(self):
        assert clamp_int("7", 1, 10) == 7
        assert clamp_int(3.9, 1, 10) == 3

    def test_clamp_int_rejects_non_numeric(self):
        with pytest.raises(ValueError):
            clamp_int("many", 1, 10)
        with pytest.raises(ValueError):
            clamp_int(None, 1, 10)
        with pytest.raises(ValueError):
            clamp_int(True, 1, 10)

    def test_clamp_float(self):
        assert clamp_float(5.0, 1.0, 30.0) == 5.0
        assert clamp_float(0.1, 1.0, 30.0) == 1.0
        assert clamp_float(99, 1.0, 30.0) == 30.0
        with pytest.raises(ValueError):
            clamp_float("soon", 1.0, 30.0)
