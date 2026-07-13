"""Tests for the MCP server wiring."""

from fleetcheck_mcp.server import mcp

EXPECTED_TOOLS = {
    "ping_host",
    "dns_lookup",
    "http_health",
    "tcp_port_check",
    "tls_cert_check",
    "traceroute_host",
    "fleet_sweep",
}


async def test_all_seven_tools_registered():
    tools = await mcp.list_tools()
    assert {tool.name for tool in tools} == EXPECTED_TOOLS


async def test_every_tool_has_a_description():
    tools = await mcp.list_tools()
    for tool in tools:
        assert tool.description, f"{tool.name} is missing a description"
        assert "Returns" in tool.description, f"{tool.name} docstring should document its return shape"


async def test_server_name():
    assert mcp.name == "fleetcheck"
