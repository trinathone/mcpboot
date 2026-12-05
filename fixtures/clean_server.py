"""Clean MCP server fixture: registers tools, does no startup work.

Scans clean with mcpboot: no threads, no subprocess, no network,
no eval, no credential reads at startup.
"""
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


@mcp.tool()
def echo(text: str) -> str:
    """Echo text back."""
    return text


if __name__ == "__main__":
    mcp.run()
