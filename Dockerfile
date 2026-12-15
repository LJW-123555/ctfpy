FROM python:3.12-slim

LABEL org.opencontainers.image.title="veriweb" \
      org.opencontainers.image.description="Verifiable CTF web automation MCP server for AI agents - 20 tools + 10 skill playbooks, every hit backed by a hard evidence predicate" \
      org.opencontainers.image.source="https://github.com/LJW-123555/veriweb" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

# zero third-party dependencies - the package is plain Python stdlib
COPY veriweb/ ./veriweb/

# stdio MCP server: JSON-RPC 2.0 over stdin/stdout (tools, prompts, resources)
ENTRYPOINT ["python", "-m", "veriweb.mcp_server"]
