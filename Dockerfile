FROM python:3.12-slim

LABEL org.opencontainers.image.title="ctfpy" \
      org.opencontainers.image.description="Verifiable CTF web automation MCP server for AI agents - 21 tools + skill playbooks, every hit backed by a hard evidence predicate" \
      org.opencontainers.image.source="https://github.com/LJW-123555/ctfpy" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

# zero third-party dependencies - the package is plain Python stdlib
COPY ctfpy/ ./ctfpy/

# stdio MCP server: JSON-RPC 2.0 over stdin/stdout (tools, prompts, resources)
ENTRYPOINT ["python", "-m", "ctfpy.mcp_server"]
