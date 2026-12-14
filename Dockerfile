FROM python:3.12-slim

LABEL org.opencontainers.image.title="ctfpy" \
      org.opencontainers.image.description="Verifiable CTF web automation CLI and MCP server - every hit backed by a hard evidence predicate" \
      org.opencontainers.image.source="https://github.com/LJW-123555/ctfpy" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

# zero third-party dependencies - nothing to pip install
COPY ctf.py mcp.py patterns.json ./
COPY ctfpy/ ./ctfpy/

# stdio MCP server: speaks JSON-RPC on stdin/stdout
ENTRYPOINT ["python", "mcp.py"]
