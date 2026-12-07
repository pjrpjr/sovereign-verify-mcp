FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/pjrpjr/sovereign-verify-mcp"
LABEL org.opencontainers.image.description="Zero-dependency pure Python 3 stdlib MCP server exposing 14 deterministic compliance & FinOps verification tools."
LABEL org.opencontainers.image.licenses="MIT"
LABEL io.modelcontextprotocol.server.name="io.github.pjrpjr/sovereign-verify-mcp"

WORKDIR /app
COPY sovereign_verify_mcp.py /app/sovereign_verify_mcp.py

ENTRYPOINT ["python3", "/app/sovereign_verify_mcp.py"]
