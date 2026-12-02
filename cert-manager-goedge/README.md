# cert-manager-goedge

Lightweight, stateless FastAPI bridge connecting **Luna DevOps** (`tlsMode = "external"`) to **GoEdge CDN** for custom-domain binding, existing-certificate coverage checks (including wildcard certs), HTTP-01 ACME issuance, and live status observation.

## Quick Start

```bash
cp .env.example .env
# Edit .env with your GoEdge AccessKey, Server ID, and shared LUNA_SIGNING_SECRET
uv sync
uv run uvicorn cert_manager_goedge.main:app --host 0.0.0.0 --port 8095
```

## Endpoints

- `GET /healthz` — liveness probe
- `POST /v1/events/domain-tls` — signed Luna DevOps event webhook (`domain.tls.requested` / `domain.tls.removed`)
- `GET /v1/certificates/status?domains=a.example.com,b.example.com` — signed live certificate status lookup (`Cache-Control: no-store`)
