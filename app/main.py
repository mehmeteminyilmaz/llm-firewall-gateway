import time
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse
import uvicorn

from app.core.vault import vault_store
from app.core.db import init_db, get_telemetry_summary
from app.api.proxy import router as proxy_router, llm_service, get_security_policy
from app.core.config import settings


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Uygulama başlarken SQLite veritabanını ve audit_logs tablosunu hazırla
    init_db()
    yield


app = FastAPI(
    title="Enterprise LLM Guardrail & Gateway",
    description="OpenAI SDK uyumlu, rate-limited, maliyet & PII analitik destekli kurumsal LLM güvenlik ağ geçidi",
    version=settings.VERSION,
    lifespan=lifespan,
)


# UTF-8 Charset Middleware (Türkçe karakterlerin ve JSON çıktılarının bozulmaması için)
@app.middleware("http")
async def add_utf8_charset(request, call_next):
    response = await call_next(request)
    content_type = response.headers.get("content-type", "")
    if "application/json" in content_type and "charset" not in content_type:
        response.headers["content-type"] = "application/json; charset=utf-8"
    return response


# Proxy Router dahil et
app.include_router(proxy_router)


@app.get("/")
async def root():
    return {
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "status": "online",
        "endpoints": {
            "secure_chat": "/v1/chat/secure",
            "openai_compatible": "/v1/chat/completions",
            "health": "/health",
            "metrics": "/metrics",
            "docs": "/docs",
        },
    }


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "version": settings.VERSION,
        "llm_mode": llm_service.mode,
        "vault_backend": getattr(vault_store, "backend", "memory"),
        "auth_enabled": bool(settings.GATEWAY_API_KEYS),
        "active_vault_sessions": vault_store.size(),
        "rate_limit_window_sec": vault_store.rate_limit_window_sec,
        "rate_limit_max_requests": vault_store.rate_limit_requests,
        "timestamp": time.time(),
    }


@app.get("/metrics", response_class=PlainTextResponse, tags=["Observability"])
async def prometheus_metrics():
    """Prometheus / Grafana uyumlu sıfır-içerikli güvenlik ve performans telemetri uç noktası."""
    summary = await run_in_threadpool(get_telemetry_summary)
    policy = get_security_policy()
    backend = getattr(vault_store, "backend", "memory")

    lines = [
        "# HELP llm_gateway_info Static build and runtime configuration metadata.",
        "# TYPE llm_gateway_info gauge",
        f'llm_gateway_info{{version="{settings.VERSION}",llm_mode="{llm_service.mode}",vault_backend="{backend}"}} 1',
        "# HELP llm_gateway_requests_total Total processed requests partitioned by guardrail outcome.",
        "# TYPE llm_gateway_requests_total counter",
    ]
    by_status = summary["by_status"]
    for st_name in ("SUCCESS", "BLOCKED", "RESPONSE_BLOCKED", "UPSTREAM_ERROR", "CLIENT_ABORTED"):
        lines.append(f'llm_gateway_requests_total{{status="{st_name}"}} {by_status.get(st_name, 0)}')
    for st_name, count in sorted(by_status.items()):
        if st_name not in ("SUCCESS", "BLOCKED", "RESPONSE_BLOCKED", "UPSTREAM_ERROR", "CLIENT_ABORTED"):
            lines.append(f'llm_gateway_requests_total{{status="{st_name}"}} {count}')

    lines.extend([
        "# HELP llm_gateway_pii_entities_masked_total Total inbound PII entities masked by entity type.",
        "# TYPE llm_gateway_pii_entities_masked_total counter",
    ])
    for etype, count in sorted(summary["pii_by_type"].items()):
        lines.append(f'llm_gateway_pii_entities_masked_total{{entity_type="{etype}"}} {count}')

    lines.extend([
        "# HELP llm_gateway_tokens_processed_total Cumulative LLM tokens processed on successful completions.",
        "# TYPE llm_gateway_tokens_processed_total counter",
        f'llm_gateway_tokens_processed_total {summary["total_tokens"]}',
        "# HELP llm_gateway_estimated_cost_usd_total Cumulative estimated upstream LLM cost in USD.",
        "# TYPE llm_gateway_estimated_cost_usd_total counter",
        f'llm_gateway_estimated_cost_usd_total {summary["total_cost_usd"]}',
        "# HELP llm_gateway_overhead_latency_avg_ms Mean gateway security overhead in milliseconds.",
        "# TYPE llm_gateway_overhead_latency_avg_ms gauge",
        f'llm_gateway_overhead_latency_avg_ms {summary["avg_gateway_latency_ms"]}',
        "# HELP llm_gateway_overhead_latency_max_ms Max observed gateway security overhead in milliseconds.",
        "# TYPE llm_gateway_overhead_latency_max_ms gauge",
        f'llm_gateway_overhead_latency_max_ms {summary["max_gateway_latency_ms"]}',
        "# HELP llm_gateway_active_vault_sessions Current ephemeral PII sessions in vault (0 at rest).",
        "# TYPE llm_gateway_active_vault_sessions gauge",
        f"llm_gateway_active_vault_sessions {vault_store.size()}",
        "# HELP llm_gateway_policy_threshold Current active inbound threat blocking threshold.",
        "# TYPE llm_gateway_policy_threshold gauge",
        f'llm_gateway_policy_threshold {policy["injection_threshold"]}',
        "# HELP llm_gateway_semantic_guard_enabled Whether L3 neural semantic guard is active (1/0).",
        "# TYPE llm_gateway_semantic_guard_enabled gauge",
        f'llm_gateway_semantic_guard_enabled {1 if policy["enable_semantic_guard"] else 0}',
        "# HELP llm_gateway_response_guard_enabled Whether L4 outbound response guard is active (1/0).",
        "# TYPE llm_gateway_response_guard_enabled gauge",
        f'llm_gateway_response_guard_enabled {1 if policy["enable_response_guard"] else 0}',
    ])
    return PlainTextResponse(
        content="\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


if __name__ == "__main__":
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
