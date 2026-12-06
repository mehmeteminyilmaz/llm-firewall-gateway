"""
Faz 11: Dağıtık Sıfır-Disk RedisVault (Atomik GETDEL, Otomatik TTL İmhası ve Çoklu-Worker Rate Limiting) Testleri.
"""
import time

import fakeredis
from fastapi.testclient import TestClient

from app import main as app_main
from app.api import proxy
from app.core.vault import MemoryVault, RedisVault, create_vault_store

client = TestClient(app_main.app)


def test_redis_vault_atomic_getdel_and_zero_leakage():
    fake_client = fakeredis.FakeStrictRedis(decode_responses=True)
    rv = RedisVault(redis_client=fake_client, vault_ttl_sec=60)

    mapping = {"[TC_KIMLIK_1]": "10000000146", "[TR_IBAN_2]": "TR330006100519786457841326"}
    vid = rv.store(mapping)
    assert rv.size() == 1

    # İlk okuma veriyi getirir ve atomik olarak siler (GETDEL)
    popped = rv.retrieve_and_purge(vid)
    assert popped == mapping
    assert rv.size() == 0

    # İkinci okuma None dönmeli (Zero-Leakage)
    assert rv.retrieve_and_purge(vid) is None


def test_redis_vault_auto_expires_via_ttl():
    fake_client = fakeredis.FakeStrictRedis(decode_responses=True)
    rv = RedisVault(redis_client=fake_client, vault_ttl_sec=1)

    vid = rv.store({"[EMAIL_ADDRESS_1]": "gizli@kurum.com"})
    assert rv.size() == 1
    time.sleep(1.15)
    assert rv.retrieve_and_purge(vid) is None
    assert rv.size() == 0


def test_redis_vault_distributed_rate_limit_across_workers():
    """Aynı Redis sunucusunu paylaşan iki ayrı worker örneği ortak hız kotasını uygulamalı."""
    shared_server = fakeredis.FakeServer()
    worker_a = RedisVault(
        redis_client=fakeredis.FakeStrictRedis(server=shared_server, decode_responses=True),
        rate_limit_requests=3,
        rate_limit_window_sec=60,
    )
    worker_b = RedisVault(
        redis_client=fakeredis.FakeStrictRedis(server=shared_server, decode_responses=True),
        rate_limit_requests=3,
        rate_limit_window_sec=60,
    )

    assert worker_a.check_rate_limit("client-x") == (True, 2)
    assert worker_b.check_rate_limit("client-x") == (True, 1)
    assert worker_a.check_rate_limit("client-x") == (True, 0)
    # 4. istek diğer worker'dan gelse bile engellenmeli
    assert worker_b.check_rate_limit("client-x") == (False, 0)

    worker_a.reset_rate_limits()
    assert worker_b.check_rate_limit("client-x") == (True, 2)


def test_end_to_end_proxy_and_streaming_with_redis_vault(monkeypatch):
    fake_client = fakeredis.FakeStrictRedis(decode_responses=True)
    rv = RedisVault(redis_client=fake_client, rate_limit_requests=20, rate_limit_window_sec=60, vault_ttl_sec=60)

    monkeypatch.setattr(proxy, "vault_store", rv)
    monkeypatch.setattr(app_main, "vault_store", rv)

    # 1. /health kasa arka ucunu "redis" olarak raporlamalı
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["vault_backend"] == "redis"

    # 2. Normal /v1/chat/secure isteği Redis üzerinden maskeleyip çözmeli ve kasayı temizlemeli
    r = client.post("/v1/chat/secure", json={"prompt": "Müşteri TC 10000000146 için kayıt aç."})
    assert r.status_code == 200
    assert "10000000146" in r.json()["response"]
    assert rv.size() == 0

    # 3. SSE streaming (/v1/chat/completions stream=True) Redis üzerinden çalışmalı
    with client.stream(
        "POST",
        "/v1/chat/completions",
        json={"stream": True, "messages": [{"role": "user", "content": "E-posta ali@holding.com için özet yaz"}]},
    ) as sr:
        assert sr.status_code == 200
        raw = "".join(sr.iter_text())
    assert "ali@holding.com" in raw
    assert rv.size() == 0


def test_create_vault_store_graceful_fallback_when_redis_unreachable():
    store = create_vault_store("redis://127.0.0.1:63999/0")
    assert isinstance(store, MemoryVault)
    assert store.backend == "memory-fallback"
