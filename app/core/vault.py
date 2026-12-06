import json
import logging
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings

logger = logging.getLogger(__name__)


class MemoryVault:
    """
    Oturum / İstek bazlı güvenli bellek kasası (Vault Cache) ve Rate Limiter.
    1. Zero-Leakage Session Storage: Hassas PII eşleme tablosunu sunucu belleğinde TTL ile tutar
       ve unmasking işlemi sonrası derhal siler.
    2. Sliding-Window Rate Limiting: İstemci / IP bazlı istek sıklığını denetler.
    """

    def __init__(
        self,
        rate_limit_requests: int = 30,
        rate_limit_window_sec: int = 60,
        vault_ttl_sec: int = 120,
        backend: str = "memory",
    ):
        self._storage: Dict[str, Tuple[float, Dict[str, str]]] = {}
        self._rate_buckets: Dict[str, List[float]] = {}
        self.rate_limit_requests = rate_limit_requests
        self.rate_limit_window_sec = rate_limit_window_sec
        self.vault_ttl_sec = vault_ttl_sec
        self.backend = backend

    def _purge_expired(self) -> None:
        now = time.time()
        expired = [k for k, (exp, _) in self._storage.items() if exp <= now]
        for k in expired:
            self._storage.pop(k, None)

    def store(self, mapping: Dict[str, str]) -> str:
        """Eşleme sözlüğünü TTL süresiyle kaydeder ve benzersiz bir vault_id (UUID) döner."""
        if len(self._storage) > 1000:
            self._purge_expired()
        req_id = str(uuid.uuid4())
        self._storage[req_id] = (time.time() + self.vault_ttl_sec, mapping)
        return req_id

    def retrieve_and_purge(self, req_id: str) -> Optional[Dict[str, str]]:
        """Veriyi çeker ve bellekten derhal siler (Zero-Leakage İlkesi)."""
        entry = self._storage.pop(req_id, None)
        if entry is None:
            return None
        expires_at, mapping = entry
        if expires_at <= time.time():
            return None
        return mapping

    def size(self) -> int:
        """Süresi dolmamış mevcut aktif oturum sayısı."""
        self._purge_expired()
        return len(self._storage)

    def check_rate_limit(self, client_id: str = "default") -> Tuple[bool, int]:
        """Sliding-window rate limiter. Dönüş: (is_allowed, remaining_quota)."""
        now = time.time()
        window_start = now - self.rate_limit_window_sec
        timestamps = self._rate_buckets.get(client_id, [])
        valid_timestamps = [ts for ts in timestamps if ts > window_start]

        if len(valid_timestamps) >= self.rate_limit_requests:
            self._rate_buckets[client_id] = valid_timestamps
            return False, 0

        valid_timestamps.append(now)
        self._rate_buckets[client_id] = valid_timestamps
        remaining = max(0, self.rate_limit_requests - len(valid_timestamps))

        if len(self._rate_buckets) > 10_000:
            self._rate_buckets = {
                cid: ts for cid, ts in self._rate_buckets.items() if ts and ts[-1] > window_start
            }
        return True, remaining

    def reset_rate_limits(self) -> None:
        """Test ve sıfırlama amaçlı tüm rate limit sayaçlarını temizler."""
        self._rate_buckets.clear()


class RedisVault:
    """
    Dağıtık, Sıfır-Disk (Zero-Disk Persistence) Redis Kasa ve Çoklu-Worker Rate Limiter.
    - `SETEX` ile her oturuma kesin yaşam süresi (TTL) atar; süreç çökse bile PII bellekte kalmaz.
    - `GETDEL` ile tek atomik ağ adımında okuma + imha gerçekleştirir.
    - Redis Sorted Set (`ZSET`) ile birden çok Uvicorn worker / konteyner arasında ortak hız sınırı uygular.
    """

    def __init__(
        self,
        redis_client: Any,
        rate_limit_requests: int = 30,
        rate_limit_window_sec: int = 60,
        vault_ttl_sec: int = 120,
        prefix: str = "guardrail",
    ):
        self.client = redis_client
        self.rate_limit_requests = rate_limit_requests
        self.rate_limit_window_sec = rate_limit_window_sec
        self.vault_ttl_sec = vault_ttl_sec
        self.prefix = prefix
        self.backend = "redis"

    def _vault_key(self, req_id: str) -> str:
        return f"{self.prefix}:vault:{req_id}"

    def _rl_key(self, client_id: str) -> str:
        return f"{self.prefix}:rl:{client_id}"

    def store(self, mapping: Dict[str, str]) -> str:
        req_id = str(uuid.uuid4())
        payload = json.dumps(mapping, ensure_ascii=False)
        self.client.setex(self._vault_key(req_id), self.vault_ttl_sec, payload)
        return req_id

    def retrieve_and_purge(self, req_id: str) -> Optional[Dict[str, str]]:
        key = self._vault_key(req_id)
        try:
            raw = self.client.getdel(key)
        except Exception:
            pipe = self.client.pipeline(transaction=True)
            pipe.get(key)
            pipe.delete(key)
            raw, _ = pipe.execute()
        if not raw:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return json.loads(raw)

    def size(self) -> int:
        return sum(1 for _ in self.client.scan_iter(match=f"{self.prefix}:vault:*"))

    def check_rate_limit(self, client_id: str = "default") -> Tuple[bool, int]:
        now = time.time()
        window_start = now - self.rate_limit_window_sec
        key = self._rl_key(client_id)

        pipe = self.client.pipeline(transaction=True)
        pipe.zremrangebyscore(key, "-inf", window_start)
        pipe.zcard(key)
        _, current_count = pipe.execute()

        if int(current_count) >= self.rate_limit_requests:
            return False, 0

        member = f"{now:.6f}:{uuid.uuid4().hex[:6]}"
        pipe2 = self.client.pipeline(transaction=True)
        pipe2.zadd(key, {member: now})
        pipe2.expire(key, self.rate_limit_window_sec + 5)
        pipe2.execute()

        remaining = max(0, self.rate_limit_requests - int(current_count) - 1)
        return True, remaining

    def reset_rate_limits(self) -> None:
        keys = list(self.client.scan_iter(match=f"{self.prefix}:rl:*"))
        if keys:
            self.client.delete(*keys)


def create_vault_store(redis_url: Optional[str] = None):
    url = (redis_url if redis_url is not None else settings.REDIS_URL).strip()
    if url:
        try:
            import redis  # type: ignore

            client = redis.Redis.from_url(
                url,
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
            client.ping()
            return RedisVault(
                redis_client=client,
                rate_limit_requests=settings.RATE_LIMIT_REQUESTS,
                rate_limit_window_sec=settings.RATE_LIMIT_WINDOW_SEC,
                vault_ttl_sec=settings.VAULT_TTL_SEC,
            )
        except Exception as exc:
            logger.warning("Redis connection failed (%s); falling back to MemoryVault.", exc)
            return MemoryVault(
                rate_limit_requests=settings.RATE_LIMIT_REQUESTS,
                rate_limit_window_sec=settings.RATE_LIMIT_WINDOW_SEC,
                vault_ttl_sec=settings.VAULT_TTL_SEC,
                backend="memory-fallback",
            )

    return MemoryVault(
        rate_limit_requests=settings.RATE_LIMIT_REQUESTS,
        rate_limit_window_sec=settings.RATE_LIMIT_WINDOW_SEC,
        vault_ttl_sec=settings.VAULT_TTL_SEC,
        backend="memory",
    )


vault_store = create_vault_store()
