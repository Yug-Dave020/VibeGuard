"""Environment-backed configuration for the VibeGuard API and worker."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_TLS_SSLMODES = frozenset({"require", "verify-ca", "verify-full"})


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "VibeGuard API"
    app_version: str = "0.1.0"
    app_env: str = "development"
    log_level: str = "info"

    database_url: str = "postgresql+asyncpg://vibeguard:vibeguard_dev_password@localhost:5432/vibeguard"
    redis_url: str = "redis://localhost:6379/0"
    cors_origins: str = "http://localhost:3000"

    rate_limit_repo_scans_per_hour: int = 5
    rate_limit_url_scans_per_hour: int = 15
    trust_proxy_headers: bool = False
    internal_api_secret: str = ""
    scan_cache_ttl_seconds: int = 3600
    scan_ttl_seconds: int = 3600
    worker_repo_job_timeout_seconds: int = 180
    worker_url_job_timeout_seconds: int = 120
    worker_max_jobs: int = 2

    llm_provider: str = "openai"
    llm_model: str = ""
    llm_base_url: str = ""
    llm_api_key: str = ""

    @field_validator("database_url")
    @classmethod
    def _normalize_database_url(cls, value: str) -> str:
        cleaned = value.strip()
        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        if scheme in {"postgres", "postgresql"}:
            scheme = "postgresql+asyncpg"
        elif scheme != "postgresql+asyncpg":
            raise ValueError("DATABASE_URL must use postgres://, postgresql://, or postgresql+asyncpg://")

        # asyncpg expects `ssl=require` rather than libpq's `sslmode` / `channel_binding` params.
        params: list[tuple[str, str]] = []
        has_ssl = False
        needs_ssl = False
        for key, val in parse_qsl(parsed.query, keep_blank_values=True):
            lower_key = key.lower()
            if lower_key == "ssl":
                has_ssl = True
                params.append((key, val))
            elif lower_key == "sslmode":
                if val.lower() in _TLS_SSLMODES:
                    needs_ssl = True
            elif lower_key == "channel_binding":
                continue
            else:
                params.append((key, val))

        if needs_ssl and not has_ssl:
            params.append(("ssl", "require"))

        return urlunsplit((scheme, parsed.netloc, parsed.path, urlencode(params), parsed.fragment))

    @field_validator("redis_url")
    @classmethod
    def _validate_redis_url(cls, value: str) -> str:
        cleaned = value.strip()
        scheme = urlsplit(cleaned).scheme.lower()
        if scheme not in {"redis", "rediss"}:
            raise ValueError("REDIS_URL must use redis:// or rediss://")
        return cleaned

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


settings = Settings()
