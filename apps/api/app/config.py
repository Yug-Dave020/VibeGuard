"""Environment-backed configuration for the VibeGuard API and worker."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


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
    scan_cache_ttl_seconds: int = 3600
    scan_ttl_seconds: int = 3600
    worker_repo_job_timeout_seconds: int = 180
    worker_url_job_timeout_seconds: int = 120

    llm_provider: str = "openai"
    llm_model: str = ""
    llm_base_url: str = ""
    llm_api_key: str = ""

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


settings = Settings()
