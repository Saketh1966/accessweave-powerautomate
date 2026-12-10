"""Configuration for AccessWeave."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment settings for AccessWeave IAM & Power Automate runner."""

    model_config = SettingsConfigDict(env_prefix="ACCESSWEAVE_", env_file=".env", extra="ignore")

    db_path: str = "data/accessweave.db"
    api_key: str = "dev-accessweave-key-change-me"
    host: str = "127.0.0.1"
    port: int = 8000
    max_graph_retries: int = 3
    retry_backoff_seconds: float = 0.01


def get_settings() -> Settings:
    """Return configured Settings instance."""
    return Settings()
