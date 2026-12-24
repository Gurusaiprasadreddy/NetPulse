"""Tests for FastAPI health check and configuration."""

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_health_endpoint_returns_honest_status() -> None:
    """Verify /api/v1/health responds with an honest status."""
    app = create_app()
    with TestClient(app) as client:
        response = client.get("/api/v1/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "NetPulse"
    assert payload["status"] in {"ok", "degraded"}
    assert "database" in payload
    assert payload["database"]["status"] in {"not_configured", "unreachable", "connected"}
    assert payload["features"]["monitoring"] == "stopped"
    assert payload["features"]["health_monitor"] == "disabled"
    assert payload["retention_policy"]["metrics_1s_days"] >= 1


def test_settings_do_not_build_url_without_credentials() -> None:
    """Ensure Settings does not assume hardcoded database credentials."""
    settings = Settings(
        _env_file=None,
        postgres_user="",
        postgres_password="",
        database_url=None,
    )
    assert settings.effective_database_url is None
