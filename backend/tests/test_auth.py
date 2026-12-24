"""The optional login protects the API and the live stream."""

from collections.abc import Iterator
import time

from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

from app.api.auth import COOKIE, MAX_FAILURES, Auth
from app.core.config import get_settings
from app.main import create_app

API = "/api/v1"


@pytest.fixture
def locked(monkeypatch) -> Iterator[TestClient]:
    monkeypatch.setenv("APP_PASSWORD", "correct horse")
    get_settings.cache_clear()
    with TestClient(create_app()) as client:
        yield client
    monkeypatch.undo()
    get_settings.cache_clear()


def test_everything_is_closed_until_login(locked: TestClient) -> None:
    assert locked.get(f"{API}/auth/status").json() == {"required": True, "signed_in": False}
    for method, path in (("GET", "/capture/status"), ("POST", "/capture/demo"), ("GET", "/analytics/hosts"),
                         ("GET", "/system/modules"), ("DELETE", "/sessions/x")):
        assert locked.request(method, API + path).status_code == 401, path
    assert set(locked.get(f"{API}/health").json()) == {"status"}
    with pytest.raises(WebSocketDisconnect), locked.websocket_connect(f"{API}/ws/live"):
        pass

    assert locked.post(f"{API}/auth/login", json={"password": "wrong"}).status_code == 401
    response = locked.post(f"{API}/auth/login", json={"password": "correct horse"})
    assert response.status_code == 204
    assert "httponly" in response.headers["set-cookie"].lower()
    assert "samesite=strict" in response.headers["set-cookie"].lower()
    assert locked.get(f"{API}/capture/status").status_code == 200
    with locked.websocket_connect(f"{API}/ws/live") as ws:
        assert ws.receive_json()["type"] == "snapshot"

    locked.post(f"{API}/auth/logout")
    assert locked.get(f"{API}/capture/status").status_code == 401


def test_password_guessing_is_slowed_down(locked: TestClient) -> None:
    codes = [locked.post(f"{API}/auth/login", json={"password": str(i)}).status_code for i in range(MAX_FAILURES + 1)]
    assert codes == [401] * MAX_FAILURES + [429]
    assert locked.post(f"{API}/auth/login", json={"password": "correct horse"}).status_code == 429


def test_forged_and_expired_sessions_are_refused(locked: TestClient) -> None:
    auth = Auth("secret")
    good = auth.create_token()
    assert auth.is_valid(good)
    later = str(int(good.split(".")[0]) + 999)
    old = auth.create_token(now=time.time() - auth.max_age - 1)
    for bad in (None, "", ".", "x.y", "é.é", f"{later}.{good.split('.')[1]}", old, Auth("secret").create_token()):
        assert not auth.is_valid(bad), bad
    locked.cookies.set(COOKIE, good)  # signed by another key
    assert locked.get(f"{API}/capture/status").status_code == 401


def test_no_password_means_no_login() -> None:
    with TestClient(create_app()) as client:
        assert client.get(f"{API}/auth/status").json() == {"required": False, "signed_in": True}
        assert client.get(f"{API}/capture/status").status_code == 200
