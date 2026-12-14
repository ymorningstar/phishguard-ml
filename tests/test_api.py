import pytest
from fastapi.testclient import TestClient

from phishguard.api import create_app


@pytest.fixture(scope="module")
def client(bundle, tmp_path_factory):
    app = create_app(bundle=bundle, model_path=tmp_path_factory.mktemp("api") / "m.joblib")
    return TestClient(app)


def test_healthz(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["trained_rows"] > 0
    assert body["metrics"]["f1"] > 0.9


def test_single_url(client):
    response = client.post("/v1/check", json={"url": "https://paypa1.com/login"})
    assert response.status_code == 200
    verdict = response.json()["results"][0]
    assert verdict["decision"] == "block"
    assert verdict["reasons"]


def test_batch_urls(client):
    response = client.post("/v1/check", json={"urls": [
        "https://аpple.com/verify",
        "https://support.apple.com/account/security",
    ]})
    assert response.status_code == 200
    decisions = [row["decision"] for row in response.json()["results"]]
    assert decisions == ["block", "allow"]


def test_requires_exactly_one_field(client):
    assert client.post("/v1/check", json={}).status_code == 422
    assert client.post("/v1/check", json={"url": "https://a.com", "urls": ["https://b.com"]}).status_code == 422


def test_empty_url_is_rejected(client):
    assert client.post("/v1/check", json={"url": "   "}).status_code == 400
    assert client.post("/v1/check", json={"urls": []}).status_code == 422


def test_non_http_scheme_is_rejected(client):
    right = client.post("/v1/check", json={"url": "javascript:alert(1)"})
    assert right.status_code == 400
    assert "http(s)" in right.json()["detail"]


def test_batch_limit(client):
    urls = [f"https://example{i}.com" for i in range(101)]
    assert client.post("/v1/check", json={"urls": urls}).status_code == 422
