import pytest
from fastapi.testclient import TestClient
from helpers import Agent

from threatmapx.app import create_app
from threatmapx.config import Settings


@pytest.fixture
def app(tmp_path):
    return create_app(Settings(data_dir=tmp_path, password="correct horse", geoip_db=tmp_path / "none", frontend_dir=tmp_path / "none"))


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "correct horse"}).status_code == 200
        yield c


@pytest.fixture
def agent(client):
    return Agent(client)
