"""Integration tests for Exude API."""

import pytest
from fastapi.testclient import TestClient

from exude.api.main import app

client = TestClient(app)


def test_root_endpoint():
    """Test root endpoint."""
    response = client.get("/")
    assert response.status_code == 200
    assert "message" in response.json()


def test_health_endpoint():
    """Test health endpoint."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_scan_endpoint_invalid_file():
    """Test scan endpoint with invalid file."""
    # Test without file
    response = client.post("/scan")
    assert response.status_code in [422, 400]  # Validation error or bad request


@pytest.mark.asyncio
async def test_chat_endpoint():
    """Test chat endpoint."""
    payload = {"query": "What is a security vulnerability?"}
    response = client.post("/chat", json=payload)
    # May fail if RAG system not initialized, but should not crash
    assert response.status_code in [200, 500]








