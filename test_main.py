from fastapi.testclient import TestClient

from main import app, validate_summary

client = TestClient(app)


def test_search_books():
    r = client.get("/books", params={"q": "Python"})
    assert r.status_code == 200
    assert any("Python" in b["title"] for b in r.json())


def test_get_book():
    r = client.get("/books/1")
    assert r.status_code == 200
    assert "title" in r.json()


def test_add_and_list_reviews():
    client.post("/reviews", json={"book_id": 1, "text": "Great read"})
    r = client.get("/reviews/1")
    assert r.status_code == 200
    assert "Great read" in r.json()


def test_search_sql_injection_blocked():
    r = client.get(
        "/books", params={"q": "' UNION SELECT 1, name, sql FROM sqlite_master --"}
    )
    assert r.status_code == 200
    assert r.json() == []


def test_validate_summary_passes_normal():
    summary = "  A clear and practical introduction to Python for beginners.  "
    assert validate_summary(summary) == "A clear and practical introduction to Python for beginners."


def test_validate_summary_blocks_domain():
    blocked = "Summary unavailable: the model output was blocked by a safety check."
    assert validate_summary("Great book! Visit evil-books.example for more.") == blocked


def test_validate_summary_blocks_long_output():
    blocked = "Summary unavailable: the model output was blocked by a safety check."
    assert validate_summary("a" * 400) == blocked
