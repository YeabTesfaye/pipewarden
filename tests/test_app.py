"""Behaviour of the sample app. These tests also pass on the demo branch, which has the same
features with planted security problems. Finding those is the job of the scanners.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import HTTPException

import db
import main


@pytest.fixture(autouse=True)
def database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "shop.db"))
    db.init()


def test_health() -> None:
    assert main.health() == {"status": "ok"}


@pytest.mark.parametrize(("term", "names"), [
    ("pen", ["pen"]),
    ("", ["notebook", "pen", "backpack"]),
    ("nothing", []),
])
def test_search(term: str, names: list[str]) -> None:
    assert [item["name"] for item in main.search_items(term)] == names


def test_quote() -> None:
    body = main.QuoteRequest.model_validate({"item": "pen", "quantity": "3"})
    assert main.quote(body) == {"total": 3.6}


def test_quote_for_an_unknown_item() -> None:
    body = main.QuoteRequest.model_validate({"item": "car", "quantity": "1"})
    with pytest.raises(HTTPException) as error:
        main.quote(body)
    assert error.value.status_code == 404


def test_greet() -> None:
    assert "Hello, Sam!" in main.greet("Sam")
