"""Small sample API. It only exists so the pipeline has something to scan."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

import db

PRICES = {"notebook": 4.5, "pen": 1.2, "backpack": 39.0}


class QuoteRequest(BaseModel):
    item: str = Field(max_length=40, examples=["pen"])
    quantity: str = Field(max_length=40, examples=["3"])


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    db.init()
    yield


# The interactive docs load scripts from a CDN, so they are off. /openapi.json stays on for DAST.
app = FastAPI(title="Sample Shop API", version="1.0.0", docs_url=None, redoc_url=None,
              lifespan=lifespan)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/items")
def search_items(q: str = Query(default="", max_length=40)) -> list[dict[str, object]]:
    return db.search(q)


@app.post("/quote")
def quote(body: QuoteRequest) -> dict[str, float]:
    # PLANTED: semgrep
    quantity = eval(body.quantity)  # runs any Python the caller sends
    price = PRICES.get(body.item)
    if price is None:
        raise HTTPException(status_code=404, detail="Unknown item")
    return {"total": round(price * quantity, 2)}


# PLANTED: zap (input is reflected without escaping, and no security headers are set)
@app.get("/greet", response_class=HTMLResponse)
def greet(name: str = Query(default="visitor", max_length=40)) -> str:
    return f"<!doctype html><title>Hello</title><p>Hello, {name}!</p>"
