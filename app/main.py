"""Small sample API. It only exists so the pipeline has something to scan."""

from __future__ import annotations

import html
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

import db

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}

PRICES = {"notebook": 4.5, "pen": 1.2, "backpack": 39.0}


class QuoteRequest(BaseModel):
    item: str = Field(max_length=40, examples=["pen"])
    quantity: int = Field(ge=1, le=1000, examples=[3])


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    db.init()
    yield


# The interactive docs load scripts from a CDN, so they are off. /openapi.json stays on for DAST.
app = FastAPI(title="Sample Shop API", version="1.0.0", docs_url=None, redoc_url=None,
              lifespan=lifespan)


@app.middleware("http")
async def security_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/items")
def search_items(q: str = Query(default="", max_length=40)) -> list[dict[str, object]]:
    return db.search(q)


@app.post("/quote")
def quote(body: QuoteRequest) -> dict[str, float]:
    price = PRICES.get(body.item)
    if price is None:
        raise HTTPException(status_code=404, detail="Unknown item")
    return {"total": round(price * body.quantity, 2)}


@app.get("/greet", response_class=HTMLResponse)
def greet(name: str = Query(default="visitor", max_length=40)) -> str:
    return f"<!doctype html><title>Hello</title><p>Hello, {html.escape(name)}!</p>"
