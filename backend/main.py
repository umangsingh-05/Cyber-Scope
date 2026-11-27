"""CyberScope API. Run from this folder: python -m uvicorn main:app"""
import logging
import time
from collections import defaultdict, deque
from threading import Lock
from typing import List, Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from starlette.exceptions import HTTPException

from chatbot import build_report, handle_message
from dns_lookup import InvalidDomainError, lookup_dns, validate_domain
from whois_lookup import lookup_whois

RATE_LIMIT = 30  # requests per client per window
RATE_WINDOW = 60  # seconds
ALLOWED_ORIGINS = ["http://localhost:5500", "http://127.0.0.1:5500"]

app = FastAPI(title="CyberScope API", version="1.0.0")
log = logging.getLogger("cyberscope")


class ChatContext(BaseModel):
    domain: Optional[str] = Field(None, max_length=253)
    pending_intent: Optional[str] = Field(None, pattern="^(dns|ip|mx|ns|txt|whois|security|full)$")
    record_types: List[str] = Field(default_factory=list, max_length=10)

    @field_validator("domain")
    @classmethod
    def check_domain(cls, value):
        return validate_domain(value) if value else None


class ChatRequest(BaseModel):
    message: str = Field(..., max_length=500)
    context: ChatContext = Field(default_factory=ChatContext)

    @field_validator("message")
    @classmethod
    def clean_message(cls, value):
        value = "".join(c if c.isprintable() else " " for c in value).strip()
        if not value:
            raise ValueError("Please type a message.")
        return value


def error(status: int, code: str, message: str, headers=None) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status, headers=headers)


# In-memory sliding window (single process; use a shared store if you scale out).
_hits = defaultdict(deque)
_hits_lock = Lock()


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    path = request.url.path
    if request.method != "OPTIONS" and path.startswith("/api/") and path != "/api/health":
        client = request.client.host if request.client else "unknown"
        now = time.monotonic()
        with _hits_lock:
            hits = _hits[client]
            while hits and now - hits[0] >= RATE_WINDOW:
                hits.popleft()
            if len(hits) >= RATE_LIMIT:
                wait = int(RATE_WINDOW - (now - hits[0])) + 1
                return error(429, "rate_limited", f"Too many requests. Try again in {wait} seconds.",
                             {"Retry-After": str(wait)})
            hits.append(now)
    try:
        response = await call_next(request)
    except Exception:  # handled here so the response still receives CORS headers
        log.exception("Unhandled error on %s", path)
        return error(500, "internal_error", "Something went wrong on the server.")
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# Added after the rate limiter so that CORS wraps it, including 429 responses.
app.add_middleware(CORSMiddleware, allow_origins=ALLOWED_ORIGINS,
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


@app.exception_handler(InvalidDomainError)
async def on_invalid_domain(_, exc):
    return error(400, "invalid_domain", str(exc))


@app.exception_handler(RequestValidationError)
async def on_validation_error(_, exc):
    first = exc.errors()[0]
    message = first["msg"].removeprefix("Value error, ")
    if first["type"] == "string_too_long":
        message = "Input is too long (messages are limited to 500 characters)."
    return error(422, "invalid_request", message)


@app.exception_handler(HTTPException)
async def on_http_error(_, exc):
    return error(exc.status_code, "http_error", str(exc.detail))


# Plain "def" endpoints run in a thread pool, so slow lookups don't block the server.
@app.get("/api/health")
def health():
    return {"status": "ok", "service": "CyberScope", "version": app.version}


@app.post("/api/chat")
def chat(body: ChatRequest):
    return handle_message(body.message, body.context.model_dump())


@app.get("/api/dns/{domain}")
def dns_endpoint(domain: str):
    return lookup_dns(domain)


@app.get("/api/whois/{domain}")
def whois_endpoint(domain: str):
    return lookup_whois(domain)


@app.get("/api/domain/{domain}")
def domain_endpoint(domain: str):
    return build_report(validate_domain(domain), "full")
