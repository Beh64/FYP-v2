"""spg-api: the public API (checkout, merchant API, portals) in one FastAPI app."""
import os, time
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from spgcommon import logscrub
from . import audit, config, deps
from .db import Base, SessionLocal, engine
from . import models  # noqa: F401  (register tables)
from .routers import auth, backoffice, checkout, customer, merchant, merchant_api, public
from .seed import seed

Base.metadata.create_all(engine)
audit.install_append_only(engine)
logscrub.install()
with SessionLocal() as _db:
    seed(_db)

app = FastAPI(title="spg-api", docs_url="/api/docs", openapi_url="/api/openapi.json")
SAFE = {"GET", "HEAD", "OPTIONS"}
NO_CSRF = ("/api/bank/callback", "/v1/")  # these carry their own signatures instead of cookies


@app.middleware("http")
async def guard(request: Request, call_next):
    """CSRF: browser calls that change data must carry a custom header, which other sites cannot add. Also timing and security headers."""
    if request.method not in SAFE and request.url.path.startswith("/api/") and not request.url.path.startswith(NO_CSRF) \
            and request.headers.get("x-requested-with") != "spg-web":
        return JSONResponse({"detail": "Missing X-Requested-With header."}, status_code=403)
    t = time.perf_counter()
    resp = await call_next(request)
    if request.url.path.startswith(("/api/", "/v1/")):
        deps.LATENCY.append(time.perf_counter() - t)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = f"default-src 'self'; frame-src {config.VAULT_PUBLIC_URL}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
    return resp


for r in (auth.router, checkout.router, customer.router, merchant.router, backoffice.router, public.router, merchant_api.router):
    app.include_router(r)

DIST = os.path.abspath(os.getenv("WEB_DIST", os.path.join(os.path.dirname(__file__), "..", "..", "web", "dist")))
if os.path.isdir(DIST):
    app.mount("/assets", StaticFiles(directory=os.path.join(DIST, "assets")), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        f = os.path.abspath(os.path.join(DIST, path))
        inside = os.path.commonpath([DIST, f]) == DIST
        return FileResponse(f if path and inside and os.path.isfile(f) else os.path.join(DIST, "index.html"))
