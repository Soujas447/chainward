from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import llm, workspaces
from .accounts import Refused
from .cascade import Conflict, NotFound
from .db import CONTROL
from .routes import access, governance, operations, registry


@asynccontextmanager
async def lifespan(_: FastAPI):
    workspaces.prepare(CONTROL)
    llm.watch()
    yield


app = FastAPI(title="CHAINWARD control plane", version="2.0.0", lifespan=lifespan)
for module in (access, registry, operations, governance):
    app.include_router(module.router)


@app.exception_handler(Conflict)
def conflict(_: Request, exc: Conflict):
    return JSONResponse({"detail": str(exc)}, status_code=409)


@app.exception_handler(NotFound)
def missing(_: Request, exc: NotFound):
    return JSONResponse({"detail": str(exc)}, status_code=404)


@app.exception_handler(Refused)
def refused(_: Request, exc: Refused):
    return JSONResponse({"detail": str(exc)}, status_code=exc.status)
