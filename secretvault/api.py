"""API HTTP compatible con un subconjunto de HashiCorp Vault (KV v2, AppRole, token, sys)."""

import json
import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response

from . import __version__, ui
from .core import TOKEN_TTL, Vault, VaultError, allowed
from .envfile import collect_entries

MAX_BODY = 4 * 1024 * 1024
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "LIST"]
log = logging.getLogger("secretvault")


def envelope(data=None, auth=None, status: int = 200) -> JSONResponse:
    body = {"request_id": str(uuid.uuid4()), "lease_id": "", "renewable": False, "lease_duration": 0,
            "data": data, "wrap_info": None, "warnings": None, "auth": auth}
    return JSONResponse(body, status, headers={"Cache-Control": "no-store"})


def errors(status: int, *messages: str) -> JSONResponse:
    return JSONResponse({"errors": list(messages)}, status)


def empty() -> Response:
    return Response(status_code=204)


def auth_block(token: str, info: dict) -> dict:
    return {"client_token": token, "accessor": info["accessor"], "policies": [info["app"]],
            "token_policies": [info["app"]], "metadata": {"role_name": info["app"]},
            "lease_duration": info["ttl"], "renewable": True, "token_type": "service"}


def merge_patch(target, patch):
    if not isinstance(patch, dict):
        return patch
    result = dict(target) if isinstance(target, dict) else {}
    for key, value in patch.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = merge_patch(result.get(key), value)
    return result


def system(vault: Vault, method: str, path: str, query) -> Response | None:
    if method != "GET" or path not in ("sys/health", "sys/seal-status", "sys/init"):
        return None
    initialized = vault.initialized
    if path == "sys/init":
        return JSONResponse({"initialized": initialized})
    sealed = not (initialized and vault.unseal())
    if path == "sys/seal-status":
        return JSONResponse({"type": "shamir", "initialized": initialized, "sealed": sealed,
                             "t": 1, "n": 1, "progress": 0, "version": __version__})
    if not initialized:
        status = int(query.get("uninitcode", 501))
    elif sealed:
        status = int(query.get("sealedcode", 503))
    else:
        status = 200
    return JSONResponse({"initialized": initialized, "sealed": sealed, "standby": False,
                         "version": __version__}, status)


class Call:
    """Una petición autenticada contra el vault, dentro de una transacción."""

    def __init__(self, vault, db, method, path, query, body, token):
        self.vault, self.db, self.method, self.path = vault, db, method, path
        self.query, self.body, self.token = query, body, token
        self.actor = "anonymous"

    def run(self) -> Response:
        if self.path == "auth/approle/login" and self.method in ("POST", "PUT"):
            token, info = self.vault.login(
                self.db, str(self.body.get("role_id", "")), str(self.body.get("secret_id", "")))
            self.actor = info["app"]
            return envelope(auth=auth_block(token, info))
        info = self.vault.token_info(self.db, self.token)
        self.actor = info["app"]
        if self.path.startswith("auth/token/"):
            return self.token_route(info)
        if self.path == "app/self/secrets" and self.method == "GET":
            # Propio de secret_vault (no existe en HashiCorp Vault): lo que la app tiene asociado.
            entries = collect_entries(self.vault, self.db, [], info["app"], info["app"], operation="load", environment=False)
            return envelope({"app": info["app"], "secrets": entries})
        parts = self.path.split("/", 2)
        if parts[0] == "secret" and len(parts) > 1:
            return self.kv(info["rules"], parts[1], parts[2] if len(parts) > 2 else "")
        raise VaultError("unsupported path", 404)

    def token_route(self, info: dict) -> Response:
        action = self.path.removeprefix("auth/token/")
        if action == "lookup-self" and self.method == "GET":
            return envelope({"accessor": info["accessor"], "display_name": f"approle-{info['app']}",
                             "policies": [info["app"]], "ttl": info["ttl"], "renewable": True,
                             "creation_time": int(info["created"]), "type": "service"})
        if action == "renew-self" and self.method in ("POST", "PUT"):
            increment = str(self.body.get("increment") or TOKEN_TTL).removesuffix("s")
            return envelope(auth=auth_block(self.token, self.vault.renew(self.db, self.token, int(increment))))
        if action == "revoke-self" and self.method in ("POST", "PUT"):
            self.vault.revoke(self.db, self.token)
            return empty()
        raise VaultError("unsupported path", 404)

    def require(self, rules, path: str, *capabilities: str) -> None:
        parts = path.split("/", 2)
        tags = self.vault.tags(self.db, parts[2]) if len(parts) == 3 and not path.endswith("/") else []
        if not any(allowed(rules, path, c, tags) for c in capabilities):
            raise VaultError("permission denied", 403)

    def kv(self, rules, kind: str, name: str) -> Response:
        vault, db, method = self.vault, self.db, self.method
        listing = method == "LIST" or (method == "GET" and self.query.get("list") == "true")
        target = f"secret/{kind}/{name}"

        if kind == "metadata" and listing:
            prefix = target.rstrip("/") + "/"
            if allowed(rules, prefix, "list"):
                keys = vault.list_keys(db, name)
            else:  # solo hay permisos por etiqueta: se listan los secretos que puede leer
                readable = {r["tag"] for r in rules if "tag" in r and "read" in r["capabilities"]}
                if not readable:
                    raise VaultError("permission denied", 403)
                keys = vault.list_keys(db, name, readable)
            return envelope({"keys": keys}) if keys else errors(404)

        if kind == "data":
            if method == "GET":
                self.require(rules, target, "read")
                found = vault.read(db, name, int(self.query.get("version", 0)))
                if not found:
                    return errors(404)
                data, info = found
                return envelope({"data": data, "metadata": info}, status=200 if data is not None else 404)
            if method in ("POST", "PUT"):
                self.require(rules, target, "update" if vault.metadata(db, name) else "create")
                if "data" not in self.body:
                    raise VaultError("no data provided")
                return envelope(vault.write(db, name, self.body["data"], self.cas()))
            if method == "PATCH":
                self.require(rules, target, "patch")
                found = vault.read(db, name)
                if not found or found[0] is None:
                    return errors(404)
                merged = merge_patch(found[0], self.body.get("data", {}))
                return envelope(vault.write(db, name, merged, self.cas()))
            if method == "DELETE":
                self.require(rules, target, "delete")
                vault.set_deleted(db, name, None, True)
                return empty()

        if kind in ("delete", "undelete", "destroy") and method in ("POST", "PUT"):
            self.require(rules, target, "update")
            versions = [int(v) for v in self.body.get("versions") or []]
            if not versions:
                raise VaultError("no version number provided")
            if kind == "destroy":
                vault.destroy(db, name, versions)
            else:
                vault.set_deleted(db, name, versions, kind == "delete")
            return empty()

        if kind == "metadata":
            if method == "GET":
                self.require(rules, target, "read")
                meta = vault.metadata(db, name)
                return envelope(meta) if meta else errors(404)
            if method in ("POST", "PUT"):
                self.require(rules, target, "update")
                vault.set_metadata(db, name, self.body)
                return empty()
            if method == "DELETE":
                self.require(rules, target, "delete")
                vault.remove(db, name)
                return empty()

        raise VaultError("unsupported operation", 405)

    def cas(self) -> int | None:
        value = (self.body.get("options") or {}).get("cas")
        return None if value is None else int(value)


def handle(vault: Vault, method: str, path: str, query, raw: bytes, token: str) -> Response:
    response = system(vault, method, path, query)
    if response is not None:
        return response
    if not vault.initialized or not vault.unseal():
        return errors(503, "Vault is sealed")
    call = None
    operation = "list" if query.get("list") == "true" else method.lower()
    try:
        body = json.loads(raw) if raw.strip() else {}
        if not isinstance(body, dict):
            raise VaultError("request body must be a JSON object")
        # La operación y su apunte de auditoría se guardan juntos: sin registro no hay respuesta.
        with vault.tx() as db:
            call = Call(vault, db, method, path, query, body, token)
            response = call.run()
            vault.audit(db, call.actor, operation, path, response.status_code)
        return response
    except VaultError as error:
        status, message = error.status, str(error)
    except (ValueError, TypeError, AttributeError):
        status, message = 400, "invalid request"
    with vault.tx() as db:
        vault.audit(db, call.actor if call else "anonymous", operation, path, status)
    return errors(status, message)


async def read_body(request: Request) -> bytes | None:
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY:
            return None
    return raw


def create_app(vault: Vault | None = None) -> FastAPI:
    vault = vault or Vault()
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def only_local(request: Request, call_next):
        # Evita que una web ajena llegue aquí mediante DNS rebinding.
        host = request.headers.get("host", "")
        name = host if host.endswith("]") else host.rsplit(":", 1)[0]
        if name not in LOCAL_HOSTS:
            return errors(403, "forbidden host")
        return await call_next(request)

    @app.api_route("/v1/{path:path}", methods=METHODS)
    async def v1(path: str, request: Request):
        raw = await read_body(request)
        if raw is None:
            return errors(413, "request body too large")
        token = request.headers.get("x-vault-token", "")
        if not token:
            token = request.headers.get("authorization", "").removeprefix("Bearer ")
        try:
            return await run_in_threadpool(
                handle, vault, request.method, path, dict(request.query_params), raw, token)
        except Exception:
            log.exception("error interno en %s %s", request.method, path)
            return errors(500, "internal error")

    ui.mount(app, vault, read_body)
    return app
