"""Web de administración: ficheros estáticos y API propia bajo /api (no es parte de la API de Vault)."""

import base64
import json
from datetime import date
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse

from . import governance
from .generate import GenerateError, PRESETS as GENERATOR_PRESETS, generate
from .core import PRESETS as POLICY_PRESETS, Vault, VaultError, allowed, clean_tags
from .connect import client_file, connect, forget
from .envfile import is_file, make_file_value, parse_env
from .personal import Personal

WEB = Path(__file__).resolve().parent / "web"
FILES = {"": "index.html", "app.js": "app.js", "style.css": "style.css"}
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def access(apps: list[dict], path: str, tags=()) -> list[dict]:
    result = []
    for app in apps:
        read = allowed(app["rules"], f"secret/data/{path}", "read", tags)
        write = allowed(app["rules"], f"secret/data/{path}", "update", tags)
        if read or write:
            result.append({"name": app["name"], "read": read, "write": write})
    return result


def info_of(custom: dict | None) -> dict:
    custom = custom or {}
    return {"description": custom.get("description", ""), "expires": custom.get("expires", ""),
            "rotate_days": custom.get("rotate_days", ""), "tags": custom.get("tags") or []}


def action(vault: Vault, db, method: str, route: str, query: dict, body: dict) -> tuple[dict, str | None]:
    """Devuelve (respuesta, ruta que se anota en la auditoría o None si no se anota)."""
    path = str(body.get("path") or query.get("path") or "")
    if (method, route) == ("GET", "secrets"):
        apps = vault.apps(db)
        rows = db.execute(
            "SELECT s.path, s.updated_time, s.current_version, s.custom_metadata, v.deletion_time, v.destroyed "
            "FROM secrets s LEFT JOIN versions v ON v.path=s.path AND v.version=s.current_version "
            "ORDER BY s.path").fetchall()
        return {"secrets": [{"path": r["path"], "updated": r["updated_time"], "version": r["current_version"],
                             "deleted": bool(r["deletion_time"] or r["destroyed"]),
                             "apps": [a["name"] for a in access(apps, r["path"], (json.loads(r["custom_metadata"] or "null") or {}).get("tags") or [])],
                             **info_of(json.loads(r["custom_metadata"] or "null"))} for r in rows],
                "tags": vault.all_tags(db)}, None
    if (method, route) == ("GET", "secret"):
        meta = vault.metadata(db, path)
        if not meta:
            raise VaultError("no existe", 404)
        found = vault.read(db, path)
        data = found[0] if found and found[0] is not None else {}
        fields = [{"name": k, "file": data[k]["$file"] if is_file(data[k]) else None} for k in sorted(data)]
        return {"path": path, "metadata": meta, "fields": fields, "access": access(vault.apps(db), path, vault.tags(db, path)),
                **info_of(meta["custom_metadata"])}, None
    if (method, route) == ("POST", "secret/reveal"):
        found = vault.read(db, path, int(body.get("version") or 0))
        if not found or found[0] is None:
            raise VaultError("esa versión no existe o está borrada", 404)
        return {"data": found[0]}, path
    if (method, route) == ("PUT", "secret"):
        data = body.get("data")
        for value in (data or {}).values():
            if is_file(value):
                make_file_value(str(value["$file"]), base64.b64decode(str(value["content"]), validate=True))
        cas = body.get("cas")
        version = vault.write(db, path, data, None if cas is None else int(cas))["version"]
        if {"description", "expires", "rotate_days", "tags"} & set(body):
            expires = str(body.get("expires") or "")
            if expires:
                date.fromisoformat(expires)
            rotate = body.get("rotate_days")
            rotate = "" if rotate in (None, "") else int(rotate)
            if rotate != "" and not 0 <= rotate <= 3650:
                raise VaultError("la rotación debe estar entre 0 y 3650 días")
            custom = (vault.metadata(db, path)["custom_metadata"] or {})
            custom.update({"description": str(body.get("description") or ""), "expires": expires,
                           "rotate_days": rotate})
            if "tags" in body:
                custom["tags"] = clean_tags(body["tags"])
            vault.set_metadata(db, path, {"custom_metadata": custom})
        return {"version": version, "access": access(vault.apps(db), path, vault.tags(db, path))}, path
    if (method, route) == ("POST", "secret/rename"):
        return {"path": vault.rename(db, path, str(body.get("to", "")))}, f"{path} -> {body.get('to')}"
    if (method, route) == ("POST", "secret/restore"):
        found = vault.read(db, path, int(body.get("version") or 0))
        if not found or found[0] is None:
            raise VaultError("esa versión no existe o está borrada", 404)
        return {"version": vault.write(db, path, found[0])["version"]}, path
    if (method, route) == ("POST", "secret/delete"):
        vault.set_deleted(db, path, None, True)
        return {}, path
    if (method, route) == ("POST", "secret/undelete"):
        vault.set_deleted(db, path, None, False)
        return {}, path
    if (method, route) == ("POST", "secret/purge"):
        vault.remove(db, path)
        return {}, path
    if (method, route) == ("POST", "parse-env"):
        return {"data": parse_env(str(body.get("text", "")))}, None
    if (method, route) == ("GET", "apps"):
        apps = vault.apps(db)
        for app in apps:
            last = db.execute("SELECT MAX(time) AS t FROM audit WHERE actor IN (?, ?) AND status=200",
                              (app["name"], f"app:{app['name']}")).fetchone()
            app["last_used"] = last["t"]
            app["connected"] = client_file(vault, app["name"]).exists()
        return {"apps": apps}, None
    if route.startswith("apps") and method == "POST":
        name = str(body.get("name", ""))
        if route == "apps":
            read, write = list(body.get("read") or []), list(body.get("write") or [])
            role_id, secret_id = vault.create_app(db, name, read, write)
            return {"name": name, "role_id": role_id, "secret_id": secret_id}, name
        if route == "apps/rotate":
            role_id, secret_id = vault.rotate_app(db, name)
            return {"name": name, "role_id": role_id, "secret_id": secret_id}, name
        if route == "apps/remove":
            vault.remove_app(db, name)
            forget(vault, name)
            return {}, name
        if route == "apps/connect":
            return {"file": str(connect(vault, db, name))}, name
        if route == "apps/links":
            vault.set_links(db, name, list(body.get("links") or []))
            if "policies" in body:
                vault.set_app_policies(db, name, [str(p) for p in body["policies"]])
            return {}, name
    if (method, route) == ("GET", "policies"):
        return {"policies": vault.policies(db), "tags": vault.all_tags(db), "presets": POLICY_PRESETS}, None
    if (method, route) == ("POST", "policies"):
        vault.save_policy(db, str(body.get("name", "")), str(body.get("description") or ""), body.get("rules"))
        return {}, str(body.get("name"))
    if (method, route) == ("POST", "policies/remove"):
        vault.remove_policy(db, str(body.get("name", "")))
        return {}, str(body.get("name"))
    if (method, route) == ("GET", "dashboard"):
        return governance.dashboard(vault, db), None
    if (method, route) == ("GET", "governance"):
        return governance.report(vault, db), None
    if (method, route) == ("PUT", "governance"):
        return {"policy": governance.set_policy(db, body)}, "policy"
    if (method, route) == ("POST", "generate"):
        try:
            return generate({**GENERATOR_PRESETS.get(str(body.get("preset")), {}), **body}), "generate"
        except GenerateError as error:
            raise VaultError(str(error))
    if (method, route) == ("GET", "audit"):
        entries = vault.audit_entries(db, 5000 if path else 200)
        if path:
            entries = [e for e in entries if e["path"].endswith(path)][-50:]
        return {"entries": [{k: v for k, v in e.items() if k != "mac"} for e in reversed(entries)],
                "broken": vault.audit_verify(db)}, None
    raise VaultError("ruta desconocida", 404)


def personal_action(vault: Vault, personal: Personal, session: str, method: str, route: str, query: dict,
                    body: dict) -> dict:
    """Sección Personal. En la auditoría solo van identificadores, nunca nombres ni contenido."""
    def log(target: str = "") -> None:
        with vault.tx() as db:
            vault.audit(db, "web", f"web {route}", target)

    if (method, route) == ("GET", "personal"):
        return personal.status(session)
    if (method, route) in (("POST", "personal/setup"), ("POST", "personal/unlock"), ("POST", "personal/recover")):
        password = str(body.get("password", ""))
        if route == "personal/setup":
            result = personal.setup(session, password)
        elif route == "personal/unlock":
            result = personal.unlock(session, password)
        else:
            result = personal.recover(session, str(body.get("code", "")), password)
        log()
        return result
    if (method, route) == ("POST", "personal/lock"):
        personal.lock(session)
        return {}
    entry_id = str(body.get("id") or query.get("id") or "")
    with vault.tx() as db:
        if (method, route) == ("GET", "personal/entries"):
            return {"entries": personal.entries(db, session)}
        if (method, route) == ("POST", "personal/reveal"):
            result = personal.entry(db, session, entry_id)
        elif (method, route) == ("PUT", "personal/entry"):
            entry_id = personal.save(db, session, entry_id, body)
            result = {"id": entry_id}
        elif (method, route) == ("POST", "personal/delete"):
            personal.delete(db, session, entry_id)
            result = {}
        else:
            raise VaultError("ruta desconocida", 404)
        vault.audit(db, "web", f"web {route}", entry_id)
    return result


def external(vault: Vault) -> tuple[dict, str]:
    """La copia abre su propia conexión: va fuera de la transacción."""
    name = vault.backup().name
    return {"file": name}, name


def handle(vault: Vault, personal: Personal, method: str, route: str, query: dict, raw: bytes,
           token: str) -> tuple[int, dict]:
    if not vault.initialized or not vault.unseal():
        return 503, {"error": "el vault está sin inicializar o sellado"}
    label = f"web {route}"
    try:
        body = json.loads(raw) if raw.strip() else {}
        if not isinstance(body, dict):
            raise VaultError("petición no válida")
        if (method, route) == ("GET", "session"):
            with vault.tx() as db:
                return 200, {"password_set": vault.ui_has_password(db)}
        if (method, route) == ("POST", "session"):
            if "password" in body:
                session = vault.ui_password_login(str(body["password"]))
                with vault.tx() as db:
                    vault.audit(db, "web", "web login", "")
            else:
                with vault.tx() as db:
                    session = vault.ui_login(db, str(body.get("code", "")))
                    vault.audit(db, "web", "web login", "")
            return 200, {"token": session}
        with vault.tx() as db:
            vault.ui_check(db, token)
            if (method, route) == ("POST", "logout"):
                vault.ui_logout(db, token)
                personal.lock(vault._hash(token))
                return 200, {}
            if route.split("/")[0] != "personal" and (method, route) != ("POST", "backup"):
                result, audited = action(vault, db, method, route, query, body)
                if audited is not None:
                    vault.audit(db, "web", label, audited)
                return 200, result
        if route.split("/")[0] == "personal":
            return 200, personal_action(vault, personal, vault._hash(token), method, route, query, body)
        result, audited = external(vault)
        with vault.tx() as db:
            vault.audit(db, "web", label, audited)
        return 200, result
    except VaultError as error:
        status, message = error.status, str(error)
    except (ValueError, TypeError, AttributeError):
        status, message = 400, "petición no válida"
    with vault.tx() as db:
        vault.audit(db, "web", label, "", status)
    return status, {"error": message}


def mount(app: FastAPI, vault: Vault, read_body) -> None:
    personal = Personal(vault)

    @app.api_route("/api/{route:path}", methods=["GET", "POST", "PUT"])
    async def api(route: str, request: Request):
        raw = await read_body(request)
        if raw is None:
            return JSONResponse({"error": "petición demasiado grande"}, 413)
        # Sin cookies: el navegador las compartiría con las otras apps de 127.0.0.1.
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        status, result = await run_in_threadpool(
            handle, vault, personal, request.method, route, dict(request.query_params), raw, token)
        return JSONResponse(result, status, headers=HEADERS)

    @app.get("/{name:path}")
    def static(name: str):
        if name not in FILES:
            return JSONResponse({"error": "no existe"}, 404)
        return FileResponse(WEB / FILES[name], headers=HEADERS)
