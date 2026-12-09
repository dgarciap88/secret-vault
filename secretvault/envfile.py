"""Importar ficheros .env y arrancar programas con sus secretos (variables y archivos temporales)."""

import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .core import Vault, VaultError

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
MAX_FILE = 1024 * 1024
SYNC_SECONDS = 2


def parse_env(text: str) -> dict[str, str]:
    """CLAVE=valor por línea, con comillas opcionales y 'export'. Sin sustitución de variables."""
    values = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, equals, value = line.removeprefix("export ").partition("=")
        name, value = name.strip(), value.strip()
        if not equals or not _NAME.match(name):
            # No se muestra la línea: podría ser parte de un secreto de varias líneas.
            raise VaultError(f"línea {number}: no tiene la forma CLAVE=valor")
        if value[:1] in ("'", '"'):
            if len(value) < 2 or value[-1] != value[0]:
                raise VaultError(f"línea {number}: comillas sin cerrar")
            value = value[1:-1]
        values[name] = value
    return values


def import_env(vault: Vault, file: Path, path: str, actor: str, force: bool = False) -> list[str]:
    data = parse_env(Path(file).read_text(encoding="utf-8-sig"))
    if not data:
        raise VaultError("el fichero no tiene ninguna variable")
    with vault.tx() as db:
        if vault.metadata(db, path) and not force:
            raise VaultError(f"'{path}' ya existe; usa --force para guardar una versión nueva")
        vault.write(db, path, data)
        vault.audit(db, actor, "import-env", path)
    return sorted(data)


# ---------- archivos como valores ----------

def is_file(value) -> bool:
    return isinstance(value, dict) and set(value) == {"$file", "content"}


def file_name(value: dict) -> str:
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", str(value["$file"]).replace("\\", "/").rsplit("/", 1)[-1])
    return name if name.strip(". ") else "archivo"


def make_file_value(name: str, content: bytes) -> dict:
    if len(content) > MAX_FILE:
        raise VaultError("el archivo supera 1 MB", 413)
    return {"$file": name, "content": base64.b64encode(content).decode()}


def file_value(path: Path) -> dict:
    return make_file_value(Path(path).name, Path(path).read_bytes())


# ---------- arranque con secretos ----------

def load_entries(vault: Vault, paths: list[str], actor: str, app: str | None = None) -> list[dict]:
    """Una entrada por variable: {variable, value, path, field, write}."""
    with vault.tx() as db:
        return collect_entries(vault, db, paths, actor, app)


def collect_entries(vault: Vault, db, paths: list[str], actor: str, app: str | None = None,
                    operation: str = "run", environment: bool = True) -> list[dict]:
    """Con environment=False (librería cliente) los nombres no tienen que valer como variables de entorno."""
    entries: dict[str, dict] = {}
    links = []
    if app:
        if not any(a["name"] == app for a in vault.apps(db)):
            raise VaultError(f"no existe la app '{app}'", 404)
        links = vault.links(db, app)
        linked = {l["path"] for l in links}
        # Lo que las políticas de la app le dejan leer también se entrega (si ya no existe, se ignora).
        links += [{"path": p["path"], "write": p["write"], "aliases": {}, "optional": True}
                  for p in vault.policy_paths(db, app) if p["path"] not in linked]
    links += [{"path": p, "write": False, "aliases": {}} for p in paths]
    if not links:
        raise VaultError("no hay secretos que entregar: relaciona la app con alguno o usa --secret")
    for link in links:
        path = link["path"]
        found = vault.read(db, path)
        if not found or found[0] is None:
            if link.get("optional"):
                continue
            raise VaultError(f"el secreto '{path}' no existe o está borrado", 404)
        for field, value in found[0].items():
            variable = link["aliases"].get(field, field)
            if environment and not _NAME.match(variable) and is_file(value):
                variable = re.sub(r"[^A-Za-z0-9_]", "_", variable).upper()  # token.json -> TOKEN_JSON
            if environment and not _NAME.match(variable):
                raise VaultError(f"'{path}' tiene un campo que no vale como variable de entorno: {field}")
            other = entries.get(variable)
            if other and other["value"] != value:
                raise VaultError(f"{variable} llega con valores distintos de '{other['path']}' y '{path}': "
                                 "cambia el nombre de la variable en una de las dos relaciones")
            entries[variable] = {"variable": variable, "value": value, "path": path,
                                 "field": field, "write": link["write"]}
        vault.audit(db, actor, operation, path)
    return list(entries.values())


def load_variables(vault: Vault, paths: list[str], actor: str, app: str | None = None) -> dict[str, str]:
    return {e["variable"]: _as_text(e["value"]) for e in load_entries(vault, paths, actor, app)}


def _as_text(value) -> str:
    return value if isinstance(value, str) else json.dumps(value)


def cleanup_runtime(vault: Vault) -> None:
    """Borra archivos temporales de ejecuciones que ya no existen (su .lock se puede eliminar)."""
    folder = vault.dir / "runtime"
    if not folder.is_dir():
        return
    for run in folder.iterdir():
        lock = run / ".lock"
        try:
            if lock.exists():
                if sys.platform != "win32":
                    continue
                lock.unlink()  # Windows no deja borrar un fichero que otro proceso tiene abierto
            elif time.time() - run.stat().st_mtime < 60:
                continue
        except OSError:
            continue
        shutil.rmtree(run, ignore_errors=True)


class Files:
    """Archivos temporales de una ejecución; devuelve al vault los que la app modifique."""

    def __init__(self, vault: Vault, entries: list[dict], actor: str):
        self.vault, self.actor, self.watched = vault, actor, []
        self.folder = vault.dir / "runtime" / secrets.token_hex(8)
        self.folder.mkdir(parents=True)
        self.lock = open(self.folder / ".lock", "w")
        self.paths = {}
        for entry in entries:
            if not is_file(entry["value"]):
                continue
            target = self.folder / entry["variable"] / file_name(entry["value"])
            target.parent.mkdir()
            content = base64.b64decode(entry["value"]["content"])
            target.write_bytes(content)
            self.paths[entry["variable"]] = str(target)
            if entry["write"]:
                digest = hashlib.sha256(content).digest()
                self.watched.append({**entry, "target": target, "saved": digest, "seen": digest})

    def sync(self, final: bool = False) -> None:
        for item in self.watched:
            try:
                content = item["target"].read_bytes()
                digest = hashlib.sha256(content).digest()
                # Se guarda cuando deja de cambiar, para no recoger un fichero a medio escribir.
                stable, item["seen"] = digest == item["seen"], digest
                if digest == item["saved"] or not content or not (stable or final):
                    continue
                if item["target"].suffix.lower() == ".json":
                    json.loads(content)
                value = make_file_value(item["value"]["$file"], content)
                with self.vault.tx() as db:
                    found = self.vault.read(db, item["path"])
                    if not found or found[0] is None:
                        continue
                    self.vault.write(db, item["path"], {**found[0], item["field"]: value})
                    self.vault.audit(db, self.actor, "run write-back", item["path"])
                item["saved"] = digest
            except Exception as error:  # nunca debe tumbar la app; no se imprime el contenido
                print(f"svault: no se pudo guardar {item['variable']}: {type(error).__name__}", file=sys.stderr)

    def close(self) -> None:
        self.lock.close()
        shutil.rmtree(self.folder, ignore_errors=True)


def run_with_secrets(vault: Vault, paths: list[str], command: list[str], actor: str, app: str | None = None) -> int:
    """Lee el almacén directamente: funciona aunque el servicio HTTP esté parado."""
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        raise VaultError("falta el programa que hay que arrancar (después de --)")
    cleanup_runtime(vault)
    entries = load_entries(vault, paths, actor, app)
    environment = {**os.environ, **{e["variable"]: _as_text(e["value"]) for e in entries}}
    environment.pop("__PYVENV_LAUNCHER__", None)
    # Se resuelve por PATH: Windows buscaría antes junto al Python del vault.
    program = shutil.which(command[0], path=environment.get("PATH"))
    if not program:
        raise VaultError(f"no se encuentra el programa '{command[0]}'")
    files = Files(vault, entries, actor) if any(is_file(e["value"]) for e in entries) else None
    try:
        if files:
            environment.update(files.paths)
        process = subprocess.Popen([program, *command[1:]], env=environment)
        while True:
            try:
                return process.wait(timeout=SYNC_SECONDS)
            except subprocess.TimeoutExpired:
                if files:
                    files.sync()
            except KeyboardInterrupt:
                return process.wait()
    finally:
        if files:
            files.sync(final=True)
            files.close()
