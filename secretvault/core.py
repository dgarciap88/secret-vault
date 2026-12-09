"""Núcleo: cifrado, almacenamiento, secretos versionados, apps, tokens, auditoría y copias."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import dpapi

TOKEN_TTL = 3600
TOKEN_MAX_TTL = 24 * 3600
DEFAULT_MAX_VERSIONS = 10
UI_CODE_TTL = 60
UI_IDLE_TTL = 3600
UI_MAX_TTL = 8 * 3600
PASSWORD_MIN = 10
LOGIN_ATTEMPTS = 5
LOGIN_LOCK = 300
BACKUPS_KEPT = 14

MAX_SECRET = 3 * 1024 * 1024
_VARIABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
CAPS = ("read", "list", "create", "update", "patch", "delete")
PRESETS = {"lector": ["read", "list"], "rotador": ["read", "create", "update", "patch"],
           "gestor": ["read", "list", "create", "update", "patch", "delete"]}
_TAG = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,31}$")
_SEGMENT = re.compile(r"^[A-Za-z0-9_\-.@ ]+$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (
    path TEXT PRIMARY KEY, created_time TEXT NOT NULL, updated_time TEXT NOT NULL,
    current_version INTEGER NOT NULL DEFAULT 0, max_versions INTEGER NOT NULL DEFAULT 0,
    cas_required INTEGER NOT NULL DEFAULT 0, custom_metadata TEXT);
CREATE TABLE IF NOT EXISTS versions (
    path TEXT NOT NULL REFERENCES secrets(path) ON DELETE CASCADE, version INTEGER NOT NULL,
    created_time TEXT NOT NULL, deletion_time TEXT NOT NULL DEFAULT '',
    destroyed INTEGER NOT NULL DEFAULT 0, nonce BLOB, data BLOB,
    PRIMARY KEY (path, version));
CREATE TABLE IF NOT EXISTS apps (
    name TEXT PRIMARY KEY, role_id TEXT UNIQUE NOT NULL, secret_hash TEXT NOT NULL,
    rules TEXT NOT NULL, created_time TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS app_links (
    app TEXT NOT NULL REFERENCES apps(name) ON DELETE CASCADE, path TEXT NOT NULL,
    writable INTEGER NOT NULL DEFAULT 0, aliases TEXT NOT NULL DEFAULT '{}', PRIMARY KEY (app, path));
CREATE TABLE IF NOT EXISTS policies (
    name TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '', rules TEXT NOT NULL, created_time TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS app_policies (
    app TEXT NOT NULL REFERENCES apps(name) ON DELETE CASCADE,
    policy TEXT NOT NULL REFERENCES policies(name) ON DELETE CASCADE, PRIMARY KEY (app, policy));
CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY, accessor TEXT NOT NULL,
    app TEXT NOT NULL REFERENCES apps(name) ON DELETE CASCADE,
    created REAL NOT NULL, expires REAL NOT NULL, max_expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL, actor TEXT NOT NULL,
    operation TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, mac TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ui_access (
    hash TEXT PRIMARY KEY, kind TEXT NOT NULL, expires REAL NOT NULL, max_expires REAL NOT NULL);
"""


class VaultError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def home() -> Path:
    return Path(os.environ.get("SECRETVAULT_HOME") or Path.home() / ".secretvault")


def clean_path(path: str) -> str:
    parts = path.strip("/").split("/")
    if len(path) > 512 or any(p in ("", ".", "..") or not _SEGMENT.match(p) for p in parts):
        raise VaultError("invalid secret path")
    return "/".join(parts)


def _derive(key: bytes, purpose: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=purpose.encode()).derive(key)


def _format_recovery(raw: bytes) -> str:
    text = base64.b32encode(raw).decode().rstrip("=")
    return "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def _parse_recovery(text: str) -> bytes:
    compact = re.sub(r"[\s-]", "", text).upper()
    try:
        return base64.b32decode(compact + "=" * (-len(compact) % 8))
    except ValueError:
        raise VaultError("la clave de recuperación no tiene un formato válido")


class Vault:
    def __init__(self, directory: Path | None = None):
        self.dir = Path(directory) if directory else home()
        self.db_path = self.dir / "vault.db"
        self.key_path = self.dir / "unseal.key"
        self._key: bytes | None = None

    # ---------- base de datos ----------

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA secure_delete=ON")
        return db

    @contextmanager
    def tx(self):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    # ---------- inicialización y sellado ----------

    @property
    def initialized(self) -> bool:
        if not self.db_path.exists():
            return False
        db = self._connect()
        try:
            return db.execute("SELECT 1 FROM meta WHERE key='wrapped_key'").fetchone() is not None
        except sqlite3.OperationalError:
            return False
        finally:
            db.close()

    @property
    def sealed(self) -> bool:
        return not self.unseal()

    def initialize(self) -> str:
        """Crea el almacén y devuelve la clave de recuperación (no se guarda en ningún sitio)."""
        if self.initialized:
            raise VaultError("el vault ya está inicializado")
        self.dir.mkdir(parents=True, exist_ok=True)
        db = self._connect()
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
        finally:
            db.close()
        key = secrets.token_bytes(32)
        with self.tx() as db:
            recovery = self._store_recovery(db, key)
            db.execute("INSERT INTO meta VALUES ('key_check', ?)", (_derive(key, "check"),))
            self._write_unseal_file(key)
        self._key = key
        return recovery

    def _store_recovery(self, db, key: bytes) -> str:
        # La clave de recuperación es aleatoria (256 bits): no necesita un KDF lento.
        raw, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        wrapped = nonce + AESGCM(_derive(raw, "recovery")).encrypt(nonce, key, b"wrapped_key")
        db.execute("INSERT OR REPLACE INTO meta VALUES ('wrapped_key', ?)", (wrapped,))
        return _format_recovery(raw)

    def _write_unseal_file(self, key: bytes) -> None:
        temporary = self.key_path.with_suffix(".tmp")
        temporary.write_bytes(dpapi.protect(key))
        os.replace(temporary, self.key_path)

    def _key_matches(self, key: bytes) -> bool:
        db = self._connect()
        try:
            row = db.execute("SELECT value FROM meta WHERE key='key_check'").fetchone()
        finally:
            db.close()
        return row is not None and hmac.compare_digest(row["value"], _derive(key, "check"))

    def unseal(self) -> bool:
        """Desbloqueo automático con DPAPI. Devuelve False si no se puede."""
        if self._key is not None:
            return True
        if not self.initialized or not self.key_path.exists():
            return False
        try:
            key = dpapi.unprotect(self.key_path.read_bytes())
        except OSError:
            return False
        if not self._key_matches(key):
            return False
        self._upgrade_schema()
        self._key = key
        return True

    def _upgrade_schema(self) -> None:
        """Crea las tablas añadidas en versiones posteriores."""
        db = self._connect()
        try:
            db.executescript(SCHEMA)
        finally:
            db.close()

    def recover(self, recovery: str) -> None:
        """Vuelve a crear el desbloqueo automático (PC o usuario nuevo, copia restaurada)."""
        if not self.initialized:
            raise VaultError("no hay ningún vault que recuperar")
        db = self._connect()
        try:
            wrapped = db.execute("SELECT value FROM meta WHERE key='wrapped_key'").fetchone()["value"]
        finally:
            db.close()
        try:
            key = AESGCM(_derive(_parse_recovery(recovery), "recovery")).decrypt(
                wrapped[:12], wrapped[12:], b"wrapped_key")
        except InvalidTag:
            raise VaultError("clave de recuperación incorrecta", 403)
        self._write_unseal_file(key)
        self._key = key

    def new_recovery_key(self) -> str:
        key = self.key()
        with self.tx() as db:
            return self._store_recovery(db, key)

    def key(self) -> bytes:
        if not self.unseal():
            raise VaultError("Vault is sealed", 503)
        return self._key

    def _hash(self, value: str) -> str:
        return hmac.new(_derive(self.key(), "credentials"), value.encode(), hashlib.sha256).hexdigest()

    # ---------- secretos ----------

    def _meta(self, db, path: str):
        return db.execute("SELECT * FROM secrets WHERE path=?", (path,)).fetchone()

    def _version(self, db, path: str, version: int):
        return db.execute("SELECT * FROM versions WHERE path=? AND version=?", (path, version)).fetchone()

    def _decrypt(self, path: str, row) -> dict:
        aad = f"{path}\0{row['version']}".encode()
        plain = AESGCM(_derive(self.key(), "secrets")).decrypt(row["nonce"], row["data"], aad)
        return json.loads(plain)

    @staticmethod
    def _version_info(row) -> dict:
        return {"created_time": row["created_time"], "deletion_time": row["deletion_time"],
                "destroyed": bool(row["destroyed"]), "version": row["version"]}

    def read(self, db, path: str, version: int = 0) -> tuple[dict | None, dict] | None:
        """(datos, metadatos) o None. Los datos son None si la versión está borrada."""
        path = clean_path(path)
        meta = self._meta(db, path)
        if not meta:
            return None
        row = self._version(db, path, version or meta["current_version"])
        if not row:
            return None
        info = self._version_info(row)
        info["custom_metadata"] = json.loads(meta["custom_metadata"] or "null")
        gone = row["destroyed"] or row["deletion_time"]
        return (None if gone else self._decrypt(path, row)), info

    def write(self, db, path: str, data: dict, cas: int | None = None) -> dict:
        path = clean_path(path)
        if not isinstance(data, dict):
            raise VaultError("data must be a JSON object")
        meta = self._meta(db, path)
        current = meta["current_version"] if meta else 0
        if cas is None and meta and meta["cas_required"]:
            raise VaultError("check-and-set parameter required for this call")
        if cas is not None and cas != current:
            raise VaultError("check-and-set parameter did not match the current version")
        if len(json.dumps(data)) > MAX_SECRET:
            raise VaultError("el secreto es demasiado grande (máximo 3 MB)", 413)
        stamp, version = now(), current + 1
        if not meta:
            db.execute("INSERT INTO secrets (path, created_time, updated_time) VALUES (?,?,?)",
                       (path, stamp, stamp))
        nonce = secrets.token_bytes(12)
        cipher = AESGCM(_derive(self.key(), "secrets")).encrypt(
            nonce, json.dumps(data).encode(), f"{path}\0{version}".encode())
        db.execute("INSERT INTO versions (path, version, created_time, nonce, data) VALUES (?,?,?,?,?)",
                   (path, version, stamp, nonce, cipher))
        db.execute("UPDATE secrets SET current_version=?, updated_time=? WHERE path=?",
                   (version, stamp, path))
        self._prune(db, path)
        meta = self._meta(db, path)
        return {"created_time": stamp, "deletion_time": "", "destroyed": False, "version": version,
                "custom_metadata": json.loads(meta["custom_metadata"] or "null")}

    def _prune(self, db, path: str) -> None:
        meta = self._meta(db, path)
        keep = meta["max_versions"] or DEFAULT_MAX_VERSIONS
        db.execute("DELETE FROM versions WHERE path=? AND version<=?",
                   (path, meta["current_version"] - keep))

    def set_deleted(self, db, path: str, versions: list[int] | None, deleted: bool) -> None:
        path = clean_path(path)
        meta = self._meta(db, path)
        if not meta:
            return
        for version in versions or [meta["current_version"]]:
            db.execute("UPDATE versions SET deletion_time=? WHERE path=? AND version=? AND destroyed=0",
                       (now() if deleted else "", path, version))

    def destroy(self, db, path: str, versions: list[int]) -> None:
        path = clean_path(path)
        for version in versions:
            db.execute("UPDATE versions SET destroyed=1, nonce=NULL, data=NULL WHERE path=? AND version=?",
                       (path, version))

    def metadata(self, db, path: str) -> dict | None:
        path = clean_path(path)
        meta = self._meta(db, path)
        if not meta:
            return None
        rows = db.execute("SELECT * FROM versions WHERE path=? ORDER BY version", (path,)).fetchall()
        return {
            "created_time": meta["created_time"], "updated_time": meta["updated_time"],
            "current_version": meta["current_version"], "max_versions": meta["max_versions"],
            "oldest_version": rows[0]["version"] if rows else 0,
            "cas_required": bool(meta["cas_required"]), "delete_version_after": "0s",
            "custom_metadata": json.loads(meta["custom_metadata"] or "null"),
            "versions": {str(r["version"]): {k: v for k, v in self._version_info(r).items() if k != "version"}
                         for r in rows},
        }

    def tags(self, db, path: str) -> list[str]:
        try:
            meta = self._meta(db, clean_path(path))
        except VaultError:
            return []
        return clean_tags((json.loads(meta["custom_metadata"] or "null") or {}).get("tags")) if meta else []

    def all_tags(self, db) -> dict[str, int]:
        counts: dict[str, int] = {}
        for row in db.execute("SELECT custom_metadata FROM secrets"):
            for tag in clean_tags((json.loads(row["custom_metadata"] or "null") or {}).get("tags")):
                counts[tag] = counts.get(tag, 0) + 1
        return dict(sorted(counts.items()))

    def set_metadata(self, db, path: str, body: dict) -> None:
        path = clean_path(path)
        if not self._meta(db, path):
            stamp = now()
            db.execute("INSERT INTO secrets (path, created_time, updated_time) VALUES (?,?,?)",
                       (path, stamp, stamp))
        if "max_versions" in body:
            db.execute("UPDATE secrets SET max_versions=? WHERE path=?", (int(body["max_versions"]), path))
        if "cas_required" in body:
            db.execute("UPDATE secrets SET cas_required=? WHERE path=?", (bool(body["cas_required"]), path))
        if "custom_metadata" in body:
            custom = body["custom_metadata"]
            if isinstance(custom, dict) and "tags" in custom:
                custom = {**custom, "tags": clean_tags(custom["tags"])}
            db.execute("UPDATE secrets SET custom_metadata=? WHERE path=?", (json.dumps(custom), path))
        self._prune(db, path)

    def remove(self, db, path: str) -> None:
        path = clean_path(path)
        db.execute("DELETE FROM secrets WHERE path=?", (path,))
        db.execute("DELETE FROM app_links WHERE path=?", (path,))

    def rename(self, db, path: str, to: str) -> str:
        """Cambia la ruta conservando versiones y apps relacionadas. Cada versión se vuelve a cifrar."""
        path, to = clean_path(path), clean_path(to)
        if not self._meta(db, path):
            raise VaultError("no existe", 404)
        if self._meta(db, to):
            raise VaultError(f"ya existe '{to}'")
        db.execute("INSERT INTO secrets SELECT ?, created_time, updated_time, current_version, max_versions, "
                   "cas_required, custom_metadata FROM secrets WHERE path=?", (to, path))
        cipher = AESGCM(_derive(self.key(), "secrets"))
        for row in db.execute("SELECT * FROM versions WHERE path=?", (path,)).fetchall():
            nonce, data = None, None
            if row["data"] is not None:
                plain = cipher.decrypt(row["nonce"], row["data"], f"{path}\0{row['version']}".encode())
                nonce = secrets.token_bytes(12)
                data = cipher.encrypt(nonce, plain, f"{to}\0{row['version']}".encode())
            db.execute("INSERT INTO versions VALUES (?,?,?,?,?,?,?)",
                       (to, row["version"], row["created_time"], row["deletion_time"], row["destroyed"], nonce, data))
        db.execute("UPDATE app_links SET path=? WHERE path=?", (to, path))
        db.execute("DELETE FROM secrets WHERE path=?", (path,))
        return to

    def list_keys(self, db, prefix: str = "", only_tags: set | None = None) -> list[str]:
        """Claves bajo un prefijo; con only_tags, solo las de secretos que tengan alguna de esas etiquetas."""
        prefix = clean_path(prefix) + "/" if prefix.strip("/") else ""
        keys = set()
        for row in db.execute("SELECT path, custom_metadata FROM secrets"):
            if only_tags is not None and not only_tags & set(
                    clean_tags((json.loads(row["custom_metadata"] or "null") or {}).get("tags"))):
                continue
            if row["path"].startswith(prefix):
                head, slash, _ = row["path"][len(prefix):].partition("/")
                keys.add(head + slash)
        return sorted(keys)

    # ---------- apps y tokens ----------

    def create_app(self, db, name: str, read: list[str], write: list[str]) -> tuple[str, str]:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", name):
            raise VaultError("nombre de app no válido (minúsculas, dígitos, - y _)")
        if db.execute("SELECT 1 FROM apps WHERE name=?", (name,)).fetchone():
            raise VaultError(f"la app '{name}' ya existe")
        rules = build_rules(read, write)
        role_id, secret_id = str(uuid.uuid4()), secrets.token_urlsafe(32)
        db.execute("INSERT INTO apps VALUES (?,?,?,?,?)",
                   (name, role_id, self._hash(secret_id), json.dumps(rules), now()))
        return role_id, secret_id

    def rotate_app(self, db, name: str) -> tuple[str, str]:
        row = db.execute("SELECT role_id FROM apps WHERE name=?", (name,)).fetchone()
        if not row:
            raise VaultError(f"no existe la app '{name}'", 404)
        secret_id = secrets.token_urlsafe(32)
        db.execute("UPDATE apps SET secret_hash=? WHERE name=?", (self._hash(secret_id), name))
        db.execute("DELETE FROM tokens WHERE app=?", (name,))
        return row["role_id"], secret_id

    def remove_app(self, db, name: str) -> None:
        if not db.execute("DELETE FROM apps WHERE name=?", (name,)).rowcount:
            raise VaultError(f"no existe la app '{name}'", 404)

    def links(self, db, name: str) -> list[dict]:
        return [{"path": r["path"], "write": bool(r["writable"]), "aliases": json.loads(r["aliases"])}
                for r in db.execute("SELECT * FROM app_links WHERE app=? ORDER BY path", (name,))]

    def _require_app(self, db, name: str) -> None:
        if not db.execute("SELECT 1 FROM apps WHERE name=?", (name,)).fetchone():
            raise VaultError(f"no existe la app '{name}'", 404)

    def set_links(self, db, name: str, links: list[dict]) -> None:
        """Sustituye los secretos que usa una app."""
        self._require_app(db, name)
        db.execute("DELETE FROM app_links WHERE app=?", (name,))
        for link in links:
            path = clean_path(str(link.get("path", "")))
            if not self._meta(db, path):
                raise VaultError(f"no existe el secreto '{path}'", 404)
            aliases = {str(k): str(v).strip() for k, v in (link.get("aliases") or {}).items() if str(v).strip()}
            for alias in aliases.values():
                if not _VARIABLE.match(alias):
                    raise VaultError(f"'{alias}' no vale como nombre de variable")
            db.execute("INSERT OR REPLACE INTO app_links VALUES (?,?,?,?)",
                       (name, path, bool(link.get("write")), json.dumps(aliases)))

    def policies(self, db) -> list[dict]:
        used: dict[str, list[str]] = {}
        for row in db.execute("SELECT * FROM app_policies ORDER BY app"):
            used.setdefault(row["policy"], []).append(row["app"])
        return [{"name": r["name"], "description": r["description"], "rules": json.loads(r["rules"]),
                 "apps": used.get(r["name"], [])} for r in db.execute("SELECT * FROM policies ORDER BY name")]

    def save_policy(self, db, name: str, description: str, rules: list[dict]) -> None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", name):
            raise VaultError("nombre de política no válido (minúsculas, dígitos, - y _)")
        db.execute("INSERT INTO policies VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                   "description=excluded.description, rules=excluded.rules",
                   (name, description[:300], json.dumps(clean_policy_rules(rules)), now()))

    def remove_policy(self, db, name: str) -> None:
        if not db.execute("DELETE FROM policies WHERE name=?", (name,)).rowcount:
            raise VaultError(f"no existe la política '{name}'", 404)

    def set_app_policies(self, db, name: str, policies: list[str]) -> None:
        self._require_app(db, name)
        db.execute("DELETE FROM app_policies WHERE app=?", (name,))
        for policy in dict.fromkeys(policies):
            if not db.execute("SELECT 1 FROM policies WHERE name=?", (policy,)).fetchone():
                raise VaultError(f"no existe la política '{policy}'", 404)
            db.execute("INSERT INTO app_policies VALUES (?,?)", (name, policy))

    def app_policy_names(self, db, name: str) -> list[str]:
        return [r["policy"] for r in db.execute("SELECT policy FROM app_policies WHERE app=? ORDER BY policy", (name,))]

    def _policy_rules(self, db, name: str) -> list[dict]:
        rules = []
        for row in db.execute("SELECT p.rules FROM app_policies a JOIN policies p ON p.name=a.policy WHERE a.app=?", (name,)):
            for rule in json.loads(row["rules"]):
                rules += expand_policy_rule(rule)
        return rules

    def policy_paths(self, db, name: str) -> list[dict]:
        """Secretos que una app puede leer gracias a sus políticas (y si puede cambiarlos)."""
        rules = self._policy_rules(db, name)
        found = []
        for row in db.execute("SELECT path, custom_metadata FROM secrets ORDER BY path"):
            tags = clean_tags((json.loads(row["custom_metadata"] or "null") or {}).get("tags"))
            target = f"secret/data/{row['path']}"
            if allowed(rules, target, "read", tags):
                found.append({"path": row["path"], "write": allowed(rules, target, "update", tags)})
        return found

    def _effective_rules(self, db, name: str, rules: str) -> list[dict]:
        links = self.links(db, name)
        return (json.loads(rules) + build_rules([l["path"] for l in links], [l["path"] for l in links if l["write"]])
                + self._policy_rules(db, name))

    def apps(self, db) -> list[dict]:
        return [{"name": r["name"], "role_id": r["role_id"], "patterns": json.loads(r["rules"]),
                 "rules": self._effective_rules(db, r["name"], r["rules"]),
                 "links": self.links(db, r["name"]), "policies": self.app_policy_names(db, r["name"])}
                for r in db.execute("SELECT * FROM apps ORDER BY name").fetchall()]

    def login(self, db, role_id: str, secret_id: str) -> tuple[str, dict]:
        row = db.execute("SELECT * FROM apps WHERE role_id=?", (role_id,)).fetchone()
        if not row or not hmac.compare_digest(row["secret_hash"], self._hash(secret_id)):
            raise VaultError("invalid role or secret ID")
        token, stamp = "hvs." + secrets.token_urlsafe(32), time.time()
        db.execute("DELETE FROM tokens WHERE expires<?", (stamp,))
        db.execute("INSERT INTO tokens VALUES (?,?,?,?,?,?)",
                   (self._hash(token), secrets.token_urlsafe(18), row["name"], stamp,
                    stamp + TOKEN_TTL, stamp + TOKEN_MAX_TTL))
        return token, self.token_info(db, token)

    def token_info(self, db, token: str) -> dict:
        row = db.execute(
            "SELECT t.*, a.rules FROM tokens t JOIN apps a ON a.name=t.app WHERE token_hash=?",
            (self._hash(token),)).fetchone()
        if not row or row["expires"] < time.time():
            raise VaultError("permission denied", 403)
        return {"accessor": row["accessor"], "app": row["app"], "created": row["created"],
                "ttl": int(row["expires"] - time.time()),
                "rules": self._effective_rules(db, row["app"], row["rules"])}

    def renew(self, db, token: str, increment: int = TOKEN_TTL) -> dict:
        self.token_info(db, token)
        db.execute("UPDATE tokens SET expires=MIN(?, max_expires) WHERE token_hash=?",
                   (time.time() + (increment if increment > 0 else TOKEN_TTL), self._hash(token)))
        return self.token_info(db, token)

    def revoke(self, db, token: str) -> None:
        db.execute("DELETE FROM tokens WHERE token_hash=?", (self._hash(token),))

    # ---------- acceso a la web ----------

    def ui_code(self, db) -> str:
        """Código de un solo uso para entrar en la web."""
        code, stamp = secrets.token_urlsafe(32), time.time()
        db.execute("DELETE FROM ui_access WHERE expires<?", (stamp,))
        db.execute("INSERT INTO ui_access VALUES (?, 'code', ?, ?)",
                   (self._hash(code), stamp + UI_CODE_TTL, stamp + UI_CODE_TTL))
        return code

    def ui_login(self, db, code: str) -> str:
        used = db.execute("DELETE FROM ui_access WHERE hash=? AND kind='code' AND expires>=?",
                          (self._hash(code), time.time()))
        if not used.rowcount:
            raise VaultError("el enlace ha caducado o ya se usó: ejecuta 'svault ui' otra vez", 401)
        return self._ui_session(db)

    def _ui_session(self, db) -> str:
        token, stamp = secrets.token_urlsafe(32), time.time()
        db.execute("INSERT INTO ui_access VALUES (?, 'session', ?, ?)",
                   (self._hash(token), stamp + UI_IDLE_TTL, stamp + UI_MAX_TTL))
        return token

    @staticmethod
    def _scrypt(password: str, salt: bytes) -> bytes:
        return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024)

    def ui_has_password(self, db) -> bool:
        return db.execute("SELECT 1 FROM meta WHERE key='ui_password'").fetchone() is not None

    def ui_set_password(self, db, password: str) -> None:
        """Define o cambia la contraseña de la web y cierra las sesiones abiertas."""
        if len(password) < PASSWORD_MIN:
            raise VaultError(f"la contraseña necesita al menos {PASSWORD_MIN} caracteres")
        salt = secrets.token_bytes(16)
        db.execute("INSERT OR REPLACE INTO meta VALUES ('ui_password', ?)",
                   (salt + self._scrypt(password, salt),))
        db.execute("DELETE FROM meta WHERE key='ui_failures'")
        db.execute("DELETE FROM ui_access")

    def ui_password_login(self, password: str) -> str:
        # El intento se cuenta y se confirma ANTES de comprobarlo: así no se pueden lanzar en paralelo.
        with self.tx() as db:
            stored = db.execute("SELECT value FROM meta WHERE key='ui_password'").fetchone()
            if not stored:
                raise VaultError("no hay contraseña: ejecuta 'svault ui-password'", 401)
            row = db.execute("SELECT value FROM meta WHERE key='ui_failures'").fetchone()
            count, last = json.loads(row["value"]) if row else (0, 0)
            if time.time() - last >= LOGIN_LOCK:
                count = 0
            if count >= LOGIN_ATTEMPTS:
                raise VaultError(f"demasiados intentos: espera {LOGIN_LOCK // 60} minutos", 429)
            db.execute("INSERT OR REPLACE INTO meta VALUES ('ui_failures', ?)",
                       (json.dumps([count + 1, time.time()]),))
        salt, expected = stored["value"][:16], stored["value"][16:]
        if not hmac.compare_digest(self._scrypt(password, salt), expected):
            raise VaultError("contraseña incorrecta", 401)
        with self.tx() as db:
            db.execute("DELETE FROM meta WHERE key='ui_failures'")
            return self._ui_session(db)

    def ui_check(self, db, token: str) -> None:
        used = db.execute(
            "UPDATE ui_access SET expires=MIN(?, max_expires) WHERE hash=? AND kind='session' AND expires>=?",
            (time.time() + UI_IDLE_TTL, self._hash(token), time.time()))
        if not used.rowcount:
            raise VaultError("sesión caducada: ejecuta 'svault ui' otra vez", 401)

    def ui_logout(self, db, token: str) -> None:
        db.execute("DELETE FROM ui_access WHERE hash=?", (self._hash(token),))

    # ---------- auditoría ----------

    def _audit_mac(self, previous: str, fields: tuple) -> str:
        message = json.dumps([previous, *fields]).encode()
        return hmac.new(_derive(self.key(), "audit"), message, hashlib.sha256).hexdigest()

    def audit(self, db, actor: str, operation: str, path: str, status: int = 200) -> None:
        last = db.execute("SELECT mac FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        fields = (now(), actor, operation, path[:600], status)
        db.execute("INSERT INTO audit (time, actor, operation, path, status, mac) VALUES (?,?,?,?,?,?)",
                   (*fields, self._audit_mac(last["mac"] if last else "", fields)))

    def audit_entries(self, db, limit: int = 50) -> list[dict]:
        rows = db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in reversed(rows)]

    def audit_verify(self, db) -> int | None:
        """None si la cadena está íntegra; si no, el id de la primera entrada alterada."""
        previous = ""
        for row in db.execute("SELECT * FROM audit ORDER BY id"):
            fields = (row["time"], row["actor"], row["operation"], row["path"], row["status"])
            if not hmac.compare_digest(row["mac"], self._audit_mac(previous, fields)):
                return row["id"]
            previous = row["mac"]
        return None

    # ---------- copias de seguridad ----------

    def backup(self) -> Path:
        """Copia consistente. Los valores van cifrados: se abre con la clave de recuperación."""
        if not self.initialized:
            raise VaultError("no hay ningún vault que copiar")
        folder = self.dir / "backups"
        folder.mkdir(exist_ok=True)
        target = folder / f"vault-{datetime.now():%Y%m%d-%H%M%S-%f}.db"
        source, copy = self._connect(), sqlite3.connect(target)
        try:
            source.backup(copy)
        finally:
            copy.close()
            source.close()
        for old in sorted(folder.glob("vault-*.db"))[:-BACKUPS_KEPT]:
            old.unlink()
        return target

    def restore(self, source: Path) -> Path | None:
        """Sustituye el almacén por una copia. Devuelve la copia previa del actual, si lo había."""
        check = sqlite3.connect(f"{Path(source).resolve().as_uri()}?mode=ro", uri=True)
        try:
            if not check.execute("SELECT 1 FROM meta WHERE key='wrapped_key'").fetchone():
                raise VaultError("el fichero no es una copia de secretvault")
            self.dir.mkdir(parents=True, exist_ok=True)
            previous = None
            if self.initialized:
                previous = self.dir / f"before-restore-{datetime.now():%Y%m%d-%H%M%S}.db"
                current, saved = self._connect(), sqlite3.connect(previous)
                try:
                    current.backup(saved)
                finally:
                    saved.close()
                    current.close()
            target = self._connect()
            try:
                check.backup(target)
            finally:
                target.close()
        except sqlite3.DatabaseError:
            raise VaultError("el fichero no es una copia de secretvault")
        finally:
            check.close()
        self._key = None
        return previous


# ---------- permisos ----------

def clean_tags(tags) -> list[str]:
    """Etiquetas válidas (minúsculas, dígitos y _ . : -), sin repetidos."""
    result = []
    for tag in tags or []:
        tag = str(tag).strip().lower()
        if not _TAG.match(tag):
            raise VaultError(f"etiqueta no válida: '{tag}' (minúsculas, dígitos y _ . : -; máximo 32)")
        if tag not in result:
            result.append(tag)
    if len(result) > 10:
        raise VaultError("máximo 10 etiquetas por secreto")
    return sorted(result)


def clean_pattern(pattern: str) -> str:
    if pattern == "*":
        return pattern
    if pattern.endswith("/*"):
        return clean_path(pattern[:-2]) + "/*"
    return clean_path(pattern)


def clean_policy_rules(rules: list[dict]) -> list[dict]:
    """Cada regla da permisos sobre una etiqueta o sobre una ruta (con * al final)."""
    if not isinstance(rules, list) or not 1 <= len(rules) <= 20:
        raise VaultError("una política necesita entre 1 y 20 reglas")
    clean = []
    for rule in rules:
        if ("tag" in rule) == ("path" in rule):
            raise VaultError("cada regla es de una etiqueta o de una ruta")
        caps = [c for c in CAPS if c in (rule.get("capabilities") or [])]
        if not caps:
            raise VaultError("cada regla necesita al menos un permiso")
        clean.append({"tag": clean_tags([rule["tag"]])[0], "capabilities": caps} if "tag" in rule
                     else {"path": clean_pattern(str(rule["path"])), "capabilities": caps})
    return clean


def expand_policy_rule(rule: dict) -> list[dict]:
    """Regla de política -> reglas que entiende `allowed` (las de etiqueta se evalúan con las etiquetas del secreto)."""
    caps = rule["capabilities"]
    if "tag" in rule:
        return [{"tag": rule["tag"], "capabilities": caps}]
    pattern, rules = rule["path"], []
    data = [c for c in caps if c in ("read", "create", "update", "patch", "delete")]
    meta = [c for c in caps if c in ("read", "list")]
    if data:
        rules.append({"path": f"secret/data/{pattern}", "capabilities": data})
    if meta:
        rules.append({"path": f"secret/metadata/{pattern}", "capabilities": meta})
    if "delete" in caps:
        rules += [{"path": f"secret/{kind}/{pattern}", "capabilities": ["update"]} for kind in ("delete", "undelete")]
    return rules


def build_rules(read: list[str], write: list[str]) -> list[dict]:
    """Traduce 'puede leer tienda/*' a reglas sobre rutas de la API, como las políticas de Vault."""
    rules = []

    def add(kind: str, pattern: str, capabilities: list[str]):
        rules.append({"path": f"secret/{kind}/{pattern}", "capabilities": capabilities})

    for pattern in map(clean_pattern, read):
        add("data", pattern, ["read"])
        add("metadata", pattern, ["read", "list"])
    for pattern in map(clean_pattern, write):
        add("data", pattern, ["create", "update", "patch", "delete"])
        add("delete", pattern, ["update"])
        add("undelete", pattern, ["update"])
    return rules


def _tag_allows(rule: dict, path: str, capability: str) -> bool:
    parts = path.split("/", 2)
    kind, caps = parts[1] if len(parts) > 1 else "", rule["capabilities"]
    if kind == "data":
        return capability in caps
    if kind == "metadata":
        return capability == "read" and "read" in caps  # listar se resuelve aparte: no hay un secreto concreto
    if kind in ("delete", "undelete"):
        return capability == "update" and "delete" in caps
    return False  # destroy y los cambios de metadatos son solo del administrador


def allowed(rules: list[dict], path: str, capability: str, tags=()) -> bool:
    for rule in rules:
        if "tag" in rule:
            if rule["tag"] in tags and _tag_allows(rule, path, capability):
                return True
            continue
        pattern = rule["path"]
        matches = path.startswith(pattern[:-1]) if pattern.endswith("*") else path == pattern
        if matches and capability in rule["capabilities"]:
            return True
    return False
