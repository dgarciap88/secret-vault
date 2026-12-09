"""Sección Personal: contraseñas del usuario, cifradas con una clave que NO está en disco.

La clave personal es aleatoria y solo se guarda envuelta por la contraseña personal y por un código de recuperación.
Ni DPAPI ni la clave del almacén la abren, así que las apps, `svault` y quien use la cuenta de Windows no pueden
descifrar las entradas desde el almacén. Todo (también los títulos) va cifrado. No existe en la API /v1 ni en la consola.
"""

import json
import secrets
import time
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .core import LOGIN_ATTEMPTS, LOGIN_LOCK, PASSWORD_MIN, Vault, VaultError, _derive, _format_recovery, _parse_recovery, now

IDLE = 600  # segundos sin usarla hasta que se vuelve a cerrar
FIELDS = {"title": 200, "username": 300, "password": 2000, "url": 1000, "notes": 20000, "folder": 100}
SCHEMA = """CREATE TABLE IF NOT EXISTS personal_entries (
    id TEXT PRIMARY KEY, nonce BLOB NOT NULL, data BLOB NOT NULL, updated_time TEXT NOT NULL)"""


def _seal(key: bytes, data: bytes, aad: str) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(12)
    return nonce, AESGCM(key).encrypt(nonce, data, aad.encode())


def _open(key: bytes, nonce: bytes, data: bytes, aad: str) -> bytes:
    return AESGCM(key).decrypt(nonce, data, aad.encode())


class Personal:
    def __init__(self, vault: Vault):
        self.vault = vault
        self._keys: dict[str, list] = {}  # hash de la sesión web -> [clave, último uso]

    # ---------- claves ----------

    def _header(self, db) -> dict | None:
        db.execute(SCHEMA)
        row = db.execute("SELECT value FROM meta WHERE key='personal'").fetchone()
        return json.loads(row["value"]) if row else None

    def _store_header(self, db, header: dict) -> None:
        db.execute("INSERT OR REPLACE INTO meta VALUES ('personal', ?)", (json.dumps(header),))

    def _wrap(self, key: bytes, secret: bytes, label: str) -> dict:
        salt = secrets.token_bytes(16)
        kek = (self.vault._scrypt(secret.decode(), salt)[:32] if label == "password"
               else _derive(secret + salt, "personal-recovery"))
        nonce, data = _seal(kek, key, f"personal-{label}")
        return {"salt": salt.hex(), "nonce": nonce.hex(), "data": data.hex()}

    def _unwrap(self, wrapped: dict, secret: bytes, label: str) -> bytes:
        salt = bytes.fromhex(wrapped["salt"])
        kek = (self.vault._scrypt(secret.decode(), salt)[:32] if label == "password"
               else _derive(secret + salt, "personal-recovery"))
        return _open(kek, bytes.fromhex(wrapped["nonce"]), bytes.fromhex(wrapped["data"]), f"personal-{label}")

    def _check_new_password(self, db, password: str) -> None:
        if len(password) < PASSWORD_MIN:
            raise VaultError(f"la contraseña personal necesita al menos {PASSWORD_MIN} caracteres")
        web = db.execute("SELECT value FROM meta WHERE key='ui_password'").fetchone()
        if web and self.vault._scrypt(password, web["value"][:16]) == web["value"][16:]:
            raise VaultError("usa una contraseña distinta de la de la web")

    def _count_attempt(self) -> None:
        """Se anota y confirma antes de comprobar: no se pueden lanzar intentos en paralelo."""
        with self.vault.tx() as db:
            row = db.execute("SELECT value FROM meta WHERE key='personal_failures'").fetchone()
            count, last = json.loads(row["value"]) if row else (0, 0)
            if time.time() - last >= LOGIN_LOCK:
                count = 0
            if count >= LOGIN_ATTEMPTS:
                raise VaultError(f"demasiados intentos: espera {LOGIN_LOCK // 60} minutos", 429)
            db.execute("INSERT OR REPLACE INTO meta VALUES ('personal_failures', ?)",
                       (json.dumps([count + 1, time.time()]),))

    def _remember(self, db, session: str, key: bytes) -> None:
        db.execute("DELETE FROM meta WHERE key='personal_failures'")
        self._keys[session] = [key, time.time()]

    def _key(self, session: str) -> bytes:
        held = self._keys.get(session)
        if not held or time.time() - held[1] > IDLE:
            self._keys.pop(session, None)
            raise VaultError("la sección personal está cerrada", 423)
        held[1] = time.time()
        return held[0]

    def lock(self, session: str) -> None:
        self._keys.pop(session, None)

    # ---------- operaciones ----------

    def status(self, session: str) -> dict:
        with self.vault.tx() as db:
            exists = self._header(db) is not None
        try:
            self._key(session)
            unlocked = True
        except VaultError:
            unlocked = False
        return {"exists": exists, "unlocked": unlocked, "idle_minutes": IDLE // 60}

    def setup(self, session: str, password: str) -> dict:
        with self.vault.tx() as db:
            if self._header(db):
                raise VaultError("la sección personal ya está creada", 409)
            self._check_new_password(db, password)
            key, recovery = secrets.token_bytes(32), secrets.token_bytes(32)
            self._store_header(db, {"password": self._wrap(key, password.encode(), "password"),
                                    "recovery": self._wrap(key, recovery, "recovery")})
            self._remember(db, session, key)
        return {"recovery": _format_recovery(recovery)}

    def unlock(self, session: str, password: str) -> dict:
        self._count_attempt()
        with self.vault.tx() as db:
            header = self._header(db)
            if not header:
                raise VaultError("la sección personal no está creada", 404)
            try:
                key = self._unwrap(header["password"], password.encode(), "password")
            except InvalidTag:
                raise VaultError("contraseña personal incorrecta", 403)
            self._remember(db, session, key)
        return {}

    def recover(self, session: str, code: str, password: str) -> dict:
        """Con el código de recuperación se pone una contraseña nueva (el código sigue valiendo)."""
        self._count_attempt()
        with self.vault.tx() as db:
            header = self._header(db)
            if not header:
                raise VaultError("la sección personal no está creada", 404)
            try:
                key = self._unwrap(header["recovery"], _parse_recovery(code), "recovery")
            except (InvalidTag, ValueError):
                raise VaultError("código de recuperación incorrecto", 403)
            self._check_new_password(db, password)
            header["password"] = self._wrap(key, password.encode(), "password")
            self._store_header(db, header)
            self._keys.clear()
            self._remember(db, session, key)
        return {}

    def _decrypt(self, key: bytes, row) -> dict:
        return json.loads(_open(key, row["nonce"], row["data"], f"personal:{row['id']}"))

    def entries(self, db, session: str) -> list[dict]:
        """Listado sin contraseñas ni notas."""
        key = self._key(session)
        found = []
        for row in db.execute("SELECT * FROM personal_entries"):
            data = self._decrypt(key, row)
            found.append({"id": row["id"], "updated": row["updated_time"],
                          **{f: data.get(f, "") for f in ("title", "username", "url", "folder")}})
        return sorted(found, key=lambda e: (e["folder"].lower(), e["title"].lower()))

    def entry(self, db, session: str, entry_id: str) -> dict:
        key = self._key(session)
        row = db.execute("SELECT * FROM personal_entries WHERE id=?", (entry_id,)).fetchone()
        if not row:
            raise VaultError("no existe", 404)
        return {"id": row["id"], "updated": row["updated_time"], **self._decrypt(key, row)}

    def save(self, db, session: str, entry_id: str, values: dict) -> str:
        key = self._key(session)
        data = {name: str(values.get(name) or "")[:limit] for name, limit in FIELDS.items()}
        data["title"] = data["title"].strip()
        if not data["title"]:
            raise VaultError("pon un nombre a la entrada")
        if entry_id and not db.execute("SELECT 1 FROM personal_entries WHERE id=?", (entry_id,)).fetchone():
            raise VaultError("no existe", 404)
        entry_id = entry_id or str(uuid.uuid4())
        nonce, blob = _seal(key, json.dumps(data).encode(), f"personal:{entry_id}")
        db.execute("INSERT OR REPLACE INTO personal_entries VALUES (?,?,?,?)", (entry_id, nonce, blob, now()))
        return entry_id

    def delete(self, db, session: str, entry_id: str) -> None:
        self._key(session)
        if not db.execute("DELETE FROM personal_entries WHERE id=?", (entry_id,)).rowcount:
            raise VaultError("no existe", 404)
