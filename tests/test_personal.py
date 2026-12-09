from secretvault import personal as module
from secretvault.core import Vault

from test_phase2 import TEST_PASSWORD, session
from test_vault import MARK, url, vault  # noqa: F401  (fixtures)

PERSONAL = "clave-personal-de-prueba"


def test_personal_section(vault, url, monkeypatch):
    web = session(vault, url)
    with vault.tx() as db:
        db.execute("INSERT OR REPLACE INTO meta VALUES ('ui_password', ?)",
                   (b"s" * 16 + vault._scrypt(TEST_PASSWORD, b"s" * 16),))
    assert web.get("/api/personal").json()["exists"] is False
    assert web.post("/api/personal/setup", json={"password": "corta"}).status_code == 400
    assert web.post("/api/personal/setup", json={"password": TEST_PASSWORD}).status_code == 400  # igual que la de la web
    made = web.post("/api/personal/setup", json={"password": PERSONAL})
    assert made.status_code == 200, made.text
    recovery = made.json()["recovery"]
    assert web.post("/api/personal/setup", json={"password": PERSONAL}).status_code == 409

    saved = web.put("/api/personal/entry", json={"title": f"banco {MARK}", "username": "yo", "password": MARK,
                                                 "notes": "nota", "folder": "casa"})
    entry_id = saved.json()["id"]
    listing = web.get("/api/personal/entries").json()["entries"]
    assert listing[0]["title"].startswith("banco") and "password" not in listing[0]
    assert web.post("/api/personal/reveal", json={"id": entry_id}).json()["password"] == MARK
    assert web.put("/api/personal/entry", json={"id": entry_id, "title": "banco", "password": "otra"}).status_code == 200
    assert web.post("/api/personal/reveal", json={"id": entry_id}).json()["password"] == "otra"
    assert web.put("/api/personal/entry", json={"title": " "}).status_code == 400

    # En disco no hay nada legible y la auditoría solo guarda identificadores.
    for file in vault.dir.glob("vault.db*"):
        assert MARK.encode() not in file.read_bytes()
    with vault.tx() as db:
        assert not any(MARK in e["path"] for e in vault.audit_entries(db, 500))
        assert vault.list_keys(db) == []  # no aparece como secreto

    # Otra sesión web no la hereda; cerrar y la inactividad la bloquean; un fallo no cierra la sesión web.
    other = session(vault, url)
    assert other.get("/api/personal/entries").status_code == 423
    web.post("/api/personal/lock", json={})
    assert web.get("/api/personal/entries").status_code == 423
    assert web.post("/api/personal/unlock", json={"password": "mala-mala-mala"}).status_code == 403
    assert web.post("/api/personal/unlock", json={"password": PERSONAL}).status_code == 200
    monkeypatch.setattr(module, "IDLE", -1)
    assert web.get("/api/personal/entries").status_code == 423
    monkeypatch.setattr(module, "IDLE", 600)

    # Recuperación: contraseña nueva, las entradas siguen.
    assert web.post("/api/personal/recover", json={"code": "AAAA", "password": "otra-clave-larga"}).status_code == 403
    assert web.post("/api/personal/recover", json={"code": recovery, "password": "otra-clave-larga"}).status_code == 200
    assert web.post("/api/personal/unlock", json={"password": PERSONAL}).status_code == 403
    assert web.get("/api/personal/entries").json()["entries"][0]["title"] == "banco"
    assert web.post("/api/personal/delete", json={"id": entry_id}).status_code == 200
    assert web.get("/api/personal/entries").json()["entries"] == []


def test_personal_lockout_and_not_in_vault_api(vault, url):
    web = session(vault, url)
    web.post("/api/personal/setup", json={"password": PERSONAL})
    web.post("/api/personal/lock", json={})
    codes = [web.post("/api/personal/unlock", json={"password": f"mala-numero-{i}"}).status_code for i in range(6)]
    assert codes == [403] * 5 + [429]
    assert web.get("/v1/personal").status_code in (403, 404)
