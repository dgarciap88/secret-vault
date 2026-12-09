import json
import os
import sys

import httpx
import pytest

from secretvault.cli import main
from secretvault.core import Vault, VaultError
from secretvault.envfile import import_env, load_variables, parse_env

from test_vault import MARK, url, vault  # noqa: F401  (fixtures)


def test_parse_env():
    text = '# c\n\nA=1\nexport B="dos palabras"\nC=\'x=y\'\nD=\n'
    assert parse_env(text) == {"A": "1", "B": "dos palabras", "C": "x=y", "D": ""}
    for bad in ('A="sin cerrar', f"{MARK}"):
        with pytest.raises(VaultError) as error:
            parse_env(bad)
        assert MARK not in str(error.value)


def test_import_env_and_run(tmp_path, monkeypatch, capfd):
    monkeypatch.setenv("SECRETVAULT_HOME", str(tmp_path / "v"))
    Vault().initialize()
    env = tmp_path / ".env"
    env.write_text(f"TOKEN_X={MARK}\n", encoding="utf-8")
    assert main(["import-env", str(env), "app/env"]) == 0
    assert main(["import-env", str(env), "app/env"]) == 1
    assert main(["import-env", str(env), "app/env", "--force"]) == 0
    assert MARK not in "".join(capfd.readouterr())
    assert env.exists()

    check = f"import os,sys; sys.exit(7 if os.environ['TOKEN_X']=='{MARK}' else 1)"
    assert main(["run", "--secret", "app/env", "--", sys.executable, "-c", check]) == 7
    assert main(["run", "--secret", "no/existe", "--", sys.executable, "-c", check]) == 1
    assert "TOKEN_X" not in os.environ


def test_import_keeps_audit(vault, tmp_path):
    env = tmp_path / ".env"
    env.write_text("A=1\n", encoding="utf-8")
    import_env(vault, env, "a/env", "test")
    assert load_variables(vault, ["a/env"], "test") == {"A": "1"}
    with vault.tx() as db:
        assert [e["operation"] for e in vault.audit_entries(db)] == ["import-env", "run"]
        assert vault.audit_verify(db) is None


def session(vault, url):
    with vault.tx() as db:
        code = vault.ui_code(db)
    response = httpx.post(f"{url}/api/session", json={"code": code})
    assert response.status_code == 200
    assert httpx.post(f"{url}/api/session", json={"code": code}).status_code == 401  # un solo uso
    return httpx.Client(base_url=url, headers={"Authorization": f"Bearer {response.json()['token']}"})


def test_ui_requires_session(vault, url):
    for method, route in (("GET", "secrets"), ("GET", "apps"), ("GET", "audit"), ("POST", "secret/reveal"),
                          ("PUT", "secret"), ("POST", "apps"), ("POST", "backup")):
        assert httpx.request(method, f"{url}/api/{route}", json={}).status_code == 401, route
    page = httpx.get(url)
    assert page.status_code == 200 and "default-src 'self'" in page.headers["content-security-policy"]
    assert httpx.get(f"{url}/app.js").status_code == 200
    assert httpx.get(f"{url}/..%2Fcore.py").status_code == 404
    assert httpx.get(url, headers={"Host": "evil.example"}).status_code == 403


def test_ui_flow(vault, url):
    web = session(vault, url)
    assert web.put("/api/secret", json={"path": "tienda/env", "data": {"T": MARK}, "cas": 0}).json() == {"version": 1, "access": []}
    assert web.put("/api/secret", json={"path": "tienda/env", "data": {"T": "x"}, "cas": 0}).status_code == 400
    created = web.post("/api/apps", json={"name": "tienda", "read": ["tienda/*"]}).json()
    assert created["secret_id"]

    detail = web.get("/api/secret", params={"path": "tienda/env"})
    assert MARK not in detail.text
    assert detail.json()["fields"] == [{"name": "T", "file": None}]
    assert detail.json()["access"] == [{"name": "tienda", "read": True, "write": False}]
    assert web.post("/api/secret/reveal", json={"path": "tienda/env"}).json()["data"] == {"T": MARK}

    web.post("/api/secret/delete", json={"path": "tienda/env"})
    assert web.get("/api/secrets").json()["secrets"][0]["deleted"]
    web.post("/api/secret/undelete", json={"path": "tienda/env"})
    assert web.post("/api/backup").json()["file"].endswith(".db")

    audit = web.get("/api/audit")
    assert audit.json()["broken"] is None and MARK not in audit.text
    assert created["secret_id"] not in audit.text
    assert any(e["operation"] == "web secret/reveal" for e in audit.json()["entries"])

    web.post("/api/logout")
    assert web.get("/api/secrets").status_code == 401


TEST_PASSWORD = "clave-de-prueba-web"


def test_ui_password(vault, url):
    assert httpx.get(f"{url}/api/session").json() == {"password_set": False}
    login = lambda value: httpx.post(f"{url}/api/session", json={"password": value})
    assert login(TEST_PASSWORD).status_code == 401
    with vault.tx() as db:
        with pytest.raises(VaultError):
            vault.ui_set_password(db, "corta")
        vault.ui_set_password(db, TEST_PASSWORD)
    assert httpx.get(f"{url}/api/session").json() == {"password_set": True}

    token = login(TEST_PASSWORD).json()["token"]
    header = {"Authorization": f"Bearer {token}"}
    assert httpx.get(f"{url}/api/secrets", headers=header).status_code == 200
    for file in vault.dir.rglob("*"):
        if file.is_file():
            assert TEST_PASSWORD.encode() not in file.read_bytes()

    with vault.tx() as db:  # cambiarla cierra las sesiones
        vault.ui_set_password(db, TEST_PASSWORD + "-2")
    assert httpx.get(f"{url}/api/secrets", headers=header).status_code == 401


def test_ui_password_lockout(vault, url, monkeypatch):
    with vault.tx() as db:
        vault.ui_set_password(db, TEST_PASSWORD)
    login = lambda value: httpx.post(f"{url}/api/session", json={"password": value}).status_code
    assert [login("mala") for _ in range(5)] == [401] * 5
    assert login(TEST_PASSWORD) == 429
    monkeypatch.setattr("secretvault.core.LOGIN_LOCK", 0)
    assert login(TEST_PASSWORD) == 200


def test_existing_vault_gets_new_table(vault):
    with vault.tx() as db:
        db.execute("DROP TABLE ui_access")
    fresh = Vault(vault.dir)
    assert fresh.unseal()
    with fresh.tx() as db:
        assert fresh.ui_login(db, fresh.ui_code(db))
