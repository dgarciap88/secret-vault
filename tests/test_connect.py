import json

import httpx

from secretvault import connect as module
from secretvault import dpapi
from secretvault.cli import main
from secretvault.core import Vault
from secretvault.envfile import load_entries, make_file_value

from test_apps import put
from test_phase2 import session
from test_vault import url, vault  # noqa: F401  (fixtures)


def login(url, vault, app):
    stored = json.loads(module.client_file(vault, app).read_text(encoding="utf-8"))
    import base64
    credential = json.loads(dpapi.unprotect(base64.b64decode(stored["protected"]), module.ENTROPY))
    token = httpx.post(f"{url}/v1/auth/approle/login", json=credential).json()["auth"]["client_token"]
    return {"X-Vault-Token": token}, credential


def test_connect_and_own_secrets(vault, url):
    put(vault, "svc/a", {"TOKEN": "uno"})
    put(vault, "svc/b", {"cred.json": make_file_value("cred.json", b"{}")})
    put(vault, "svc/ajeno", {"OTRO": "x"})
    with vault.tx() as db:
        vault.create_app(db, "demo", [], [])
        vault.set_links(db, "demo", [{"path": "svc/a", "write": False, "aliases": {"TOKEN": "MI_TOKEN"}},
                                     {"path": "svc/b", "write": True, "aliases": {}}])
    web = session(vault, url)
    assert web.get("/api/apps").json()["apps"][0]["connected"] is False
    assert web.post("/api/apps/connect", json={"name": "demo"}).status_code == 200
    assert web.post("/api/apps/connect", json={"name": "nadie"}).status_code == 404
    assert web.get("/api/apps").json()["apps"][0]["connected"] is True

    headers, credential = login(url, vault, "demo")
    assert credential["secret_id"].encode() not in module.client_file(vault, "demo").read_bytes()
    secrets = httpx.get(f"{url}/v1/app/self/secrets", headers=headers).json()["data"]["secrets"]
    found = {s["variable"]: s for s in secrets}
    assert set(found) == {"MI_TOKEN", "cred.json"} and found["MI_TOKEN"]["value"] == "uno"
    assert found["cred.json"]["write"] and not found["MI_TOKEN"]["write"]
    assert httpx.get(f"{url}/v1/app/self/secrets", headers={"X-Vault-Token": "falso"}).status_code == 403

    assert web.post("/api/apps/remove", json={"name": "demo"}).status_code == 200
    assert not module.client_file(vault, "demo").exists()


def test_run_turns_file_names_into_variables(vault):
    put(vault, "svc/b", {"mi-token.json": make_file_value("mi-token.json", b"{}")})
    with vault.tx() as db:
        vault.create_app(db, "demo", [], [])
        vault.set_links(db, "demo", [{"path": "svc/b", "write": False, "aliases": {}}])
    assert [e["variable"] for e in load_entries(vault, [], "t", "demo")] == ["MI_TOKEN_JSON"]


def test_cli_connect(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETVAULT_HOME", str(tmp_path / "v"))
    v = Vault()
    v.initialize()
    assert main(["app", "create", "demo"]) == 0
    assert main(["app", "connect", "demo", "--url", "http://127.0.0.1:9999"]) == 0
    assert json.loads(module.client_file(v, "demo").read_text(encoding="utf-8"))["url"] == "http://127.0.0.1:9999"
    assert main(["app", "remove", "demo"]) == 0
    assert not module.client_file(v, "demo").exists()
