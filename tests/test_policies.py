import sys

import pytest
from hvac import exceptions

from secretvault import governance
from secretvault.cli import main
from secretvault.core import PRESETS, Vault, VaultError, clean_tags
from secretvault.envfile import load_variables

from test_apps import put
from test_phase2 import session
from test_vault import MARK, client_for, url, vault  # noqa: F401  (fixtures)


def tag(vault, path, *tags):
    with vault.tx() as db:
        meta = vault.metadata(db, path)["custom_metadata"] or {}
        vault.set_metadata(db, path, {"custom_metadata": {**meta, "tags": list(tags)}})


def policy(vault, name, app=None, **rule):
    with vault.tx() as db:
        vault.save_policy(db, name, "", [rule])
        if app:
            vault.set_app_policies(db, app, vault.app_policy_names(db, app) + [name])


def app(vault, url, name):
    return client_for(vault, url, name=name, read=[], write=[])


def test_tags_are_validated():
    assert clean_tags([" Tienda ", "equipo-a", "tienda"]) == ["equipo-a", "tienda"]
    for bad in (["con espacio"], ["x" * 40], ["-raiz"], [f"t{i}" for i in range(11)]):
        with pytest.raises(VaultError):
            clean_tags(bad)


def test_tag_policy_reader_cannot_write(vault, url):
    put(vault, "tienda/api", {"T": MARK})
    put(vault, "web/db", {"T": "otro"})
    tag(vault, "tienda/api", "tienda")
    client = app(vault, url, "lectora")
    kv = client.secrets.kv.v2
    with pytest.raises(exceptions.Forbidden):
        kv.read_secret_version(path="tienda/api", raise_on_deleted_version=True)

    policy(vault, "leer-tienda", "lectora", tag="tienda", capabilities=PRESETS["lector"])
    assert kv.read_secret_version(path="tienda/api", raise_on_deleted_version=True)["data"]["data"]["T"] == MARK
    assert kv.read_secret_metadata(path="tienda/api")["data"]["current_version"] == 1
    for denied in (
        lambda: kv.read_secret_version(path="web/db", raise_on_deleted_version=True),
        lambda: kv.create_or_update_secret(path="tienda/api", secret={"T": "x"}),
        lambda: kv.delete_latest_version_of_secret(path="tienda/api"),
        lambda: kv.destroy_secret_versions(path="tienda/api", versions=[1]),
    ):
        with pytest.raises(exceptions.Forbidden):
            denied()

    # La lista solo enseña lo que se puede leer.
    put(vault, "tienda/otro", {"T": "1"})
    assert kv.list_secrets(path="tienda")["data"]["keys"] == ["api"]


def test_rotator_updates_but_cannot_delete_and_changes_apply_at_once(vault, url):
    put(vault, "tienda/api", {"T": "viejo"})
    tag(vault, "tienda/api", "tienda")
    client = app(vault, url, "rotadora")
    kv = client.secrets.kv.v2
    policy(vault, "rotar-tienda", "rotadora", tag="tienda", capabilities=PRESETS["rotador"])
    kv.create_or_update_secret(path="tienda/api", secret={"T": "nuevo"})
    assert kv.read_secret_version(path="tienda/api", raise_on_deleted_version=True)["data"]["data"]["T"] == "nuevo"
    with pytest.raises(exceptions.Forbidden):
        kv.delete_latest_version_of_secret(path="tienda/api")
    with pytest.raises(exceptions.Forbidden):  # un secreto nuevo no tiene etiquetas: lo crea quien tenga ruta
        kv.create_or_update_secret(path="tienda/creado", secret={"T": "x"})

    policy(vault, "rotar-tienda", tag="tienda", capabilities=PRESETS["gestor"])  # editar la política conserva a la app
    kv.delete_latest_version_of_secret(path="tienda/api")
    with vault.tx() as db:
        assert vault.app_policy_names(db, "rotadora") == ["rotar-tienda"]

    tag(vault, "tienda/api", "otra")  # quitarle la etiqueta le quita el acceso al instante, con el mismo token
    with pytest.raises(exceptions.Forbidden):
        kv.read_secret_version(path="tienda/api", raise_on_deleted_version=True)
    with vault.tx() as db:
        vault.remove_policy(db, "rotar-tienda")
        assert vault.app_policy_names(db, "rotadora") == []


def test_path_policy_and_expansion(vault, url):
    put(vault, "db/prod", {"T": "1"})
    put(vault, "db/test", {"T": "2"})
    put(vault, "web/x", {"T": "3"})
    client = app(vault, url, "bd")
    policy(vault, "bd-lectura", "bd", path="db/*", capabilities=PRESETS["lector"])
    kv = client.secrets.kv.v2
    assert sorted(kv.list_secrets(path="db")["data"]["keys"]) == ["prod", "test"]
    assert kv.read_secret_version(path="db/test", raise_on_deleted_version=True)
    with pytest.raises(exceptions.Forbidden):
        kv.read_secret_version(path="web/x", raise_on_deleted_version=True)


def test_policy_validation(vault):
    with vault.tx() as db:
        for bad in ([], [{"tag": "a", "path": "b", "capabilities": ["read"]}], [{"tag": "a", "capabilities": []}],
                    [{"path": "a/../b", "capabilities": ["read"]}], [{"tag": "Mala Etiqueta", "capabilities": ["read"]}]):
            with pytest.raises(VaultError):
                vault.save_policy(db, "p", "", bad)
        with pytest.raises(VaultError):
            vault.save_policy(db, "Nombre Malo", "", [{"tag": "a", "capabilities": ["read"]}])
        with pytest.raises(VaultError):
            vault.set_app_policies(db, "no-existe", [])


def test_run_delivers_policy_secrets(vault):
    put(vault, "tienda/env", {"TIENDA_TOKEN": "t"})
    put(vault, "gone/env", {"GONE": "x"})
    tag(vault, "tienda/env", "tienda")
    tag(vault, "gone/env", "tienda")
    with vault.tx() as db:
        vault.create_app(db, "panel", [], [])
        vault.set_app_policies(db, "panel", [])
        vault.set_deleted(db, "gone/env", None, True)
    policy(vault, "tienda-lector", "panel", tag="tienda", capabilities=PRESETS["lector"])
    assert load_variables(vault, [], "t", "panel") == {"TIENDA_TOKEN": "t"}  # el borrado se ignora sin fallar


def test_governance_counts_tag_users(vault):
    put(vault, "tienda/env", {"A": "1"})
    tag(vault, "tienda/env", "tienda")
    with vault.tx() as db:
        vault.create_app(db, "panel", [], [])
    policy(vault, "tienda-lector", "panel", tag="tienda", capabilities=PRESETS["lector"])
    kinds = {(f["kind"], f["target"]) for f in governance.report(vault, vault._connect())["findings"]}
    assert ("orphan", "tienda/env") not in kinds


def test_web_policies_and_tags(vault, url):
    web = session(vault, url)
    saved = web.put("/api/secret", json={"path": "tienda/env", "data": {"A": "1"}, "cas": 0, "tags": ["Tienda", "equipo-a"]})
    assert saved.status_code == 200
    assert web.put("/api/secret", json={"path": "x", "data": {"A": "1"}, "tags": ["mala etiqueta"]}).status_code == 400
    listing = web.get("/api/secrets").json()
    assert listing["secrets"][0]["tags"] == ["equipo-a", "tienda"] and listing["tags"] == {"equipo-a": 1, "tienda": 1}
    assert web.get("/api/secret", params={"path": "tienda/env"}).json()["tags"] == ["equipo-a", "tienda"]

    rule = [{"tag": "tienda", "capabilities": ["read", "list"]}]
    assert web.post("/api/policies", json={"name": "leer-tienda", "description": "d", "rules": rule}).status_code == 200
    assert web.post("/api/policies", json={"name": "mala", "rules": []}).status_code == 400
    web.post("/api/apps", json={"name": "panel"})
    assert web.post("/api/apps/links", json={"name": "panel", "links": [], "policies": ["leer-tienda"]}).status_code == 200
    assert web.post("/api/apps/links", json={"name": "panel", "links": [], "policies": ["no-existe"]}).status_code == 404
    listing = web.get("/api/policies").json()
    assert listing["policies"][0]["apps"] == ["panel"] and listing["presets"]["lector"] == ["read", "list"]
    assert web.get("/api/secret", params={"path": "tienda/env"}).json()["access"] == [
        {"name": "panel", "read": True, "write": False}]
    assert web.get("/api/secrets").json()["secrets"][0]["apps"] == ["panel"]
    assert web.post("/api/policies/remove", json={"name": "leer-tienda"}).status_code == 200
    assert web.get("/api/secrets").json()["secrets"][0]["apps"] == []


def test_cli_policies_and_tags(tmp_path, monkeypatch, capfd):
    monkeypatch.setenv("SECRETVAULT_HOME", str(tmp_path / "v"))
    Vault().initialize()
    assert main(["secret", "put", "tienda/env", "T=1"]) == 0
    assert main(["secret", "tag", "tienda/env", "tienda", "prod"]) == 0
    assert main(["policy", "create", "leer-tienda", "--tag", "tienda", "--preset", "lector"]) == 0
    assert main(["app", "link", "panel", "tienda/env"]) == 0
    assert main(["app", "grant", "panel", "leer-tienda"]) == 0
    assert main(["app", "grant", "panel", "no-existe"]) == 1
    capfd.readouterr()
    assert main(["policy", "list"]) == 0 and main(["app", "list"]) == 0
    out = capfd.readouterr().out
    assert "etiqueta tienda: read, list" in out and "políticas: leer-tienda" in out
    check = "import os,sys; sys.exit(0 if os.environ['T']=='1' else 1)"
    assert main(["run", "--app", "panel", "--", sys.executable, "-c", check]) == 0
    assert main(["app", "revoke", "panel", "leer-tienda"]) == 0
    assert main(["secret", "tag", "tienda/env"]) == 0
    assert main(["policy", "remove", "leer-tienda"]) == 0
