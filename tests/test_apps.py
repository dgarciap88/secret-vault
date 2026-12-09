import base64
import sys

import pytest

from secretvault import envfile
from secretvault.cli import main
from secretvault.core import Vault, VaultError
from secretvault.envfile import cleanup_runtime, is_file, load_variables, make_file_value, run_with_secrets

from test_phase2 import session
from test_vault import MARK, client_for, url, vault  # noqa: F401  (fixtures)


def put(vault, path, data):
    with vault.tx() as db:
        vault.write(db, path, data)


def link(vault, name, *links):
    with vault.tx() as db:
        if not any(a["name"] == name for a in vault.apps(db)):
            vault.create_app(db, name, [], [])
        vault.set_links(db, name, list(links))


def test_shared_secret_aliases_and_conflicts(vault):
    put(vault, "tienda", {"TOKEN": "uno"})
    put(vault, "otro", {"TOKEN": "dos"})
    link(vault, "a", {"path": "tienda"})
    link(vault, "b", {"path": "tienda", "aliases": {"TOKEN": "API_TOKEN"}})
    assert load_variables(vault, [], "t", "a") == {"TOKEN": "uno"}
    assert load_variables(vault, [], "t", "b") == {"API_TOKEN": "uno"}
    put(vault, "tienda", {"TOKEN": "nuevo"})
    assert load_variables(vault, [], "t", "a")["TOKEN"] == "nuevo"
    assert load_variables(vault, [], "t", "b")["API_TOKEN"] == "nuevo"
    link(vault, "a", {"path": "tienda"}, {"path": "otro"})
    with pytest.raises(VaultError):
        load_variables(vault, [], "t", "a")
    with pytest.raises(VaultError):
        link(vault, "a", {"path": "no-existe"})


def test_links_grant_api_access_and_follow_rename(vault, url):
    put(vault, "tienda/env", {"T": MARK})
    put(vault, "tienda/env", {"T": MARK + "2"})
    client = client_for(vault, url, name="panel", read=[], write=[])
    from hvac import exceptions
    read = lambda path: client.secrets.kv.v2.read_secret_version(path=path, raise_on_deleted_version=True)
    with pytest.raises(exceptions.Forbidden):
        read("tienda/env")
    link(vault, "panel", {"path": "tienda/env"})
    assert read("tienda/env")["data"]["data"]["T"] == MARK + "2"
    with pytest.raises(exceptions.Forbidden):
        client.secrets.kv.v2.create_or_update_secret(path="tienda/env", secret={"T": "x"})

    with vault.tx() as db:
        vault.rename(db, "tienda/env", "tienda")
        assert vault.read(db, "tienda", 1)[0] == {"T": MARK}
        assert vault.links(db, "panel")[0]["path"] == "tienda"
        assert vault.metadata(db, "tienda/env") is None
        vault.remove(db, "tienda")
        assert vault.links(db, "panel") == []


def test_files_are_delivered_removed_and_written_back(vault, monkeypatch, tmp_path):
    monkeypatch.setattr(envfile, "SYNC_SECONDS", 0.2)
    put(vault, "nube", {"TOKEN_FILE": make_file_value("token.json", b'{"v": 1}'), "OTHER": "x"})
    seen = tmp_path / "ruta.txt"
    script = (f"import os,pathlib,time; p=pathlib.Path(os.environ['TOKEN_FILE']); "
              f"assert p.name=='token.json' and p.read_text()=='{{\"v\": 1}}'; "
              f"pathlib.Path(r'{seen}').write_text(str(p)); p.write_text('{{\"v\": 2}}'); time.sleep(1)")

    link(vault, "solo-lee", {"path": "nube"})
    assert run_with_secrets(vault, [], ["--", sys.executable, "-c", script], "app:solo-lee", "solo-lee") == 0
    with vault.tx() as db:
        assert vault.metadata(db, "nube")["current_version"] == 1

    link(vault, "renueva", {"path": "nube", "write": True})
    assert run_with_secrets(vault, [], ["--", sys.executable, "-c", script], "app:renueva", "renueva") == 0
    assert not __import__("pathlib").Path(seen.read_text()).exists()
    with vault.tx() as db:
        data = vault.read(db, "nube")[0]
        assert vault.metadata(db, "nube")["current_version"] == 2
    assert base64.b64decode(data["TOKEN_FILE"]["content"]) == b'{"v": 2}' and data["OTHER"] == "x"


def test_cleanup_removes_only_dead_runs(vault):
    entries = [{"variable": "F", "value": make_file_value("a.pem", b"x"), "path": "p", "field": "F", "write": False}]
    alive = envfile.Files(vault, entries, "t")
    dead = envfile.Files(vault, entries, "t")
    dead.lock.close()
    cleanup_runtime(vault)
    assert alive.folder.exists() and not dead.folder.exists()
    alive.close()


def test_file_names_cannot_escape():
    for name in ("..\\..\\evil.exe", "../../x", "..", "C:\\a\\b.txt"):
        safe = envfile.file_name({"$file": name, "content": ""})
        assert "/" not in safe and "\\" not in safe and safe.strip(". ")


def test_cli_link_and_file(tmp_path, monkeypatch, capfd):
    monkeypatch.setenv("SECRETVAULT_HOME", str(tmp_path / "v"))
    Vault().initialize()
    cert = tmp_path / "cert.p12"
    cert.write_bytes(bytes(range(256)))
    assert main(["secret", "put", "certs", f"CERT=file:{cert}"]) == 0
    assert main(["app", "link", "web", "certs"]) == 0
    check = "import os,sys; sys.exit(0 if open(os.environ['CERT'],'rb').read()==bytes(range(256)) else 1)"
    assert main(["run", "--app", "web", "--", sys.executable, "-c", check]) == 0
    assert main(["run", "--app", "nadie", "--", sys.executable, "-c", check]) == 1
    capfd.readouterr()
    assert main(["app", "list"]) == 0
    assert "usa certs" in capfd.readouterr().out
    assert main(["app", "unlink", "web", "certs"]) == 0
    assert main(["run", "--app", "web", "--", sys.executable, "-c", check]) == 1


def test_web_apps_files_and_history(vault, url):
    web = session(vault, url)
    file = make_file_value("c.pem", b"CERT")
    saved = web.put("/api/secret", json={"path": "certs", "data": {"C": file}, "cas": 0,
                                         "description": "certificado", "expires": "2030-01-02"})
    assert saved.json() == {"version": 1, "access": []}
    assert web.put("/api/secret", json={"path": "x", "data": {"a": "b"}, "expires": "mañana"}).status_code == 400
    assert web.put("/api/secret", json={"path": "x", "data": {"C": {"$file": "a", "content": "%%"}}}).status_code == 400

    assert web.post("/api/apps", json={"name": "web"}).status_code == 200
    assert web.post("/api/apps/links", json={"name": "web", "links": [{"path": "certs"}]}).status_code == 200

    detail = web.get("/api/secret", params={"path": "certs"}).json()
    assert detail["fields"] == [{"name": "C", "file": "c.pem"}]
    assert detail["description"] == "certificado" and detail["access"] == [{"name": "web", "read": True, "write": False}]
    assert web.get("/api/secrets").json()["secrets"][0]["apps"] == ["web"]
    assert is_file(web.post("/api/secret/reveal", json={"path": "certs"}).json()["data"]["C"])

    web.put("/api/secret", json={"path": "certs", "data": {"C": "otra"}, "cas": 1})
    assert web.post("/api/secret/restore", json={"path": "certs", "version": 1}).json() == {"version": 3}
    assert web.post("/api/secret/rename", json={"path": "certs", "to": "tls"}).json() == {"path": "tls"}
    assert web.post("/api/parse-env", json={"text": "A=1"}).json() == {"data": {"A": "1"}}
    assert web.get("/api/audit").json()["broken"] is None
