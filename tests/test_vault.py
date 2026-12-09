"""Pruebas de extremo a extremo: servidor real, cliente hvac real, DPAPI real."""

import socket
import threading
import time

import httpx
import hvac
import pytest
import uvicorn
from hvac import exceptions

from secretvault.api import create_app
from secretvault.cli import main
from secretvault.core import Vault, VaultError, allowed, build_rules

MARK = "valor-muy-secreto-123"


@pytest.fixture
def vault(tmp_path):
    v = Vault(tmp_path / "data")
    v.recovery = v.initialize()
    return v


def start(v):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(
        create_app(v), host="127.0.0.1", port=port, http="h11", log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.02)
    return server, thread, f"http://127.0.0.1:{port}"


@pytest.fixture
def url(vault):
    server, thread, address = start(vault)
    yield address
    server.should_exit = True
    thread.join(5)


def client_for(vault, url, name="tienda", read=("tienda/*",), write=("tienda/*",)):
    with vault.tx() as db:
        role_id, secret_id = vault.create_app(db, name, list(read), list(write))
    client = hvac.Client(url=url)
    client.auth.approle.login(role_id=role_id, secret_id=secret_id)
    return client


def test_hvac_kv_v2_cycle(vault, url):
    client = client_for(vault, url)
    kv = client.secrets.kv.v2
    assert client.is_authenticated()
    assert client.sys.is_initialized() and not client.sys.is_sealed()

    kv.create_or_update_secret(path="tienda/api", secret={"token": MARK, "user": "a"})
    kv.create_or_update_secret(path="tienda/api", secret={"token": "v2", "user": "a"})
    read = lambda **kw: kv.read_secret_version(path="tienda/api", raise_on_deleted_version=True, **kw)["data"]
    assert read()["data"]["token"] == "v2"
    assert read(version=1)["data"]["token"] == MARK

    kv.patch(path="tienda/api", secret={"extra": "x"})
    assert read()["data"] == {"token": "v2", "user": "a", "extra": "x"}
    assert kv.list_secrets(path="tienda")["data"]["keys"] == ["api"]
    assert kv.read_secret_metadata(path="tienda/api")["data"]["current_version"] == 3

    kv.delete_latest_version_of_secret(path="tienda/api")
    with pytest.raises(exceptions.InvalidPath):
        read()
    kv.undelete_secret_versions(path="tienda/api", versions=[3])
    assert read()["data"]["extra"] == "x"

    with pytest.raises(exceptions.InvalidRequest):
        kv.create_or_update_secret(path="tienda/api", secret={"token": "no"}, cas=1)


def test_http_patch_merges_and_removes(vault, url):
    client = client_for(vault, url)
    client.secrets.kv.v2.create_or_update_secret(path="tienda/p", secret={"a": "1", "b": "2"})
    response = httpx.patch(f"{url}/v1/secret/data/tienda/p", json={"data": {"a": None, "c": "3"}},
                           headers={"X-Vault-Token": client.token})
    assert response.status_code == 200
    got = client.secrets.kv.v2.read_secret_version(path="tienda/p", raise_on_deleted_version=True)
    assert got["data"]["data"] == {"b": "2", "c": "3"}


def test_permissions(vault, url):
    owner = client_for(vault, url)
    owner.secrets.kv.v2.create_or_update_secret(path="tienda/api", secret={"k": "v"})
    reader = client_for(vault, url, name="reader", read=["tienda/api"], write=[])
    other = client_for(vault, url, name="other", read=["web/*"], write=[])

    assert reader.secrets.kv.v2.read_secret_version(path="tienda/api", raise_on_deleted_version=True)
    for attempt in (
        lambda: reader.secrets.kv.v2.create_or_update_secret(path="tienda/api", secret={"k": "x"}),
        lambda: other.secrets.kv.v2.read_secret_version(path="tienda/api", raise_on_deleted_version=True),
        lambda: other.secrets.kv.v2.list_secrets(path="tienda"),
        lambda: owner.secrets.kv.v2.destroy_secret_versions(path="tienda/api", versions=[1]),
        lambda: owner.secrets.kv.v2.delete_metadata_and_all_versions(path="tienda/api"),
    ):
        with pytest.raises(exceptions.Forbidden):
            attempt()


def test_prefix_does_not_leak_to_siblings():
    rules = build_rules(["tienda/*"], [])
    assert allowed(rules, "secret/data/tienda/a", "read")
    assert not allowed(rules, "secret/data/tienda-admin/a", "read")
    for bad in ("a/../b", "a//b", "a*", ""):
        with pytest.raises(VaultError):
            build_rules([bad], [])


def test_tokens_revoke_renew_and_rotation(vault, url):
    client = client_for(vault, url)
    assert client.auth.token.lookup_self()["data"]["ttl"] > 3500
    assert client.auth.token.renew_self(increment=10 ** 9)["auth"]["lease_duration"] <= 24 * 3600
    token = client.token
    with vault.tx() as db:
        vault.rotate_app(db, "tienda")
    assert not hvac.Client(url=url, token=token).is_authenticated()

    second = client_for(vault, url, name="second")
    second.auth.token.revoke_self()
    assert not second.is_authenticated()
    with pytest.raises(exceptions.InvalidRequest):
        hvac.Client(url=url).auth.approle.login(role_id="x", secret_id="y")


def test_expired_token(vault, url):
    client = client_for(vault, url)
    with vault.tx() as db:
        db.execute("UPDATE tokens SET expires=0")
    assert not client.is_authenticated()


def test_nothing_secret_in_clear_on_disk(vault, url):
    client = client_for(vault, url)
    client.secrets.kv.v2.create_or_update_secret(path="tienda/api", secret={"token": MARK})
    vault.backup()
    for file in vault.dir.rglob("*"):
        if file.is_file():
            content = file.read_bytes()
            assert MARK.encode() not in content, file
            assert client.token.encode() not in content, file
            assert vault._key not in content, file


def test_audit_records_and_detects_tampering(vault, url):
    client = client_for(vault, url)
    client.secrets.kv.v2.create_or_update_secret(path="tienda/api", secret={"token": MARK})
    with pytest.raises(exceptions.Forbidden):
        client.secrets.kv.v2.read_secret_version(path="web/x", raise_on_deleted_version=True)
    with vault.tx() as db:
        entries = vault.audit_entries(db)
        assert any(e["status"] == 403 and e["actor"] == "tienda" for e in entries)
        assert MARK not in str(entries)
        assert vault.audit_verify(db) is None
        db.execute("UPDATE audit SET actor='otro' WHERE id=2")
        assert vault.audit_verify(db) == 2


def test_recovery_and_restore(vault, tmp_path):
    with vault.tx() as db:
        vault.write(db, "a/b", {"k": MARK})
    copy = vault.backup()

    other = Vault(tmp_path / "other-pc")
    other.restore(copy)
    assert not other.unseal()
    with pytest.raises(VaultError):
        other.recover("AAAA-BBBB")
    other.recover(vault.recovery.lower())
    with other.tx() as db:
        assert other.read(db, "a/b")[0] == {"k": MARK}


def test_restore_rejects_other_files(vault, tmp_path):
    junk = tmp_path / "junk.db"
    junk.write_text("esto no es una base de datos")
    with pytest.raises(VaultError):
        vault.restore(junk)
    assert vault.initialized


def test_uninitialized_server_then_init_without_restart(tmp_path):
    v = Vault(tmp_path / "later")
    server, thread, url = start(v)
    try:
        assert httpx.get(f"{url}/v1/sys/health").status_code == 501
        assert httpx.get(f"{url}/v1/sys/health?uninitcode=200").status_code == 200
        assert httpx.get(f"{url}/v1/secret/data/a").status_code == 503
        Vault(v.dir).initialize()
        assert httpx.get(f"{url}/v1/sys/health").status_code == 200
        assert httpx.get(f"{url}/v1/secret/data/a").status_code == 403
    finally:
        server.should_exit = True
        thread.join(5)


def test_foreign_host_header_is_rejected(url):
    assert httpx.get(f"{url}/v1/sys/health", headers={"Host": "evil.example"}).status_code == 403


def test_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SECRETVAULT_HOME", str(tmp_path / "cli"))
    assert main(["init"]) == 1  # sin terminal no se muestra la clave de recuperación
    Vault().initialize()
    assert main(["secret", "put", "web/db", "password=abc"]) == 0
    capsys.readouterr()
    assert main(["secret", "get", "web/db", "--field", "password"]) == 0
    assert capsys.readouterr().out.strip() == "abc"
    assert main(["app", "create", "web", "--read", "web/*"]) == 0
    assert main(["app", "list"]) == 0
    assert main(["audit"]) == 0
    assert main(["audit", "--verify"]) == 0
    assert main(["backup"]) == 0
    assert main(["secret", "get", "no/existe"]) == 1
