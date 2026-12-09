import math
from datetime import date, timedelta

import pytest

from secretvault import governance
from secretvault.core import VaultError
from secretvault.generate import GenerateError, LOWER, SYMBOLS, UPPER, DIGITS, generate, rating

from test_apps import link, put
from test_phase2 import session
from test_vault import url, vault  # noqa: F401  (fixtures)


def test_generator_complexity_and_entropy():
    made = generate({"kind": "password", "length": 24, "lower": True, "upper": True, "digits": True, "symbols": True})
    value = made["value"]
    assert len(value) == 24
    assert any(c in LOWER for c in value) and any(c in UPPER for c in value)
    assert any(c in DIGITS for c in value) and any(c in SYMBOLS for c in value)
    assert made["entropy_bits"] == round(24 * math.log2(26 + 26 + 10 + len(SYMBOLS)), 1)
    assert made["rating"] == "muy fuerte"

    assert generate({"kind": "hex", "length": 32})["entropy_bits"] == 128
    token = generate({"kind": "token", "length": 43})
    assert token["entropy_bits"] == 258 and token["rating"] == "muy fuerte"
    assert len({generate({"kind": "token", "length": 20})["value"] for _ in range(50)}) == 50

    plain = generate({"kind": "password", "length": 40, "upper": True, "digits": True, "avoid_ambiguous": True})
    assert not set(plain["value"]) & set("O0Il1|")
    assert plain["entropy_bits"] == round(40 * math.log2(24 + 8), 1)
    assert [rating(b) for b in (40, 70, 100, 200)] == ["débil", "aceptable", "fuerte", "muy fuerte"]


@pytest.mark.parametrize("options", [
    {"kind": "password", "length": 7, "lower": True}, {"kind": "password", "length": 300, "lower": True},
    {"kind": "password", "length": 16}, {"kind": "nuevo", "length": 16},
    {"kind": "password", "length": 8, "lower": True, "upper": True, "digits": True, "symbols": True} | {"length": 3}])
def test_generator_rejects_bad_options(options):
    with pytest.raises(GenerateError):
        generate(options)


def kinds(vault):
    with vault.tx() as db:
        return {f["kind"]: f for f in governance.report(vault, db)["findings"]}


def test_governance_findings(vault):
    put(vault, "viejo", {"A": "1"})
    put(vault, "caducado", {"A": "1"})
    put(vault, "pronto", {"A": "1"})
    link(vault, "app", {"path": "viejo"}, {"path": "caducado"})
    with vault.tx() as db:
        vault.create_app(db, "vacia", [], [])
        vault.set_metadata(db, "caducado", {"custom_metadata": {"expires": (date.today() - timedelta(days=3)).isoformat()}})
        vault.set_metadata(db, "pronto", {"custom_metadata": {"expires": (date.today() + timedelta(days=5)).isoformat()}})
        db.execute("UPDATE versions SET created_time='2020-01-01T00:00:00.000000Z' WHERE path='viejo'")
        db.execute("UPDATE secrets SET created_time='2020-01-01T00:00:00.000000Z' WHERE path='viejo'")

    # Por defecto, rotación y «sin uso» están desactivadas: solo avisa lo que tiene fecha propia.
    default = {(f["kind"], f["target"]) for f in governance.report(vault, vault._connect())["findings"]}
    assert not any(k in ("stale", "unused") for k, _ in default)
    assert ("expired", "caducado") in default and ("expiring", "pronto") in default

    with vault.tx() as db:
        governance.set_policy(db, {"rotate_days": 180, "unused_days": 90})
    found = {(f["kind"], f["target"]) for f in governance.report(vault, vault._connect())["findings"]}
    assert ("stale", "viejo") in found and ("unused", "viejo") in found
    assert ("orphan", "pronto") in found and ("orphan", "viejo") not in found
    assert ("app-empty", "vacia") in found and not any(k == "app-broad" for k, _ in found)
    assert ("no-backup", "") in found and ("no-password", "") in found
    assert not any(k == "no-description" for k, _ in found)

    with vault.tx() as db:  # una app con permiso de escritura sobre todo se avisa y deja de haber huérfanos
        vault.create_app(db, "todo", [], ["*"])
    found = {(f["kind"], f["target"]) for f in governance.report(vault, vault._connect())["findings"]}
    assert ("app-broad", "todo") in found and not any(k == "orphan" for k, _ in found)

    with vault.tx() as db:  # leer el secreto lo saca de «sin uso»; la política puede exigir descripción
        vault.audit(db, "app:app", "run", "viejo")
        governance.set_policy(db, {"require_description": True, "rotate_days": 3000, "unused_days": 90})
    found = {(f["kind"], f["target"]) for f in governance.report(vault, vault._connect())["findings"]}
    assert ("unused", "viejo") not in found and ("stale", "viejo") not in found
    assert ("no-description", "pronto") in found


def test_rotation_can_be_set_per_secret(vault):
    put(vault, "propio", {"A": "1"})
    put(vault, "exento", {"A": "1"})
    put(vault, "global", {"A": "1"})
    with vault.tx() as db:
        for path in ("propio", "exento", "global"):
            db.execute("UPDATE versions SET created_time='2026-01-01T00:00:00.000000Z' WHERE path=?", (path,))
        vault.set_metadata(db, "propio", {"custom_metadata": {"rotate_days": 30}})
        vault.set_metadata(db, "exento", {"custom_metadata": {"rotate_days": 0}})
    stale = lambda: {f["target"] for f in governance.report(vault, vault._connect())["findings"] if f["kind"] == "stale"}
    assert stale() == {"propio"}  # política global desactivada: solo el que la pidió
    with vault.tx() as db:
        governance.set_policy(db, {"rotate_days": 60})
    assert stale() == {"propio", "global"}  # el 0 exime al secreto aunque la global esté activa


def test_policy_validation(vault):
    with vault.tx() as db:
        with pytest.raises(VaultError):
            governance.set_policy(db, {"rotate_days": 3})
        assert governance.set_policy(db, {"rotate_days": 0, "backup_days": 0})["backup_days"] == 0
        with pytest.raises(ValueError):
            governance.set_policy(db, {"warn_days": "mucho"})
        assert governance.set_policy(db, {"backup_days": 7})["backup_days"] == 7
        assert governance.get_policy(db)["backup_days"] == 7


def test_web_dashboard_governance_and_generate(vault, url):
    web = session(vault, url)
    put(vault, "tienda", {"A": "1"})
    link(vault, "panel", {"path": "tienda"})
    with vault.tx() as db:
        vault.audit(db, "app:panel", "run", "tienda")
    vault.backup()

    board = web.get("/api/dashboard").json()
    assert board["counts"] == {"secrets": 1, "versions": 1, "apps": 1}
    assert board["state"]["audit_ok"] and board["state"]["backup"]
    assert board["top"] == [{"path": "tienda", "reads": 1}]
    assert len(board["activity"]) == 14 and board["activity"][-1]["apps"] >= 1
    assert board["apps"][0]["name"] == "panel" and board["apps"][0]["last_used"]

    assert web.put("/api/governance", json={"rotate_days": 30, "require_description": True}).json()["policy"]["rotate_days"] == 30
    assert web.put("/api/governance", json={"rotate_days": 3}).status_code == 400
    assert web.put("/api/secret", json={"path": "tienda", "data": {"A": "2"}, "cas": 1, "rotate_days": 45}).status_code == 200
    assert web.get("/api/secret", params={"path": "tienda"}).json()["rotate_days"] == 45
    assert web.put("/api/secret", json={"path": "tienda", "data": {"A": "3"}, "cas": 2, "rotate_days": 99999}).status_code == 400
    report = web.get("/api/governance").json()
    assert report["policy"]["require_description"] and any(f["kind"] == "no-description" for f in report["findings"])

    made = web.post("/api/generate", json={"preset": "fuerte"}).json()
    assert len(made["value"]) == 24 and made["rating"] == "muy fuerte"
    assert web.post("/api/generate", json={"kind": "password", "length": 12}).status_code == 400
    audit = web.get("/api/audit")
    assert made["value"] not in audit.text
    assert any(e["operation"] == "web generate" for e in audit.json()["entries"])
    for route in ("dashboard", "governance"):
        assert web.__class__(base_url=url).get(f"/api/{route}").status_code == 401
