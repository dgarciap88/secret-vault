"""Panel y gobernanza: políticas configurables y un informe de cumplimiento sin descifrar ningún valor."""

import json
from datetime import date, datetime, timedelta, timezone

from .core import Vault, VaultError, allowed

# 0 = desactivada. Solo avisan de la antigüedad del valor; nada se rota ni se bloquea (ver docs/ROTACION.md).
DEFAULT_POLICY = {"rotate_days": 0, "warn_days": 30, "unused_days": 0, "backup_days": 2, "require_description": False}
LIMITS = {"rotate_days": (0, 3650), "warn_days": (0, 365), "unused_days": (0, 3650), "backup_days": (0, 90)}
READS = ("get", "run", "web secret/reveal")
ORDER = {"critical": 0, "warning": 1, "info": 2}


def get_policy(db) -> dict:
    row = db.execute("SELECT value FROM meta WHERE key='policy'").fetchone()
    return {**DEFAULT_POLICY, **(json.loads(row["value"]) if row else {})}


def set_policy(db, body: dict) -> dict:
    policy = dict(DEFAULT_POLICY)
    for key, (low, high) in LIMITS.items():
        if key in body:
            value = int(body[key])
            if not low <= value <= high:
                raise VaultError(f"{key} debe estar entre {low} y {high} (0 = desactivada)")
            if 0 < value < 7 and key in ("rotate_days", "unused_days"):
                raise VaultError(f"{key}: mínimo 7 días, o 0 para desactivarla")
            policy[key] = value
    policy["require_description"] = bool(body.get("require_description", False))
    db.execute("INSERT OR REPLACE INTO meta VALUES ('policy', ?)", (json.dumps(policy),))
    return policy


def parse(stamp: str) -> datetime:
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def last_reads(db) -> tuple[dict, dict]:
    """(última lectura por secreto, lecturas por secreto en 30 días)."""
    last, recent = {}, {}
    month = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
    marks = ",".join("?" * len(READS))
    for row in db.execute(f"SELECT time, path FROM audit WHERE status=200 AND operation IN ({marks}) ORDER BY id", READS):
        path = row["path"].removeprefix("secret/data/")
        last[path] = row["time"]
        if row["time"][:10] >= month:
            recent[path] = recent.get(path, 0) + 1
    return last, recent


def last_backup(vault: Vault) -> datetime | None:
    times = [p.stat().st_mtime for p in (vault.dir / "backups").glob("vault-*.db")]
    return datetime.fromtimestamp(max(times), timezone.utc) if times else None


def users(apps: list[dict], path: str, tags=()) -> list[str]:
    return [a["name"] for a in apps if allowed(a["rules"], f"secret/data/{path}", "read", tags)
            or allowed(a["rules"], f"secret/data/{path}", "update", tags)]


def report(vault: Vault, db) -> dict:
    policy, now = get_policy(db), datetime.now(timezone.utc)
    apps, reads = vault.apps(db), last_reads(db)[0]
    findings = []

    def add(severity, kind, title, detail, view, target):
        findings.append({"severity": severity, "kind": kind, "title": title, "detail": detail,
                         "view": view, "target": target})

    rows = db.execute(
        "SELECT s.path, s.custom_metadata, s.created_time, v.created_time AS changed, v.deletion_time, v.destroyed "
        "FROM secrets s LEFT JOIN versions v ON v.path=s.path AND v.version=s.current_version ORDER BY s.path").fetchall()
    for row in rows:
        if row["deletion_time"] or row["destroyed"]:
            continue
        path, custom = row["path"], json.loads(row["custom_metadata"] or "null") or {}
        if custom.get("expires"):
            days = (date.fromisoformat(custom["expires"]) - now.date()).days
            if days < 0:
                add("critical", "expired", f"{path} está caducado", f"Caducó hace {-days} días", "secrets", path)
            elif policy["warn_days"] and days <= policy["warn_days"]:
                add("warning", "expiring", f"{path} caduca pronto", f"Caduca en {days} días", "secrets", path)
        age = (now - parse(row["changed"])).days
        rotate = int(custom["rotate_days"]) if custom.get("rotate_days") not in (None, "") else policy["rotate_days"]
        if rotate and age > rotate:
            origin = "propia" if custom.get("rotate_days") not in (None, "") else "política"
            add("warning", "stale", f"{path} lleva mucho sin cambiar", f"Su valor no cambia desde hace {age} días "
                f"({origin}: {rotate})", "secrets", path)
        if policy["unused_days"] and (now - parse(row["created_time"])).days > policy["unused_days"]:
            seen = reads.get(path)
            if not seen or (now - parse(seen)).days > policy["unused_days"]:
                add("info", "unused", f"{path} sin uso", f"Nadie lo lee desde hace más de {policy['unused_days']} días",
                    "secrets", path)
        if not users(apps, path, custom.get("tags") or []):
            add("info", "orphan", f"{path} sin apps", "Ninguna app lo usa", "secrets", path)
        if policy["require_description"] and not custom.get("description"):
            add("info", "no-description", f"{path} sin descripción", "La política exige descripción", "secrets", path)
    for app in apps:
        if not app["links"] and not app["patterns"]:
            add("info", "app-empty", f"{app['name']} sin secretos", "La app no está relacionada con ninguno", "apps", app["name"])
        for rule in app["patterns"]:
            if rule["path"] in ("secret/data/*", "secret/metadata/*") and set(rule["capabilities"]) - {"read", "list"}:
                add("warning", "app-broad", f"{app['name']} tiene permisos muy amplios",
                    f"Puede modificar todos los secretos ({rule['path']})", "apps", app["name"])
                break
    backup = last_backup(vault)
    if not backup and policy["backup_days"]:
        add("warning", "no-backup", "No hay copias de seguridad", "Se crea una al día mientras el servicio está en marcha", "panel", "")
    elif policy["backup_days"] and (now - backup).days >= policy["backup_days"]:
        add("warning", "old-backup", "La última copia es antigua",
            f"Tiene {(now - backup).days} días (política: {policy['backup_days']})", "panel", "")
    if vault.audit_verify(db) is not None:
        add("critical", "audit-broken", "El registro de accesos está alterado", "Revisa «Registro»", "audit", "")
    if not vault.ui_has_password(db):
        add("warning", "no-password", "La web no tiene contraseña", "Ejecuta svault ui-password", "panel", "")
    findings.sort(key=lambda f: (ORDER[f["severity"]], f["title"]))
    return {"policy": policy, "findings": findings}


def dashboard(vault: Vault, db) -> dict:
    apps = vault.apps(db)
    names = {a["name"] for a in apps}
    last, recent = last_reads(db)
    today = datetime.now(timezone.utc).date()
    days = {(today - timedelta(days=i)).isoformat(): {"day": (today - timedelta(days=i)).isoformat(), "apps": 0, "admin": 0}
            for i in range(13, -1, -1)}
    for row in db.execute("SELECT substr(time,1,10) AS day, actor FROM audit WHERE substr(time,1,10)>=?", (min(days),)):
        if row["day"] in days:
            actor = row["actor"]
            days[row["day"]]["apps" if actor in names or actor.startswith("app:") else "admin"] += 1
    counts = db.execute(
        "SELECT COUNT(*) AS secrets, (SELECT COUNT(*) FROM versions) AS versions FROM secrets").fetchone()
    findings = report(vault, db)["findings"]
    backup = last_backup(vault)
    last_use = {}
    for row in db.execute("SELECT actor, MAX(time) AS t FROM audit WHERE status=200 GROUP BY actor"):
        last_use[row["actor"].removeprefix("app:")] = max(row["t"], last_use.get(row["actor"].removeprefix("app:"), ""))
    return {
        "counts": {"secrets": counts["secrets"], "versions": counts["versions"], "apps": len(apps)},
        "state": {"backup": backup.isoformat() if backup else None, "audit_ok": vault.audit_verify(db) is None,
                  "password_set": vault.ui_has_password(db)},
        "activity": list(days.values()),
        "top": [{"path": p, "reads": n} for p, n in sorted(recent.items(), key=lambda kv: -kv[1])[:5]],
        "apps": [{"name": a["name"], "secrets": len(a["links"]), "last_used": last_use.get(a["name"])} for a in apps],
        "recent": [{k: v for k, v in e.items() if k != "mac"} for e in reversed(vault.audit_entries(db, 8))],
        "findings": {s: sum(1 for f in findings if f["severity"] == s) for s in ORDER},
    }
