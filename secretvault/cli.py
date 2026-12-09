"""Consola `svault`: administración local (no pasa por HTTP, no hay token de administrador)."""

import argparse
import getpass
import json
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path

from .connect import connect, forget
from .core import PRESETS, Vault, VaultError
from .envfile import cleanup_runtime, file_value, import_env, run_with_secrets

BACKUP_EVERY = 24 * 3600


def actor() -> str:
    return f"cli:{getpass.getuser()}"


def require_terminal() -> None:
    if not sys.stdout.isatty():
        raise VaultError("ejecuta este comando en una terminal tuya: muestra claves que no deben quedar en logs")


def show_recovery(key: str) -> None:
    print("\nCLAVE DE RECUPERACIÓN (solo se muestra ahora):\n")
    print(f"    {key}\n")
    print("Guárdala FUERA de este PC. Sin ella, si cambias de PC o de usuario de Windows,")
    print("los secretos no se pueden recuperar.")


def parse_fields(items: list[str]) -> dict:
    """clave (la pide oculta) | clave=valor | clave=@fichero (su texto) | clave=file:fichero | clave=-."""
    data = {}
    for item in items:
        name, equals, value = item.partition("=")
        if not equals:
            value = getpass.getpass(f"{name}: ")
        elif value == "-":
            value = sys.stdin.read().rstrip("\r\n")
        elif value.startswith("file:"):
            value = file_value(Path(value[5:]))
        elif value.startswith("@"):
            value = Path(value[1:]).read_text(encoding="utf-8")
        data[name] = value
    return data


def serve(vault: Vault, port: int) -> None:
    import uvicorn

    from .api import create_app

    def backups():
        while True:
            try:
                cleanup_runtime(vault)
                if vault.initialized:
                    copies = list((vault.dir / "backups").glob("vault-*.db"))
                    newest = max((c.stat().st_mtime for c in copies), default=0)
                    if time.time() - newest >= BACKUP_EVERY:
                        print(f"copia de seguridad: {vault.backup()}", flush=True)
            except Exception as error:  # una copia fallida no debe tumbar el servicio
                print(f"fallo en la copia de seguridad: {error}", flush=True)
            time.sleep(3600)

    threading.Thread(target=backups, daemon=True).start()
    # h11 porque el analizador httptools rechaza el método LIST que usan los clientes de Vault.
    uvicorn.run(create_app(vault), host="127.0.0.1", port=port, http="h11")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="svault", description="Gestor local de secretos")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="crea el vault y muestra la clave de recuperación")
    commands.add_parser("status", help="estado")
    server = commands.add_parser("serve", help="arranca la API en 127.0.0.1")
    server.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8200)))
    commands.add_parser("recover", help="reactiva el desbloqueo automático con la clave de recuperación")
    commands.add_parser("new-recovery-key", help="sustituye la clave de recuperación")
    commands.add_parser("backup", help="copia de seguridad ahora")
    commands.add_parser("restore", help="restaura una copia (para antes el servicio)").add_argument("file")

    web = commands.add_parser("ui", help="abre la web de administración con un enlace de un solo uso")
    web.add_argument("--port", type=int, default=8200)
    web.add_argument("--print", action="store_true", dest="show", help="muestra el enlace en vez de abrirlo")
    policy = commands.add_parser("policy", help="políticas con nombre").add_subparsers(dest="action", required=True)
    new = policy.add_parser("create", help="crea una política con una regla (más reglas, en la web)")
    new.add_argument("name")
    scope = new.add_mutually_exclusive_group(required=True)
    scope.add_argument("--tag", help="secretos con esta etiqueta")
    scope.add_argument("--path", help="ruta o prefijo/*")
    new.add_argument("--preset", choices=sorted(PRESETS), required=True)
    new.add_argument("--description", default="")
    policy.add_parser("list")
    policy.add_parser("remove").add_argument("name")
    commands.add_parser("ui-password", help="define o cambia la contraseña de la web")
    importer = commands.add_parser("import-env", help="guarda las variables de un .env como un secreto")
    importer.add_argument("file")
    importer.add_argument("path")
    importer.add_argument("--force", action="store_true", help="si ya existe, guarda una versión nueva")
    runner = commands.add_parser("run", help="arranca un programa con secretos como variables de entorno")
    runner.add_argument("--app", help="entrega los secretos relacionados con esta app")
    runner.add_argument("--secret", action="append", default=[], help="ruta de un secreto suelto (repetible)")
    runner.add_argument("program", nargs=argparse.REMAINDER, help="-- programa y argumentos")

    secret = commands.add_parser("secret", help="secretos").add_subparsers(dest="action", required=True)
    put = secret.add_parser("put", help="guarda una versión nueva (sustituye todos los campos)")
    put.add_argument("path")
    put.add_argument("fields", nargs="+", help="clave | clave=valor | clave=@fichero | clave=file:fichero | clave=-")
    get = secret.add_parser("get")
    get.add_argument("path")
    get.add_argument("--field")
    secret.add_parser("list").add_argument("prefix", nargs="?", default="")
    tag = secret.add_parser("tag", help="sustituye las etiquetas de un secreto (sin etiquetas, las quita)")
    tag.add_argument("path")
    tag.add_argument("tags", nargs="*")
    secret.add_parser("delete", help="borrado recuperable de la última versión").add_argument("path")

    app = commands.add_parser("app", help="apps que usan el vault").add_subparsers(dest="action", required=True)
    create = app.add_parser("create")
    create.add_argument("name")
    create.add_argument("--read", action="append", default=[], help="ruta o prefijo/*")
    create.add_argument("--write", action="append", default=[], help="ruta o prefijo/*")
    app.add_parser("list")
    link = app.add_parser("link", help="relaciona una app con un secreto (la crea si no existe)")
    link.add_argument("name")
    link.add_argument("path")
    link.add_argument("--write", action="store_true", help="la app puede cambiarlo")
    grant = app.add_parser("grant", help="da una política a una app")
    grant.add_argument("name")
    grant.add_argument("policy")
    revoke = app.add_parser("revoke", help="quita una política a una app")
    revoke.add_argument("name")
    revoke.add_argument("policy")
    unlink = app.add_parser("unlink")
    unlink.add_argument("name")
    unlink.add_argument("path")
    app.add_parser("rotate", help="nuevo secret_id e invalida sus tokens").add_argument("name")
    app.add_parser("remove").add_argument("name")
    link_client = app.add_parser("connect", help="prepara la app para usar la librería cliente (secret_id nuevo)")
    link_client.add_argument("name")
    link_client.add_argument("--url", help="dirección del vault (por defecto http://127.0.0.1:8200)")

    audit = commands.add_parser("audit", help="registro de accesos")
    audit.add_argument("-n", type=int, default=30)
    audit.add_argument("--verify", action="store_true", help="comprueba que no se ha alterado")
    return parser


def credentials(name: str, role_id: str, secret_id: str) -> None:
    print(f"app:       {name}\nrole_id:   {role_id}\nsecret_id: {secret_id}")
    print("El secret_id no se vuelve a mostrar.")


def run(args, vault: Vault) -> None:
    if args.command == "serve":
        return serve(vault, args.port)
    if args.command == "init":
        require_terminal()
        show_recovery(vault.initialize())
        return
    if args.command == "status":
        print(f"carpeta:      {vault.dir}")
        print(f"inicializado: {'sí' if vault.initialized else 'no'}")
        print(f"desbloqueado: {'sí' if vault.unseal() else 'no'}")
        return
    if args.command == "restore":
        previous = vault.restore(Path(args.file))
        if previous:
            print(f"el vault anterior se ha guardado en {previous}")
        if not vault.unseal():
            print("copia restaurada; ejecuta 'svault recover' para desbloquearla")
        return
    if not vault.initialized:
        raise VaultError("el vault no está inicializado: ejecuta 'svault init'")
    if args.command == "recover":
        vault.recover(getpass.getpass("Clave de recuperación: "))
        print("desbloqueo automático activado")
        return
    if args.command == "new-recovery-key":
        require_terminal()
        show_recovery(vault.new_recovery_key())
        return
    if args.command == "backup":
        print(vault.backup())
        return

    vault.key()
    if args.command == "run":
        actor_name = f"app:{args.app}" if args.app else f"run:{getpass.getuser()}"
        return run_with_secrets(vault, args.secret, args.program, actor_name, args.app)
    if args.command == "import-env":
        names = import_env(vault, Path(args.file), args.path, actor(), args.force)
        print(f"importadas {len(names)} variables en {args.path}: {', '.join(names)}")
        print("El fichero original no se ha tocado.")
        return
    if args.command == "ui-password":
        if not sys.stdin.isatty():
            raise VaultError("ejecuta este comando en una terminal tuya")
        password = getpass.getpass("Contraseña nueva para la web: ")
        if getpass.getpass("Repítela: ") != password:
            raise VaultError("no coinciden")
        with vault.tx() as db:
            vault.ui_set_password(db, password)
            vault.audit(db, actor(), "ui-password", "")
        print("contraseña guardada: ya puedes entrar en la web")
        return
    if args.command == "ui":
        if args.show:
            require_terminal()
        with vault.tx() as db:
            link = f"http://127.0.0.1:{args.port}/#code={vault.ui_code(db)}"
        if args.show:
            print(link)
        elif webbrowser.open(link):
            print("web abierta en el navegador")
        else:
            raise VaultError("no se pudo abrir el navegador: usa 'svault ui --print'")
        return
    if args.command == "secret":
        # Los valores se piden antes de abrir la transacción para no bloquear la base de datos.
        data = parse_fields(args.fields) if args.action == "put" else None
        with vault.tx() as db:
            if args.action == "put":
                version = vault.write(db, args.path, data)["version"]
                print(f"guardado {args.path} (versión {version})")
            elif args.action == "get":
                found = vault.read(db, args.path)
                if not found or found[0] is None:
                    raise VaultError("no existe o está borrado", 404)
                if args.field:
                    if args.field not in found[0]:
                        raise VaultError(f"no tiene el campo '{args.field}'", 404)
                    print(found[0][args.field])
                else:
                    print(json.dumps(found[0], indent=2, ensure_ascii=False))
            elif args.action == "list":
                print("\n".join(vault.list_keys(db, args.prefix)))
            elif args.action == "tag":
                if not vault.metadata(db, args.path):
                    raise VaultError("no existe", 404)
                vault.set_metadata(db, args.path, {"custom_metadata": {
                    **(vault.metadata(db, args.path)["custom_metadata"] or {}), "tags": args.tags}})
                print(f"{args.path}: {', '.join(vault.tags(db, args.path)) or 'sin etiquetas'}")
            else:
                vault.set_deleted(db, args.path, None, True)
                print(f"borrada la última versión de {args.path}")
            path = args.prefix if args.action == "list" else args.path
            vault.audit(db, actor(), f"secret {args.action}", path)
    elif args.command == "policy":
        with vault.tx() as db:
            if args.action == "create":
                rule = {"tag": args.tag} if args.tag else {"path": args.path}
                vault.save_policy(db, args.name, args.description, [{**rule, "capabilities": PRESETS[args.preset]}])
                print(f"política {args.name} guardada")
            elif args.action == "remove":
                vault.remove_policy(db, args.name)
                print(f"política {args.name} eliminada")
            else:
                for item in vault.policies(db):
                    print(f"{item['name']}  apps: {', '.join(item['apps']) or '-'}")
                    for rule in item["rules"]:
                        scope = f"etiqueta {rule['tag']}" if "tag" in rule else f"ruta {rule['path']}"
                        print(f"    {scope}: {', '.join(rule['capabilities'])}")
            vault.audit(db, actor(), f"policy {args.action}", getattr(args, "name", ""))
    elif args.command == "app":
        with vault.tx() as db:
            if args.action == "connect":
                print(f"{args.name} conectada: {connect(vault, db, args.name, args.url)}")
            elif args.action in ("grant", "revoke"):
                current = vault.app_policy_names(db, args.name)
                names = current + [args.policy] if args.action == "grant" else [n for n in current if n != args.policy]
                vault.set_app_policies(db, args.name, names)
                print(f"{args.name}: {', '.join(vault.app_policy_names(db, args.name)) or 'sin políticas'}")
            elif args.action in ("link", "unlink"):
                if args.action == "link" and not any(a["name"] == args.name for a in vault.apps(db)):
                    vault.create_app(db, args.name, [], [])
                links = [l for l in vault.links(db, args.name) if l["path"] != args.path]
                if args.action == "link":
                    links.append({"path": args.path, "write": args.write})
                vault.set_links(db, args.name, links)
                print(f"{args.name}: {', '.join(l['path'] for l in links) or 'sin secretos'}")
            elif args.action == "create":
                credentials(args.name, *vault.create_app(db, args.name, args.read, args.write))
            elif args.action == "rotate":
                credentials(args.name, *vault.rotate_app(db, args.name))
            elif args.action == "remove":
                vault.remove_app(db, args.name)
                forget(vault, args.name)
                print(f"app {args.name} eliminada")
            else:
                for item in vault.apps(db):
                    print(f"{item['name']}  role_id={item['role_id']}")
                    if item["policies"]:
                        print(f"    políticas: {', '.join(item['policies'])}")
                    for l in item["links"]:
                        print(f"    usa {l['path']}{' (puede escribir)' if l['write'] else ''}")
                    for rule in item["patterns"]:
                        print(f"    {rule['path']}: {', '.join(rule['capabilities'])}")
            vault.audit(db, actor(), f"app {args.action}", getattr(args, "name", ""))
    elif args.command == "audit":
        with vault.tx() as db:
            if args.verify:
                broken = vault.audit_verify(db)
                if broken:
                    raise VaultError(f"registro alterado a partir de la entrada {broken}")
                print("registro íntegro")
            else:
                for e in vault.audit_entries(db, args.n):
                    print(f"{e['time'][:19]}  {e['status']}  {e['actor']:<20} {e['operation']:<14} {e['path']}")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        return run(args, Vault()) or 0
    except (VaultError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
