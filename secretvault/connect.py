"""Conecta una app con la librería cliente: deja su credencial en el perfil del usuario, cifrada con DPAPI.

Cualquier programa que corra con la misma cuenta de Windows puede abrirla: protege el fichero frente a otras cuentas y
frente a quien lo copie a otro equipo, no frente al propio usuario.
"""

import base64
import json
import os
from pathlib import Path

from . import dpapi
from .core import Vault

ENTROPY = b"svault/client/v1"  # la librería cliente usa el mismo valor


def default_url() -> str:
    return f"http://127.0.0.1:{int(os.environ.get('PORT', 8200))}"


def client_file(vault: Vault, app: str) -> Path:
    return vault.dir / "clients" / f"{app}.json"


def connect(vault: Vault, db, app: str, url: str | None = None) -> Path:
    """Genera un secret_id nuevo (el anterior deja de valer) y lo guarda para la librería."""
    role_id, secret_id = vault.rotate_app(db, app)  # falla si la app no existe
    credential = json.dumps({"role_id": role_id, "secret_id": secret_id}).encode()
    target = client_file(vault, app)
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps({"url": url or default_url(),
                                  "protected": base64.b64encode(dpapi.protect(credential, ENTROPY)).decode()}),
                      encoding="utf-8")
    return target


def forget(vault: Vault, app: str) -> None:
    client_file(vault, app).unlink(missing_ok=True)
