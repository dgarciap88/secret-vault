# secret_vault

Gestor local de secretos para las aplicaciones de tu equipo, con una API compatible con un subconjunto de
HashiCorp Vault. Cifrado en reposo, web de administración, permisos por aplicación y una sección personal para tus
contraseñas. Escucha solo en `127.0.0.1`.

**Solo Windows** (usa DPAPI para desbloquearse). Es un proyecto personal sin auditoría de seguridad externa.

Cliente para apps en Python: [svault-client](https://github.com/dgarciap88/svault-client).

## Instalación

```powershell
git clone https://github.com/dgarciap88/secret-vault
```

```powershell
cd secret-vault
```

```powershell
python -m venv .venv
```

```powershell
.\.venv\Scripts\python.exe -m pip install -e .
```

## Puesta en marcha (una vez)

```powershell
.\.venv\Scripts\svault.exe init
```

Muestra la **clave de recuperación** una sola vez. Guárdala fuera del PC. Ejecútalo tú, no un agente de IA.
Después el desbloqueo es automático (DPAPI de tu usuario de Windows). Para arrancar el servicio:

```powershell
.\.venv\Scripts\svault.exe serve
```

Los datos se guardan en `~\.secretvault` (o donde diga `SECRETVAULT_HOME`), **fuera del repositorio**.

## Uso

```powershell
.\.venv\Scripts\svault.exe secret put servicio/api usuario token
```

Pide cada valor sin mostrarlo. También admite `campo=valor`, `campo=@fichero` y `campo=-`.
`put` sustituye todos los campos del secreto por los indicados.

```powershell
.\.venv\Scripts\svault.exe app create mi-app --read "servicio/*"
```

Devuelve `role_id` y `secret_id`. Cada app solo ve lo que se le conceda con `--read` y `--write`.

Desde una app en Python, con [svault-client](https://github.com/dgarciap88/svault-client) (conéctala antes con
`svault app connect mi-app`):

```python
import svault

secretos = svault.load("mi-app")
token = secretos["API_TOKEN"]
```

O con el cliente de HashiCorp, `hvac`:

```python
import hvac

client = hvac.Client(url="http://127.0.0.1:8200")
client.auth.approle.login(role_id=ROLE_ID, secret_id=SECRET_ID)
data = client.secrets.kv.v2.read_secret_version(path="servicio/api", raise_on_deleted_version=True)["data"]["data"]
```

Otros comandos: `status`, `secret get|list|delete`, `app list|rotate|remove`, `audit [--verify]`,
`backup`, `restore`, `recover`, `new-recovery-key`, `ui`, `import-env`, `run`.

## Web

En `http://127.0.0.1:8200/`, con contraseña.
Defínela (o cámbiala) en tu terminal, no a través de un agente:

```powershell
.\.venv\Scripts\svault.exe ui-password
```

Mínimo 10 caracteres; 5 fallos bloquean el acceso 5 minutos. Si la olvidas, vuelve a ejecutar el comando.
`svault ui` entra sin contraseña con un enlace de un solo uso (caduca en 60 s).
La sesión dura 1 h sin actividad y 8 h como máximo. Permite gestionar secretos y apps y ver el registro. Usa su propia API bajo `/api/`.

## Secretos y apps

Un **secreto** es una ficha con ruta (`servicio/api`) y valores `clave = valor`; un valor puede ser un archivo.
Una **app** se relaciona con los secretos que usa (casillas en la web). El secreto se comparte: al cambiarlo,
cambia para todas. Las que arrancan con `svault run --app` lo reciben al reiniciarse; las que usan la API,
en la siguiente lectura. La web muestra qué apps usan cada secreto.

Por cada relación puedes cambiar el nombre de la variable que recibe esa app y permitirle escribir.

**Archivos** (certificados, `token.json`, `.p12`; máximo 1 MB desde la web): `svault run` los deja en una carpeta
temporal de `~\.secretvault\runtime` y la variable contiene la **ruta**. Se borran al terminar la app (si se mata
de golpe, en la siguiente limpieza). Mientras tanto están **sin cifrar en disco**. Si la app puede escribir y
modifica el archivo (renovar un token), el cambio se guarda como versión nueva.

## Pasar una app al vault

Con la librería: relaciónala con sus secretos, conéctala y sustituye la lectura del `.env` por `svault.load`.

Sin tocar su código, si ya lee variables de entorno:

1. Importar su `.env` (muestra solo los nombres; no toca el fichero):

   ```powershell
   svault import-env ..\mi-app\.env servicio/api
   ```

2. Relacionarla (`svault app link mi-app servicio/api`) y arrancarla con `svault run`:

   ```powershell
   svault run --app mi-app -- python -m mi_app
   ```

3. Probar sin el `.env` y, cuando funcione, borrarlo.

`run` lee el almacén directamente: no necesita `role_id` ni que el servicio esté en marcha. `--app` entrega lo
relacionado con la app; `--secret` entrega cualquiera que se pida (no es una barrera de seguridad). Los procesos hijos
de la app heredan esas variables; con la librería, no.

## Sección Personal

Pestaña **Personal** de la web: tus propias contraseñas (banco, correo, wifi…), aparte de los secretos de las apps. Se
cifra todo, incluidos los nombres, con una **contraseña personal** que no se guarda en disco; al crearla se muestra una vez
un **código de recuperación**. Sin una de las dos cosas no se puede recuperar. Se cierra sola tras 10 minutos. No está en la
API `/v1`, ni en `svault`, ni la ve ninguna app. Entra en las copias de seguridad, cifrada.

Límite: protege lo guardado en disco. No protege de un programa que, con tu usuario de Windows, modifique el vault o espíe el
teclado para capturar la contraseña mientras la escribes.

## Qué guardar y cómo llamarlo

Solo credenciales (claves, tokens, contraseñas, certificados), no configuración. El nombre dice qué es y de qué servicio
(`tienda/credenciales`, `mensajeria/mi-bot`, `nube/token-canal`); solo lleva el nombre de la app si es algo suyo, como
su base de datos. Varias apps pueden compartir un secreto.

## Etiquetas y políticas

Los secretos llevan **etiquetas** (los grupos: `tienda`, `equipo-a`). Una **política** con nombre da permisos sobre una
etiqueta o una ruta: plantillas lector, rotador y gestor. Se asignan a las apps (pestaña «Políticas» y en cada app) y
se aplican al instante. Desde consola: `svault secret tag`, `svault policy create|list|remove`,
`svault app grant|revoke`. Detalle y plan de usuarios con roles en `docs/ROLES.md`.

## Panel, gobernanza y generador

- **Panel:** totales, estado (registro, copia, contraseña), accesos de 14 días, secretos más leídos y actividad.
- **Gobernanza:** políticas opcionales (rotación y secretos sin uso vienen **desactivadas**; 0 = desactivada;
  aviso de caducidad solo afecta a secretos con fecha; copia máxima 2 días; descripción obligatoria desactivada).
  Cada secreto puede fijar su propio aviso de antigüedad (o `0` para no avisar nunca). Solo avisan: no rotan ni
  bloquean nada. **Cambiar un valor aquí no lo cambia en la app o servicio al que pertenece**: ver `docs/ROTACION.md`. Informe de hallazgos: caducados, sin rotar, sin uso, sin apps, apps vacías o con permisos sobre
  todo, falta de copias o de contraseña, registro alterado. Se calcula con metadatos: no descifra ningún valor.
- **Generador:** en cada valor, «Generar»: contraseña (normal, fuerte o a medida), token base64url (256 bits) o
  hexadecimal. Usa el generador aleatorio del sistema (`secrets`) y muestra la entropía estimada.

## Qué API implementa

- KV v2 en `secret/`: `data`, `metadata` (con `LIST`), `delete`, `undelete`, `destroy`.
- `auth/approle/login` y `auth/token/{lookup,renew,revoke}-self`.
- `sys/health`, `sys/seal-status`, `sys/init` (solo consulta).

La API compatible no tiene administración ni token raíz: apps y permisos se gestionan con `svault` o la web.
No sirve (todavía) para el comando `vault` oficial ni para otros motores de secretos.

## Seguridad: qué protege y qué no

- Valores cifrados con AES-256-GCM; tokens y `secret_id` solo como hash con clave.
- Las **rutas**, nombres de apps, permisos, `custom_metadata` y auditoría van sin cifrar: no pongas secretos ahí.
- Escucha solo en `127.0.0.1` y rechaza cabeceras `Host` ajenas. No lo expongas a la red.
- La auditoría va encadenada con HMAC: detecta cambios, no el recorte de las últimas entradas.
- **No protege contra un programa que se ejecute con tu usuario de Windows** (incluidos agentes de IA):
  puede usar DPAPI y `svault` igual que tú. Detalle y opciones de mejora en [docs/RIESGOS.md](docs/RIESGOS.md).

## Copias de seguridad

Una al día mientras el servicio está en marcha, en `~\.secretvault\backups` (se guardan 14).
Están en el mismo disco: copia alguna fuera del PC. Para abrirla en otro equipo hace falta la clave de
recuperación: para el servicio, `svault restore <fichero>` y `svault recover`.

## Desarrollo

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Si `pip` falla con `CERTIFICATE_VERIFY_FAILED` (algo intercepta TLS), usa `pip install --use-feature=truststore`.

## Pendiente

- Plugins de rotación que cambien la credencial en el sistema de origen (diseño en `docs/ROTACION.md`).
- Usuarios de la web con roles (diseño en `docs/ROLES.md`).

## Licencia

Aún sin licencia definida: todos los derechos reservados.
