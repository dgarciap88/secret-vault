# Rotación de secretos y plugins

Estado: **diseño, sin implementar** (2026-12-09). Lo escrito aquí recoge una decisión de diseño y una idea
por hacer; nada de esto está en el código salvo el aviso de antigüedad.

## Principio

**Rotar una contraseña no es cambiarla en el vault.** El valor que guarda el vault es una copia del que acepta
el sistema al que pertenece (una app, una API, una base de datos). Si solo cambia la copia, las apps se quedan
con una credencial que ese sistema ya no acepta, o el vault guarda una que el sistema nunca ha visto.

Una rotación correcta cambia **primero o a la vez** el valor en el sistema de origen y **después** guarda la
versión nueva en el vault.

## Qué hace hoy el vault

- La política de gobernanza «rotación» y el aviso por secreto **solo avisan** de que el valor lleva N días sin
  cambiar. No cambian nada en ningún sitio. Vienen desactivadas.
- Cambiar un valor desde la web o con `svault secret put` **solo cambia la copia del vault**. Hay que cambiarlo
  también en el origen, a mano.
- El generador crea valores aleatorios, pero no los aplica en ningún sistema.
- Las apps arrancadas con `svault run --app` reciben el valor al arrancar: tras cualquier cambio hay que
  reiniciarlas.

## Idea: plugins de rotación

Un plugin sabe cambiar la credencial en **un tipo de sistema** concreto.

### Flujo

1. **Generar** el valor nuevo (mismos tipos y entropía que el generador).
2. **Aplicar** en el sistema de origen (cambiar contraseña, crear la clave nueva, etc.).
3. **Verificar** que el valor nuevo funciona (una llamada de prueba).
4. **Guardar** como versión nueva en el vault. Si 2 o 3 fallan, **no se guarda** y el plugin deshace lo que
   pueda (volver a la clave anterior).
5. **Avisar** de qué apps usan ese secreto y siguen con el valor viejo hasta reiniciarse.
6. Si el sistema lo permite, **revocar el valor anterior** pasado un plazo, con confirmación.

Lo ideal son sistemas que admiten **dos credenciales válidas a la vez**: se crea la nueva, se reinician las apps y
solo entonces se revoca la vieja, sin tiempo de caída. Si el sistema invalida la vieja al cambiarla, hay un hueco
hasta que las apps se reinician.

### Reglas de seguridad

- Es una acción que **actúa sobre sistemas externos**: siempre manual («Rotar ahora» con confirmación, mostrando
  qué se va a cambiar y dónde). Una programación automática solo si se activa **por secreto**; nada
  viene activado por defecto.
- Las credenciales que necesita el plugin (p. ej. un usuario administrador) son **secretos del propio vault**,
  con el menor permiso posible.
- Los plugins son ficheros Python locales de una carpeta del repo. No se descarga ni se ejecuta código remoto.
- Cada rotación (intento, éxito o fallo) queda en el registro de auditoría, sin valores.
- Un modo «simulación» enseña los pasos sin cambiar nada.

### Interfaz prevista (borrador)

Un plugin declara: nombre, parámetros que necesita (p. ej. servidor y secreto con las credenciales de
administración) y qué secreto del vault rota, y define `aplicar(nuevo, anterior)`, `verificar(nuevo)` y
`deshacer(anterior)`. El secreto guarda en sus metadatos qué plugin usa y con qué parámetros.

## Qué es posible

Lo de los proveedores externos **hay que comprobarlo contra su documentación** antes de prometerlo: aquí está
como hipótesis.

| Tipo de sistema | Viabilidad | Nota |
|---|---|---|
| Claves de **nuestras propias apps** (p. ej. su clave de acceso, la contraseña de la web del vault) | Alta | Las controlamos: se puede cambiar el origen y el vault a la vez. Hay que confirmar el formato de cada una. |
| **Bases de datos** | Alta | `ALTER USER` con una cuenta de administración. |
| Servicios con **API para gestionar claves** (proveedores de IA, nube, GitHub Apps…) | Media | Depende de cada proveedor; muchos exigen una clave de administración aparte. A verificar. |
| **Tokens OAuth** | No aplica | No son contraseñas: se renuevan por protocolo. El guardado de vuelta de archivos que ya existe cubre el token; el `client_secret` se cambia en la consola del proveedor. |
| Proveedores **sin API para crear claves** | Manual | La clave nueva se crea en la web del proveedor. |
| Cualquier otro | Manual guiado | Plugin genérico: genera el valor, muestra los pasos para cambiarlo en el origen, espera la confirmación del usuario y entonces lo guarda. |

## Orden propuesto

1. Marco de plugins + plugin **manual guiado** (sirve para todo y valida el flujo y la auditoría).
2. Un plugin para una **clave de una app propia**, la más sencilla y sin riesgo externo.
3. Aviso de apps pendientes de reinicio tras una rotación.
4. Solo después, plugins de proveedores externos, de uno en uno, con una cuenta de prueba.

## Preguntas abiertas

- ¿Se reinician las apps afectadas desde el vault tras rotar? (Se quitó el botón de reinicio suelto porque no
  tenía sentido; en una rotación sí hay una razón clara, pero está por decidir.)
- ¿Qué apps y servicios reales son los primeros candidatos?
