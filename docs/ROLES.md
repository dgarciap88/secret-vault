# Roles, permisos y etiquetas

Estado: la parte 1 está hecha; la parte 2 (usuarios de la web con roles) está **aplazada a propósito**, porque el uso
previsto hoy es de una sola persona en su propio equipo.

## Parte 1 — apps: etiquetas y políticas (hecho)

- **Etiquetas** en cada secreto (`tienda`, `equipo-a`…). Son los grupos: un secreto puede tener hasta 10.
  Minúsculas, dígitos y `_ . : -`, máximo 32 caracteres.
- **Políticas con nombre**: conjuntos de reglas reutilizables. Cada regla da permisos sobre **una etiqueta** (todos
  los secretos que la tengan) o **una ruta** (`tienda/*`). Permisos: leer, listar, crear, cambiar, modificar campos,
  borrar. Plantillas: **lector** (leer y listar), **rotador** (leer y crear versiones, sin borrar), **gestor** (todo
  salvo destruir).
- Una app puede tener varias políticas, además de sus secretos explícitos. Cambiar una política o la etiqueta de un
  secreto se aplica **al instante**, incluso con tokens ya emitidos.
- `svault run --app` también entrega los secretos que las políticas de la app le dejan leer.
- Solo el **administrador** (la web y `svault`) puede destruir versiones, cambiar metadatos y gestionar apps,
  políticas y etiquetas. Una app nunca puede.
- Límite: un permiso por etiqueta se aplica a secretos que **ya existen**. Crear un secreto nuevo por la API
  necesita una regla por ruta, porque un secreto nuevo todavía no tiene etiquetas.

Como en HashiCorp Vault, todo está denegado salvo lo que una regla permite. A diferencia de él, no hay `deny`
explícito ni `sudo`.

## Parte 2 — usuarios de la web con roles (pendiente)

Hoy hay **una sola contraseña** de administrador. Idea:

- Varios **usuarios**, cada uno con su contraseña, que crea el administrador.
- Cada usuario tiene un **rol** y un **ámbito de etiquetas** (los grupos que puede ver). No ve ningún secreto,
  nombre ni acceso fuera de su ámbito.

| Rol | Puede |
|---|---|
| **Administrador** | Todo, sin ámbito: usuarios, apps, políticas, gobernanza, copias, destruir versiones |
| **Editor** | Ver valores y crear/cambiar/borrar secretos **de su ámbito** (los que cree llevan al menos una de sus etiquetas) |
| **Lector** | Ver valores de su ámbito, sin cambiar nada |
| **Auditor** | Ver nombres, metadatos y registro de su ámbito, **sin valores** |

Los no administradores no verían Apps, Políticas, Gobernanza ni Copias; el panel y el registro se limitarían a su
ámbito.

### Cuando llegue el momento: cómo entraría alguien más

La web escucha **solo en `127.0.0.1`** y rechaza cabeceras `Host` ajenas. Una tercera persona solo podría entrar si:

1. **Usa este mismo PC** (otra sesión de Windows o la misma): funciona tal cual, pero comparte máquina con el
   almacén. DPAPI protege la clave por usuario de Windows, no frente a quien tenga acceso físico.
2. **Entra desde otro dispositivo de la red de casa**: hay que publicarlo detrás de un proxy con TLS y certificado
   de cliente, añadir ese nombre de host a los permitidos y mantener la contraseña propia del
   vault encima. Es más superficie de ataque.
3. **Desde fuera de casa**: no se recomienda sin una capa delante (VPN o similar) y habría que revisar todo.

Cada opción cambia lo que hay que construir y qué riesgos se aceptan.
