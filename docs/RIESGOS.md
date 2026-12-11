# Limitaciones de seguridad y posibles mejoras

## Ejecución con la cuenta del propio usuario

Si el vault se ejecuta con la misma cuenta de Windows que las aplicaciones, cualquier programa de esa cuenta puede
desbloquearlo (usa DPAPI), usar `svault` o abrir la credencial de una app conectada.

Los permisos por app evitan errores y dejan rastro, pero **no son una barrera** entre programas del mismo usuario.
Protege frente a otras cuentas y frente a quien copie los ficheros o una copia de seguridad a otro equipo.

La sección Personal se abre solo con su contraseña, que no se guarda.

### Recomendaciones

- No ejecutar con esa cuenta código que no sea de confianza.
- Ante la sospecha de una fuga, volver a conectar la app y cambiar las credenciales en su sistema de origen.

### Posibles mejoras

| Opción | Qué gana | Qué cuesta |
|---|---|---|
| Cuenta de usuario propia para el vault | El resto de programas solo entra por la API | Cambia la forma de arrancarlo y administrarlo |
| Vault en un equipo aparte | El almacén no está donde corren las apps | Otro método de desbloqueo, TLS, acceso por red y dependencia de la conexión |
