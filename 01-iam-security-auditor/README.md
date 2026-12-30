# 01 — AWS IAM Security Auditor (Read-Only)

Este es el segundo proyecto de mi portafolio `cloud-engineering-portfolio`. Es un script en Python (`boto3`) de solo lectura que audita la postura básica de IAM en una cuenta de AWS —MFA, _access keys_, permisos directos y privilegios altos— sin modificar ningún recurso ni generar costos.

La idea fue pasar de solo revisar inventario (Proyecto 0) a detectar riesgos reales en mi propia cuenta, corregirlos paso a paso con mínimo privilegio y comprobar con datos el antes y el después.

## Estructura de la carpeta

```text
01-iam-security-auditor/
├── README.md
├── iam_auditor.py
├── iam-auditor-readonly-policy.json
└── requirements.txt
```

## Qué revisa el script

- **Cuenta `root`:** confirma si tiene MFA activo y si existen _access keys_ creadas.
- **Resumen general:** total de usuarios IAM y el ARN de la identidad que ejecuta la auditoría.
- **Por cada usuario IAM:**
  - Si tiene acceso habilitado a la consola web y si cuenta con MFA.
  - Si pertenece a grupos de IAM.
  - Estado, antigüedad (frente a un límite de 90 días) y último uso de sus _access keys_.
  - Políticas administradas asignadas directamente al usuario y advertencia cuando se trata de permisos amplios (como `PowerUserAccess`).
- **Severidades:** agrupa los resultados en `HIGH`, `MEDIUM`, `LOW` e `INFO` (o `[OK]` cuando un usuario no tiene hallazgos).
- **Modo anonimizado (`--anonymize`):** oculta el ID de cuenta (`<ACCOUNT_ID>`), los nombres reales (`<IAM_USER>`, `user-01`, `user-02`) y enmascara las llaves (`AKIA****REDACTED`) para poder compartir salidas sin exponer datos de la cuenta.

## Requisitos y configuración

1. **Python 3** y **AWS CLI** configurados con un usuario programático.
2. **Entorno virtual en la raíz del repositorio** (`.venv/` está excluido en `.gitignore`):
   ```bash
   python -m venv .venv
   ./.venv/Scripts/pip.exe install -r 01-iam-security-auditor/requirements.txt
   ```
   _(En Linux/macOS usa `./.venv/bin/pip` y `./.venv/bin/python`.)_
3. **Política de solo lectura (`IAMSecurityAuditorReadOnly`):** crea una política administrada por el cliente (_Customer managed_) en IAM usando el archivo `iam-auditor-readonly-policy.json` de esta misma carpeta. Asígnala a un **grupo de IAM** (por ejemplo, `CLI-Auditors`), no directo al usuario.

## Cómo ejecutarlo

Desde la raíz del repositorio en Git Bash (Windows):

```bash
./.venv/Scripts/python.exe -u 01-iam-security-auditor/iam_auditor.py --anonymize
```

O si ya estás dentro de `01-iam-security-auditor/`:

```bash
../.venv/Scripts/python.exe -u iam_auditor.py --anonymize
```

La bandera `-u` evita que Python retenga el búfer de salida en Git Bash, y `--anonymize` sanitiza los identificadores para poder documentar o capturar la pantalla con seguridad.

## Qué corregí después de la auditoría (Antes y después)

El 30 de diciembre de 2026 corrí la primera versión de `iam_auditor.py` en modo solo lectura para ver cómo estaba realmente la cuenta. Salieron varios puntos clásicos de una cuenta personal en evolución: faltaba MFA en los dos usuarios IAM, el usuario de CLI tenía acceso web sin usarlo, había permisos asignados directo a usuario en lugar de grupos y `user-01` conservaba `PowerUserAccess`.

En lugar de cambiar cosas al azar, fui de lo más riesgoso a lo más limpio: primero aseguré el acceso humano con MFA, cerré el inicio de sesión web del usuario programático, pasé todos los permisos a grupos y al final bajé `user-01` al mínimo necesario.

| Qué se revisó                  | Antes (`17:13:58 UTC`)                                                                       | Después (`18:41:13 UTC`)                                              |
| :----------------------------- | :------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------- |
| MFA y _access keys_ en `root`  | MFA activo / Sin llaves                                                                      | MFA activo / Sin llaves                                               |
| `user-01` (solo CLI / scripts) | Consola activa, sin MFA, 0 grupos, `PowerUserAccess` e `IAMSecurityAuditorReadOnly` directos | Consola desactivada, 1 grupo (`CLI-Auditors`), sin políticas directas |
| `user-02` (consola humana)     | Consola activa, sin MFA, `IAMUserChangePassword` directo                                     | Consola activa con MFA, 1 grupo, sin políticas directas               |
| **Resumen de hallazgos**       | **`HIGH: 3 \| MEDIUM: 0 \| LOW: 2 \| INFO: 0`**                                              | **`HIGH: 0 \| MEDIUM: 0 \| LOW: 0 \| INFO: 1`**                       |

_El único `INFO` que queda es esperado: avisa que `user-01` no tiene MFA porque es un usuario únicamente programático (ya sin contraseña web). Su `access key` sigue activa con 36 días de uso, por debajo del límite de 90 días._

### Cómo comprobé que no rompí nada al quitar `PowerUserAccess`

El cambio más delicado era quitarle `PowerUserAccess` a `user-01`, porque el script del Proyecto 0 (`00-aws-cli-inspector/inspect_aws.sh`) necesita leer inventario de red, cómputo y almacenamiento. Antes de retirarla, creé la política _customer-managed_ `CLIInventoryReadOnly` con solo tres acciones de lectura y la adjunté al grupo `CLI-Auditors`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CLIInventoryReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeVpcs",
        "ec2:DescribeInstances",
        "s3:ListAllMyBuckets"
      ],
      "Resource": "*"
    }
  ]
}
```

Después de quitar `PowerUserAccess`, volví a correr `inspect_aws.sh` en `us-east-1` (`18:41:16 UTC`) y los cuatro pasos (identidad STS, VPCs, EC2 y S3) pasaron sin ningún error de `AccessDenied`.

### Política de contraseñas y por qué no activé la rotación cada 90 días

Ajusté la política de contraseñas de la cuenta para exigir un **mínimo de 15 caracteres**, y decidí **no** forzar el cambio periódico cada 90 días aunque la consola muestre un aviso por antigüedad. Cuando se obliga a rotar contraseñas sin motivo, lo común es terminar con patrones predecibles o variaciones fáciles de adivinar. Siguiendo recomendaciones actuales como **NIST SP 800-63B-4**, es mejor usar una contraseña larga, única y guardada en un gestor junto con MFA virtual, y cambiarla solo si hay sospecha de filtración. En cambio, las _access keys_ estáticas de CLI (que no llevan MFA) sí siguen bajo el límite de 90 días.

### Seguridad e higiene del repositorio

- El entorno virtual (`.venv/`), reportes locales y credenciales quedan fuera del control de versiones mediante `.gitignore`.
- Todas las salidas documentadas en este repositorio se generan con `--anonymize` para no exponer el ID de cuenta, usuarios reales ni claves de acceso.

### Qué seguiría en un entorno real de empresa

En una cuenta personal de laboratorio este diseño queda limpio y proporcional, pero si llevara esto a una empresa con varias cuentas el siguiente paso sería:

- Usar **AWS IAM Identity Center** en lugar de usuarios IAM locales para el acceso humano.
- Cambiar las _access keys_ estáticas por **roles de IAM con credenciales temporales (STS)**.
- Activar **AWS IAM Access Analyzer** para detectar recursos compartidos hacia afuera por error.
- Configurar un _trail_ dedicado en **AWS CloudTrail** para conservar auditorías más allá de los 90 días del historial por defecto.
- Habilitar alertas de presupuesto en **AWS Budgets** (consumo bruto, excluyendo créditos) para detectar a tiempo recursos encendidos por error.
