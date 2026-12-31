# 02 — Segmented Multi-AZ VPC Network (CloudFormation, costo base cero)

Este es el tercer proyecto de mi portafolio `cloud-engineering-portfolio`. Despliega una VPC segmentada Multi-AZ en `us-east-1` con **AWS CloudFormation (YAML)** diseñada para mantener un costo base de `$0`, aplicando mínimo privilegio tanto en la red (SG-a-SG, NACL privada, sin SSH abierto) como en los permisos de IAM usados para validarla.

Además, la plantilla deja exportados los IDs principales (`Outputs` / `Export`) para poder montar la siguiente capa de cómputo (Proyecto 3) sin mezclar red y servidores en un solo stack.

## Arquitectura

```mermaid
flowchart TB
    Internet(("Internet"))
    S3[("Amazon S3<br/>com.amazonaws.us-east-1.s3")]

    subgraph VPC["VPC portfolio-vpc (10.0.0.0/16) · us-east-1"]
        IGW["Internet Gateway<br/>portfolio-igw"]
        VPCE["S3 Gateway Endpoint<br/>(sin cargo fijo)"]

        subgraph PUB["Capa pública · rtb-public (0.0.0.0/0 → IGW)"]
            PUBA["PublicSubnetA<br/>10.0.1.0/24 · us-east-1a"]
            PUBB["PublicSubnetB<br/>10.0.2.0/24 · us-east-1b"]
            SGWEB["sg-web-public<br/>In: TCP 443 · Sin SSH/RDP<br/>Out: TCP 8080 → sg-app-private"]
        end

        subgraph PRIV["Capa privada · rtb-private (local + S3) · nacl-private"]
            PRIVA["PrivateSubnetA<br/>10.0.10.0/24 · us-east-1a"]
            PRIVB["PrivateSubnetB<br/>10.0.11.0/24 · us-east-1b"]
            SGAPP["sg-app-private<br/>In: TCP 8080 desde sg-web-public<br/>Out: TCP 443"]
        end
    end

    Internet <-->|"HTTPS 443"| IGW
    IGW <-->|"0.0.0.0/0"| PUB
    SGWEB -->|"TCP 8080 (SG-a-SG)"| SGAPP
    PRIV -->|"Prefix list de S3"| VPCE
    VPCE <--> S3
```

## Estructura de la carpeta

```text
02-segmented-vpc-network/
├── README.md
├── vpc-stack.yaml
├── vpc-inspector-readonly.json
└── verify_vpc.py
```

## Decisiones de diseño y control de costos

| Componente                 | Configuración aplicada                                                                                                                | Por qué                                                                                               |
| :------------------------- | :------------------------------------------------------------------------------------------------------------------------------------ | :---------------------------------------------------------------------------------------------------- |
| **VPC y DNS**              | `10.0.0.0/16`, `enableDnsSupport` y `enableDnsHostnames` activos                                                                      | Espacio amplio y soporte para resolución privada / futuros endpoints                                  |
| **Subredes Multi-AZ**      | 2 públicas (`10.0.1.0/24`, `10.0.2.0/24`) y 2 privadas (`10.0.10.0/24`, `10.0.11.0/24`) en `us-east-1a` y `us-east-1b`                | Alta disponibilidad y separación clara por capa                                                       |
| **IP pública automática**  | `MapPublicIpOnLaunch: false` en las 4 subredes                                                                                        | Evita asignar IPv4 públicas por accidente (y evita su cargo por hora)                                 |
| **Tablas de rutas**        | `rtb-public` (`0.0.0.0/0` → IGW) y `rtb-private` (sin ruta por defecto)                                                               | Garantiza aislamiento real de la capa privada                                                         |
| **Acceso privado a S3**    | VPC Gateway Endpoint (`com.amazonaws.us-east-1.s3`) asociado a `rtb-private`                                                          | Tráfico hacia S3 sin salir a internet y **sin cargo fijo**                                            |
| **Security Groups**        | `sg-web-public` (sin `22`/`3389`, egress acotado) y `sg-app-private` (regla de entrada referenciando a `sg-web-public` en `TCP/8080`) | Mínimo privilegio en red y prevención de dependencias circulares separando `AppPrivateIngressFromWeb` |
| **NACL privada**           | `nacl-private` asociada a ambas subredes privadas                                                                                     | Defensa adicional _stateless_ con retorno explícito de puertos efímeros (`1024-65535`)                |
| **Exports CloudFormation** | `VpcId`, `VpcCidr`, IDs de subredes, Security Groups y `S3GatewayEndpointId`                                                          | Reutilización directa desde stacks de cómputo posteriores                                             |

### Qué se omitió a propósito para no generar cargos

- **NAT Gateway:** tiene cargo fijo por hora y por GB procesado; dejar uno encendido por AZ en un laboratorio consume créditos innecesariamente.
- **Interface VPC Endpoints (PrivateLink):** también generan costo fijo por hora en cada AZ. Solo se despliegan temporalmente cuando un laboratorio los necesita (por ejemplo, para pruebas con SSM Session Manager) y se destruyen al terminar.
- **Instancias EC2 y Elastic IPs:** este proyecto cubre únicamente la capa base de red.

## Requisitos y permisos (mínimo privilegio)

1. **Separación de identidades (continuando el Proyecto 1):**
   - El stack de CloudFormation se crea y elimina desde la consola con la identidad humana de administración (MFA activo).
   - La verificación desde terminal se ejecuta con la identidad programática de solo lectura heredando permisos desde un grupo (`CLI-Auditors`).
2. **Política `VPCInspectorReadOnly`:** crea una política administrada por el cliente con `vpc-inspector-readonly.json` (solo acciones `ec2:Describe*`) y adjúntala al grupo de auditores CLI.
3. **Entorno virtual de Python:** reutiliza el `.venv` en la raíz del repositorio (con `boto3` instalado desde `01-iam-security-auditor/requirements.txt`).

## Cómo desplegar y verificar

### 1. Desplegar en CloudFormation

1. En la consola de AWS (`us-east-1`), abre **CloudFormation → Create stack → With new resources (standard)**.
2. Selecciona **Choose an existing template → Upload a template file** y sube `02-segmented-vpc-network/vpc-stack.yaml`.
3. Nombra el stack `portfolio-vpc-stack`, conserva los parámetros por defecto (`portfolio`, `10.0.0.0/16`, puerto interno `8080`) y pulsa **Submit**.
4. Espera a que el stack pase a `CREATE_COMPLETE`.

### 2. Validar desde Git Bash (solo lectura)

```bash
./.venv/Scripts/python.exe -u 02-segmented-vpc-network/verify_vpc.py --anonymize
```

_(En Linux/macOS usa `./.venv/bin/python`. La bandera `--anonymize` reemplaza el ID de cuenta, usuario y recursos por alias seguros para documentación.)_

### 3. Limpiar cuando ya no se necesite

```bash
# Desde consola (identidad admin): CloudFormation -> portfolio-vpc-stack -> Delete
```

Al ser un único stack de red sin recursos dependientes externos, CloudFormation elimina todo en orden limpio.

## Resultado de verificación

Ejecución real del validador tras el despliegue del stack (`portfolio-vpc-stack` en `us-east-1`):

```text
=== VPC Segmented Network Verifier (2026-12-31 02:00:38 UTC) ===
Region: us-east-1 | Modo anonimizado: True
Identidad: arn:aws:iam::<ACCOUNT_ID>:user/<CLI_USER> (cuenta <ACCOUNT_ID>)

[PASS] VPC CIDR -> <VPC_ID> usa 10.0.0.0/16
[PASS] DNS en VPC -> enableDnsSupport y enableDnsHostnames activos
[PASS] Subredes publicas Multi-AZ -> 2 subredes en us-east-1a, us-east-1b
[PASS] Subredes privadas Multi-AZ -> 2 subredes en us-east-1a, us-east-1b
[PASS] Sin IP publica automatica -> MapPublicIpOnLaunch=False en las 4 subredes
[PASS] Internet Gateway -> Adjunto: <IGW_ID>
[PASS] Control de costos (NAT) -> 0 NAT Gateways activos
[PASS] Control de costos (PrivateLink) -> 0 Interface Endpoints activos
[PASS] S3 Gateway Endpoint -> Disponible (<VPCE_S3>) hacia com.amazonaws.us-east-1.s3
[PASS] Tablas de rutas separadas -> Publica=<RTB_PUBLIC> | Privada=<RTB_PRIVATE>
[PASS] Ruta publica a internet -> 0.0.0.0/0 -> IGW
[PASS] Aislamiento privado -> Sin ruta por defecto 0.0.0.0/0 ni ::/0
[PASS] Ruta privada a S3 -> Prefix list de S3 -> Gateway Endpoint
[PASS] SG publico sin SSH/RDP -> <SG_WEB_PUBLIC> sin 22/3389 abierto a internet
[PASS] SG publico egress acotado -> <SG_WEB_PUBLIC> sin salida total (-1) a internet
[PASS] SG privado (SG-a-SG) -> <SG_APP_PRIVATE> solo acepta TCP/8080 desde <SG_WEB_PUBLIC>
[PASS] NACL privada -> <NACL_PRIVATE> asociada a subredes privadas con retorno efimero

=== Resumen de verificacion ===
PASS: 17 | WARN: 0 | FAIL: 0
```

## Qué agregaría en un entorno productivo

- **VPC Flow Logs** enviados a S3 o CloudWatch Logs para auditar tráfico aceptado y rechazado.
- **NAT Gateways por AZ** (si las cargas privadas requieren salida a internet) o **Interface VPC Endpoints** para servicios internos como SSM, ECR y Secrets Manager.
- **Validación automatizada de plantillas** en CI/CD (por ejemplo, `cfn-lint` o `checkov`) y manejo de estado con **GitHub Actions** y roles OIDC.
- **Restricción adicional en el Gateway Endpoint de S3** mediante una _Endpoint Policy_ limitada solo a los buckets permitidos.
