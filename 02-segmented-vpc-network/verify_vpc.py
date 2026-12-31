import argparse
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError


class Anonymizer:
    """Reemplaza IDs reales de AWS por alias legibles para documentacion publica."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        self._map: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def mask(self, value: str | None, prefix: str) -> str:
        if not value:
            return "<NONE>"
        if not self.enabled:
            return value
        if value not in self._map:
            idx = self._counters.get(prefix, 0) + 1
            self._counters[prefix] = idx
            self._map[value] = f"<{prefix}_{idx:02d}>" if idx > 1 else f"<{prefix}>"
        return self._map[value]


def get_tag(resource: dict, key: str) -> str | None:
    for tag in resource.get("Tags", []):
        if tag.get("Key") == key:
            return tag.get("Value")
    return None


def port_covers(perm: dict, target_port: int) -> bool:
    proto = str(perm.get("IpProtocol", ""))
    if proto == "-1":
        return True
    if proto not in ("tcp", "6"):
        return False
    from_port = perm.get("FromPort")
    to_port = perm.get("ToPort")
    if from_port is None or to_port is None:
        return False
    return int(from_port) <= target_port <= int(to_port)


def is_open_to_internet(perm: dict) -> bool:
    v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
    v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
    return v4 or v6


class Reporter:
    def __init__(self) -> None:
        self.counts = {"PASS": 0, "WARN": 0, "FAIL": 0}

    def log(self, level: str, title: str, detail: str = "") -> None:
        if level in self.counts:
            self.counts[level] += 1
        suffix = f" -> {detail}" if detail else ""
        print(f"[{level}] {title}{suffix}")

    def summary(self) -> int:
        print("\n=== Resumen de verificacion ===")
        print(
            f"PASS: {self.counts['PASS']} | "
            f"WARN: {self.counts['WARN']} | "
            f"FAIL: {self.counts['FAIL']}"
        )
        return 0 if self.counts["FAIL"] == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validador read-only de la VPC segmentada (Proyecto 02)."
    )
    parser.add_argument("--region", default="us-east-1", help="Region de AWS.")
    parser.add_argument(
        "--project-tag",
        default="02-segmented-vpc-network",
        help="Valor de la etiqueta Project de la VPC.",
    )
    parser.add_argument(
        "--expected-cidr", default="10.0.0.0/16", help="CIDR esperado de la VPC."
    )
    parser.add_argument(
        "--app-port",
        type=int,
        default=8080,
        help="Puerto TCP esperado entre capa publica y privada.",
    )
    parser.add_argument(
        "--anonymize",
        action="store_true",
        help="Enmascara IDs de cuenta y recursos para capturas o README.",
    )
    args = parser.parse_args()

    anon = Anonymizer(args.anonymize)
    rep = Reporter()

    session = boto3.Session(region_name=args.region)
    sts = session.client("sts")
    ec2 = session.client("ec2")

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"=== VPC Segmented Network Verifier ({timestamp}) ===")
    print(f"Region: {args.region} | Modo anonimizado: {args.anonymize}")

    try:
        ident = sts.get_caller_identity()
        account_display = anon.mask(ident["Account"], "ACCOUNT_ID")
        arn_display = (
            f"arn:aws:iam::<ACCOUNT_ID>:user/<CLI_USER>"
            if args.anonymize
            else ident["Arn"]
        )
        print(f"Identidad: {arn_display} (cuenta {account_display})\n")

        # 1. VPC
        vpcs = ec2.describe_vpcs(
            Filters=[{"Name": "tag:Project", "Values": [args.project_tag]}]
        )["Vpcs"]
        if not vpcs:
            rep.log(
                "FAIL",
                "VPC encontrada",
                f"No hay ninguna VPC con tag Project={args.project_tag} en {args.region}.",
            )
            return rep.summary()
        if len(vpcs) > 1:
            rep.log(
                "WARN",
                "Multiples VPCs",
                f"Se encontraron {len(vpcs)} VPCs con Project={args.project_tag}; se evalua la primera.",
            )

        vpc = vpcs[0]
        vpc_id = vpc["VpcId"]
        vpc_label = anon.mask(vpc_id, "VPC_ID")

        if vpc.get("CidrBlock") == args.expected_cidr:
            rep.log("PASS", "VPC CIDR", f"{vpc_label} usa {vpc['CidrBlock']}")
        else:
            rep.log(
                "FAIL",
                "VPC CIDR",
                f"Esperado {args.expected_cidr}, actual {vpc.get('CidrBlock')}",
            )

        dns_support = ec2.describe_vpc_attribute(
            VpcId=vpc_id, Attribute="enableDnsSupport"
        )["EnableDnsSupport"]["Value"]
        dns_hostnames = ec2.describe_vpc_attribute(
            VpcId=vpc_id, Attribute="enableDnsHostnames"
        )["EnableDnsHostnames"]["Value"]
        if dns_support and dns_hostnames:
            rep.log("PASS", "DNS en VPC", "enableDnsSupport y enableDnsHostnames activos")
        else:
            rep.log(
                "FAIL",
                "DNS en VPC",
                f"enableDnsSupport={dns_support}, enableDnsHostnames={dns_hostnames}",
            )

        # 2. Subredes Multi-AZ
        subnets = ec2.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["Subnets"]
        public_subnets = [s for s in subnets if get_tag(s, "Tier") == "public"]
        private_subnets = [s for s in subnets if get_tag(s, "Tier") == "private"]

        pub_azs = sorted({s["AvailabilityZone"] for s in public_subnets})
        priv_azs = sorted({s["AvailabilityZone"] for s in private_subnets})

        if len(public_subnets) == 2 and len(pub_azs) == 2:
            rep.log("PASS", "Subredes publicas Multi-AZ", f"2 subredes en {', '.join(pub_azs)}")
        else:
            rep.log(
                "FAIL",
                "Subredes publicas Multi-AZ",
                f"{len(public_subnets)} subredes en {len(pub_azs)} AZ(s)",
            )

        if len(private_subnets) == 2 and len(priv_azs) == 2:
            rep.log("PASS", "Subredes privadas Multi-AZ", f"2 subredes en {', '.join(priv_azs)}")
        else:
            rep.log(
                "FAIL",
                "Subredes privadas Multi-AZ",
                f"{len(private_subnets)} subredes en {len(priv_azs)} AZ(s)",
            )

        auto_ip_subnets = [
            anon.mask(s["SubnetId"], "SUBNET")
            for s in subnets
            if s.get("MapPublicIpOnLaunch")
        ]
        if not auto_ip_subnets:
            rep.log("PASS", "Sin IP publica automatica", "MapPublicIpOnLaunch=False en las 4 subredes")
        else:
            rep.log(
                "FAIL",
                "Sin IP publica automatica",
                f"Activa en: {', '.join(auto_ip_subnets)}",
            )

        # 3. Internet Gateway
        igws = ec2.describe_internet_gateways(
            Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
        )["InternetGateways"]
        if len(igws) == 1:
            igw_id = igws[0]["InternetGatewayId"]
            rep.log("PASS", "Internet Gateway", f"Adjunto: {anon.mask(igw_id, 'IGW_ID')}")
        else:
            igw_id = None
            rep.log("FAIL", "Internet Gateway", f"Se esperaban 1 IGW adjunto, hay {len(igws)}")

        # 4. Costos evitados: NAT Gateways y VPC Endpoints
        # Nota: describe_nat_gateways usa Filter (en singular) en la API de EC2.
        nat_gws = ec2.describe_nat_gateways(
            Filter=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["NatGateways"]
        active_nats = [n for n in nat_gws if n.get("State") in ("pending", "available")]
        if not active_nats:
            rep.log("PASS", "Control de costos (NAT)", "0 NAT Gateways activos")
        else:
            rep.log(
                "FAIL",
                "Control de costos (NAT)",
                f"{len(active_nats)} NAT Gateway(s) activos generando cargo",
            )

        endpoints = ec2.describe_vpc_endpoints(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["VpcEndpoints"]
        interface_eps = [e for e in endpoints if e.get("VpcEndpointType") == "Interface"]
        if not interface_eps:
            rep.log("PASS", "Control de costos (PrivateLink)", "0 Interface Endpoints activos")
        else:
            rep.log(
                "WARN",
                "Control de costos (PrivateLink)",
                f"{len(interface_eps)} Interface Endpoint(s) detectados (tienen cargo por hora)",
            )

        s3_service = f"com.amazonaws.{args.region}.s3"
        s3_eps = [
            e
            for e in endpoints
            if e.get("VpcEndpointType") == "Gateway"
            and e.get("ServiceName") == s3_service
            and e.get("State") == "available"
        ]
        s3_ep_id = s3_eps[0]["VpcEndpointId"] if s3_eps else None
        if s3_ep_id:
            rep.log(
                "PASS",
                "S3 Gateway Endpoint",
                f"Disponible ({anon.mask(s3_ep_id, 'VPCE_S3')}) hacia {s3_service}",
            )
        else:
            rep.log("FAIL", "S3 Gateway Endpoint", f"No hay Gateway Endpoint disponible para {s3_service}")

        # 5. Tablas de rutas
        rtbs = ec2.describe_route_tables(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["RouteTables"]
        subnet_to_rtb: dict[str, dict] = {}
        for rtb in rtbs:
            for assoc in rtb.get("Associations", []):
                if assoc.get("SubnetId"):
                    subnet_to_rtb[assoc["SubnetId"]] = rtb

        pub_rtb_ids = {
            subnet_to_rtb[s["SubnetId"]]["RouteTableId"]
            for s in public_subnets
            if s["SubnetId"] in subnet_to_rtb
        }
        priv_rtb_ids = {
            subnet_to_rtb[s["SubnetId"]]["RouteTableId"]
            for s in private_subnets
            if s["SubnetId"] in subnet_to_rtb
        }

        if len(pub_rtb_ids) == 1 and len(priv_rtb_ids) == 1 and pub_rtb_ids != priv_rtb_ids:
            pub_rtb = next(r for r in rtbs if r["RouteTableId"] in pub_rtb_ids)
            priv_rtb = next(r for r in rtbs if r["RouteTableId"] in priv_rtb_ids)
            rep.log(
                "PASS",
                "Tablas de rutas separadas",
                f"Publica={anon.mask(pub_rtb['RouteTableId'], 'RTB_PUBLIC')} | "
                f"Privada={anon.mask(priv_rtb['RouteTableId'], 'RTB_PRIVATE')}",
            )

            pub_has_igw = any(
                r.get("DestinationCidrBlock") == "0.0.0.0/0"
                and igw_id
                and r.get("GatewayId") == igw_id
                for r in pub_rtb.get("Routes", [])
            )
            if pub_has_igw:
                rep.log("PASS", "Ruta publica a internet", "0.0.0.0/0 -> IGW")
            else:
                rep.log("FAIL", "Ruta publica a internet", "Falta ruta 0.0.0.0/0 hacia el IGW")

            priv_has_default = any(
                r.get("DestinationCidrBlock") == "0.0.0.0/0"
                or r.get("DestinationIpv6CidrBlock") == "::/0"
                for r in priv_rtb.get("Routes", [])
            )
            if not priv_has_default:
                rep.log("PASS", "Aislamiento privado", "Sin ruta por defecto 0.0.0.0/0 ni ::/0")
            else:
                rep.log("FAIL", "Aislamiento privado", "La tabla privada tiene una ruta por defecto a internet/NAT")

            priv_has_s3 = any(
                bool(r.get("DestinationPrefixListId"))
                and s3_ep_id
                and r.get("GatewayId") == s3_ep_id
                for r in priv_rtb.get("Routes", [])
            )
            if priv_has_s3:
                rep.log("PASS", "Ruta privada a S3", "Prefix list de S3 -> Gateway Endpoint")
            else:
                rep.log("FAIL", "Ruta privada a S3", "Falta asociar S3 Gateway Endpoint a la tabla privada")
        else:
            rep.log(
                "FAIL",
                "Tablas de rutas separadas",
                f"Asociaciones invalidas (publicas={len(pub_rtb_ids)}, privadas={len(priv_rtb_ids)})",
            )

        # 6. Security Groups (SG-a-SG, sin SSH/22)
        sgs = ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["SecurityGroups"]
        web_sg = next((g for g in sgs if get_tag(g, "Tier") == "public"), None)
        app_sg = next((g for g in sgs if get_tag(g, "Tier") == "private"), None)

        if not web_sg or not app_sg:
            rep.log("FAIL", "Security Groups", "Faltan SGs con etiquetas Tier=public / Tier=private")
        else:
            web_label = anon.mask(web_sg["GroupId"], "SG_WEB_PUBLIC")
            app_label = anon.mask(app_sg["GroupId"], "SG_APP_PRIVATE")

            web_ingress = web_sg.get("IpPermissions", [])
            ssh_or_rdp_open = any(
                is_open_to_internet(p) and (port_covers(p, 22) or port_covers(p, 3389))
                for p in web_ingress
            )
            if not ssh_or_rdp_open:
                rep.log("PASS", "SG publico sin SSH/RDP", f"{web_label} sin 22/3389 abierto a internet")
            else:
                rep.log("FAIL", "SG publico sin SSH/RDP", f"{web_label} expone 22 o 3389 a 0.0.0.0/0 o ::/0")

            web_egress = web_sg.get("IpPermissionsEgress", [])
            web_all_egress = any(
                str(p.get("IpProtocol")) == "-1" and is_open_to_internet(p)
                for p in web_egress
            )
            if not web_all_egress:
                rep.log("PASS", "SG publico egress acotado", f"{web_label} sin salida total (-1) a internet")
            else:
                rep.log("WARN", "SG publico egress acotado", f"{web_label} mantiene salida abierta a todo")

            app_ingress = app_sg.get("IpPermissions", [])
            app_open_inet = any(is_open_to_internet(p) for p in app_ingress)
            app_sg_ref = any(
                port_covers(p, args.app_port)
                and any(
                    pair.get("GroupId") == web_sg["GroupId"]
                    for pair in p.get("UserIdGroupPairs", [])
                )
                for p in app_ingress
            )
            if not app_open_inet and app_sg_ref:
                rep.log(
                    "PASS",
                    "SG privado (SG-a-SG)",
                    f"{app_label} solo acepta TCP/{args.app_port} desde {web_label}",
                )
            else:
                rep.log(
                    "FAIL",
                    "SG privado (SG-a-SG)",
                    f"internet_abierto={app_open_inet}, ref_desde_web={app_sg_ref}",
                )

        # 7. Network ACL privada
        nacls = ec2.describe_network_acls(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["NetworkAcls"]
        priv_ids = {s["SubnetId"] for s in private_subnets}
        custom_priv_nacls = [
            n
            for n in nacls
            if not n.get("IsDefault")
            and priv_ids.issubset({a["SubnetId"] for a in n.get("Associations", [])})
        ]
        if custom_priv_nacls:
            nacl = custom_priv_nacls[0]
            has_ephemeral_in = any(
                not e.get("Egress")
                and e.get("RuleAction") == "allow"
                and str(e.get("Protocol")) in ("6", "-1")
                and (
                    str(e.get("Protocol")) == "-1"
                    or (
                        e.get("PortRange", {}).get("From", 99999) <= 1024
                        and e.get("PortRange", {}).get("To", 0) >= 65535
                    )
                )
                for e in nacl.get("Entries", [])
            )
            if has_ephemeral_in:
                rep.log(
                    "PASS",
                    "NACL privada",
                    f"{anon.mask(nacl['NetworkAclId'], 'NACL_PRIVATE')} asociada a subredes privadas con retorno efimero",
                )
            else:
                rep.log(
                    "WARN",
                    "NACL privada",
                    "Asociada, pero falta regla de entrada para puertos efimeros 1024-65535",
                )
        else:
            rep.log("FAIL", "NACL privada", "Las subredes privadas no comparten una NACL personalizada")

    except ClientError as exc:
        rep.log("FAIL", "Error de AWS API", f"{exc.response['Error']['Code']}: {exc.response['Error']['Message']}")

    return rep.summary()


if __name__ == "__main__":
    sys.exit(main())