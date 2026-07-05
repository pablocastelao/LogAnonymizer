#!/usr/bin/env python3

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
PY_CLI = ROOT / "python" / "log_anonymizer.py"
NODE_CLI = ROOT / "node" / "log-anonymizer.mjs"
REPORT_DIR = ROOT / "reports"


@dataclass
class Case:
    name: str
    text: str
    enabled_types: list[str]
    custom_rules: list[dict[str, Any]] = field(default_factory=list)
    sensitive: list[str] = field(default_factory=list)
    must_remain: list[str] = field(default_factory=list)
    must_contain: list[str] = field(default_factory=list)
    must_not_contain: list[str] = field(default_factory=list)
    preserve_crlf: bool = False
    note: str = ""


def c(
    name: str,
    text: str,
    enabled_types: list[str],
    *,
    custom_rules: list[dict[str, Any]] | None = None,
    sensitive: list[str] | None = None,
    must_remain: list[str] | None = None,
    must_contain: list[str] | None = None,
    must_not_contain: list[str] | None = None,
    preserve_crlf: bool = False,
    note: str = "",
) -> Case:
    return Case(
        name=name,
        text=text,
        enabled_types=enabled_types,
        custom_rules=custom_rules or [],
        sensitive=sensitive or [],
        must_remain=must_remain or [],
        must_contain=must_contain or [],
        must_not_contain=must_not_contain or [],
        preserve_crlf=preserve_crlf,
        note=note,
    )


CASES: list[Case] = [
    c(
        "Apache con URL absoluta, email codificado, token y usuario",
        '203.0.113.9 - - [05/Jul/2026:10:15:31 +0200] "GET https://shop.example.com/login?email=alice%40corp.example.com&token=ABCdef1234567890 HTTP/1.1" 200 user=alice email=alice@corp.example.com\n',
        ["url", "email", "ipv4", "username", "token", "domain"],
        sensitive=["203.0.113.9", "shop.example.com", "alice%40corp.example.com", "ABCdef1234567890", "alice@corp.example.com", "user=alice"],
        must_remain=['"GET ', ' HTTP/1.1"', " 200 "],
    ),
    c(
        "JSON compacto con userName custom, password, IP y correo",
        '{"ts":"2026-07-05T08:01:02Z","src_ip":"10.1.2.3","userName":"Maria Garcia","email":"m.garcia@empresa.es","password":"SuperSecret123"}\n',
        ["ipv4", "email", "token", "json-username"],
        custom_rules=[{"id": "json-username", "label": "JSON username", "replacementKind": "username", "pattern": '"userName"\\s*:\\s*"([^"]+)"', "groupIndex": 1}],
        sensitive=["10.1.2.3", "Maria Garcia", "m.garcia@empresa.es", "SuperSecret123"],
        must_remain=['"ts":"2026-07-05T08:01:02Z"', '"src_ip":', '"userName":', '"email":', '"password":'],
    ),
    c(
        "CEF firewall con usuarios, MAC, IPs y SessionKey",
        "CEF:0|Vendor|FW|7.2|traffic|allow|5|src=172.16.4.10 dst=8.8.8.8 srcuser=jdoe dstuser='Finance Admin' smac=AA:BB:CC:DD:EE:FF cs1Label=SessionKey cs1=nsslvpn:69d60c4700000000\n",
        ["ipv4", "username", "mac", "token"],
        sensitive=["172.16.4.10", "8.8.8.8", "jdoe", "Finance Admin", "AA:BB:CC:DD:EE:FF", "nsslvpn:69d60c4700000000"],
        must_remain=["CEF:0|Vendor|FW|7.2|traffic|allow|5|", "src=", "dst=", "srcuser=", "dstuser='", "cs1Label=SessionKey cs1="],
    ),
    c(
        "Windows event con dominio de usuario y SID via regex custom",
        "EventID=4624 Account Name: ACME\\jsmith TargetUserSid=S-1-5-21-1111111111-2222222222-3333333333-1001 Workstation=DESKTOP-7F9Q\n",
        ["win-account", "sid"],
        custom_rules=[
            {"id": "win-account", "label": "Windows account", "replacementKind": "username", "pattern": "Account Name:\\s+([^\\s]+)", "groupIndex": 1},
            {"id": "sid", "label": "Windows SID", "replacementKind": "generic", "pattern": "(S-1-5-21-[0-9-]+)", "groupIndex": 1},
        ],
        sensitive=["ACME", "jsmith", "S-1-5-21-1111111111-2222222222-3333333333-1001"],
        must_remain=["EventID=4624", "Account Name: ", "TargetUserSid=", "Workstation=DESKTOP-7F9Q"],
        must_contain=["\\"],
        note="El dominio de cuenta tambien debe anonimizarse, pero sin borrar la estructura DOMINIO\\usuario.",
    ),
    c(
        "AWS CloudTrail con ARN de usuario custom y accessKeyId",
        '{"eventSource":"signin.amazonaws.com","userIdentity":{"arn":"arn:aws:iam::123456789012:user/prod-admin.jane","accessKeyId":"FAKE_AWS_ACCESS_KEY_ID"},"sourceIPAddress":"198.51.100.22"}\n',
        ["aws-arn-user", "token", "ipv4"],
        custom_rules=[{"id": "aws-arn-user", "label": "AWS ARN user", "replacementKind": "username", "pattern": "arn:aws:iam::\\d+:user/([^\"',}\\s]+)", "groupIndex": 1}],
        sensitive=["prod-admin.jane", "FAKE_AWS_ACCESS_KEY_ID", "198.51.100.22"],
        must_remain=['"eventSource":"signin.amazonaws.com"', "arn:aws:iam::123456789012:user/", '"accessKeyId":"', '"sourceIPAddress":"'],
    ),
    c(
        "Kubernetes ingress con bearer, namespace y usuario custom",
        'time="2026-07-05T08:04:00Z" namespace=payments pod=api-7d98 user="svc-payments" Authorization="Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature" remote_addr=192.0.2.15\n',
        ["token", "username", "ipv4", "k8s-namespace"],
        custom_rules=[{"id": "k8s-namespace", "label": "K8s namespace", "replacementKind": "generic", "pattern": "namespace=([^\\s]+)", "groupIndex": 1}],
        sensitive=["payments", "svc-payments", "eyJhbGciOiJIUzI1NiJ9.payload.signature", "192.0.2.15"],
        must_remain=['time="2026-07-05T08:04:00Z"', "namespace=", "pod=api-7d98", 'Authorization="Bearer ', "remote_addr="],
    ),
    c(
        "Nginx IPv6 con email URL-encoded en query",
        '2001:db8:85a3::8a2e:370:7334 - - [05/Jul/2026:08:05:00 +0000] "GET /reset?email=bob.smith%40example.net HTTP/2.0" 302\n',
        ["ipv6", "email"],
        sensitive=["2001:db8:85a3::8a2e:370:7334", "bob.smith%40example.net"],
        must_remain=['"GET /reset?email=', " HTTP/2.0", " 302"],
    ),
    c(
        "XML con accessToken y secretAccessKey",
        "<Envelope><Auth><accessToken>xmlAccessTokenValue1234567890</accessToken><secretAccessKey>wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY</secretAccessKey></Auth></Envelope>\n",
        ["token"],
        sensitive=["xmlAccessTokenValue1234567890", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"],
        must_remain=["<Envelope><Auth><accessToken>", "</accessToken><secretAccessKey>", "</secretAccessKey></Auth></Envelope>"],
    ),
    c(
        "CSV con telefono, email y DNI",
        'id,name,email,phone,dni\n42,"Lopez, Ana",ana.lopez@example.es,"+34 600 123 456",12345678Z\n',
        ["email", "phone", "dni", "csv-name"],
        custom_rules=[{"id": "csv-name", "label": "CSV quoted name", "replacementKind": "username", "pattern": "^\\d+,\"([^\"]+)\",", "groupIndex": 1}],
        sensitive=["Lopez, Ana", "ana.lopez@example.es", "+34 600 123 456", "12345678Z"],
        must_remain=['id,name,email,phone,dni', '42,"', '",user', '"'],
        note="La prueba usa una regex custom para el nombre porque no hay etiqueta user/name generica alrededor del campo CSV.",
    ),
    c(
        "Sudo syslog con usuario automatico y TTY que debe permanecer",
        "Jul  5 10:06:01 host sudo: pam_unix(sudo:session): session opened for user root by deploy(uid=1001) tty=/dev/pts/3\n",
        ["username", "sudo-target-user", "sudo-by-user"],
        custom_rules=[
            {"id": "sudo-target-user", "label": "sudo target user", "replacementKind": "username", "pattern": "for user ([^\\s]+)", "groupIndex": 1},
            {"id": "sudo-by-user", "label": "sudo by user", "replacementKind": "username", "pattern": " by ([^(\\s]+)\\(uid=", "groupIndex": 1},
        ],
        sensitive=["root", "deploy(uid=1001"],
        must_remain=["Jul  5 10:06:01 host sudo:", "pam_unix(sudo:session): session opened for user ", " by ", "(uid=1001)", "tty=/dev/pts/3"],
        note="Aqui lo correcto es perfil custom de sudo; hacerlo global por defecto puede generar falsos positivos con texto libre.",
    ),
    c(
        "URL con credenciales y puerto",
        'upstream="https://alice:Passw0rd123@vpn.customer.internal:8443/login?redirect=https%3A%2F%2Fportal.customer.internal%2Fhome&token=abc12345678901234567890"\n',
        ["url"],
        sensitive=["alice", "Passw0rd123", "vpn.customer.internal", "portal.customer.internal", "abc12345678901234567890"],
        must_remain=['upstream="https://', ':8443', '"'],
        must_contain=["@"],
        note="Preserve the user:password@ shape with anonymized values and keep the port.",
    ),
    c(
        "Consistencia de reemplazo para email repetido",
        "from=ceo@example.com to=ceo@example.com cc=assistant@example.com msg='ceo@example.com approved'\n",
        ["email"],
        sensitive=["ceo@example.com", "assistant@example.com"],
        must_remain=["from=", " to=", " cc=", " msg='", " approved'"],
    ),
    c(
        "Solapamiento email y dominios",
        "email=Ana.Smith@Example.COM host=customer-secret.internal ref=portal.example.com\n",
        ["email", "domain"],
        sensitive=["Ana.Smith@Example.COM", "customer-secret.internal", "portal.example.com"],
        must_remain=["email=", " host=", " ref="],
    ),
    c(
        "Falso positivo: version semantica parece IPv4",
        "component=api version=1.2.3.4 build=20260705 remote=198.51.100.99\n",
        ["ipv4"],
        sensitive=["198.51.100.99"],
        must_remain=["version=1.2.3.4", "component=api", "build=20260705"],
        note="version=1.2.3.4 no deberia tratarse como IP real.",
    ),
    c(
        "Falso positivo: trace_id hex de 32 caracteres",
        "trace_id=4f8a1b2c3d4e5f60718293a4b5c6d7e8 span_id=abc123 status=ok user=carol\n",
        ["hash", "username"],
        sensitive=["user=carol"],
        must_remain=["trace_id=4f8a1b2c3d4e5f60718293a4b5c6d7e8", "span_id=abc123", "status=ok"],
        note="El hash generico puede anonimizar IDs tecnicos que no son PII.",
    ),
    c(
        "Falso positivo: codigo de ticket con forma DNI",
        "ticket=12345678Z status=open reporter=helpdesk\n",
        ["dni", "reporter"],
        sensitive=["reporter=helpdesk"],
        custom_rules=[{"id": "reporter", "label": "Reporter", "replacementKind": "username", "pattern": "reporter=([^\\s]+)", "groupIndex": 1}],
        must_remain=["ticket=12345678Z", "status=open"],
        note="Un identificador de ticket con formato DNI se anonimiza indebidamente.",
    ),
    c(
        "Numero de tarjeta e IBAN no soportados por detectores automaticos",
        "payment card=4111-1111-1111-1111 iban=ES91 2100 0418 4502 0005 1332 user=billing@example.com amount=19.95\n",
        ["email", "card", "iban"],
        sensitive=["4111-1111-1111-1111", "ES91 2100 0418 4502 0005 1332", "billing@example.com"],
        must_remain=["payment card=", " iban=", " amount=19.95"],
        note="Faltan detectores/tipos para tarjetas PAN e IBAN en distintos formatos.",
    ),
    c(
        "IPv4 invalidas no deben tocarse",
        "bad_ip=999.999.999.999 also_bad=256.0.0.1 good_ip=203.0.113.200\n",
        ["ipv4"],
        sensitive=["203.0.113.200"],
        must_remain=["bad_ip=999.999.999.999", "also_bad=256.0.0.1"],
    ),
    c(
        "Tres formatos de MAC",
        "mac1=AA:BB:CC:DD:EE:FF mac2=aa-bb-cc-dd-ee-01 mac3=aabb.ccdd.ee02\n",
        ["mac"],
        sensitive=["AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-01", "aabb.ccdd.ee02"],
        must_remain=["mac1=", " mac2=", " mac3="],
    ),
    c(
        "UUID correlacionable y email",
        "request_id=550e8400-e29b-41d4-a716-446655440000 owner=owner@example.org\n",
        ["uuid", "email"],
        sensitive=["550e8400-e29b-41d4-a716-446655440000", "owner@example.org"],
        must_remain=["request_id=", " owner="],
        note="A diferencia del trace_id hex generico, UUID es un formato estandar y se habilito explicitamente el type uuid.",
    ),
    c(
        "Falso positivo: paquete Java contiene dominio interno",
        "Exception at com.acme.internal.Service.call(Service.java:42) client=198.51.100.7\n",
        ["domain", "ipv4"],
        sensitive=["198.51.100.7"],
        must_remain=["com.acme.internal.Service", "Exception at ", "(Service.java:42)"],
        note="No es una URL: es un nombre de paquete/clase Java. El detector de dominio no deberia tocarlo en ese contexto.",
    ),
    c(
        "URL seguida de coma y parentesis",
        "callback=(https://api.example.com/v1/users?id=1234567890), status=done\n",
        ["url"],
        sensitive=["api.example.com", "1234567890"],
        must_remain=["callback=(", "), status=done"],
    ),
    c(
        "JSON pretty con username custom y dominio automatico",
        '{\n  "userName": "service.account",\n  "homeDomain": "corp.example.com",\n  "ok": true\n}\n',
        ["json-username", "domain"],
        custom_rules=[{"id": "json-username", "label": "JSON username", "replacementKind": "username", "pattern": '"userName"\\s*:\\s*"([^"]+)"', "groupIndex": 1}],
        sensitive=["service.account", "corp.example.com"],
        must_remain=['{\n  "userName": "', '\n  "homeDomain": "', '\n  "ok": true\n}'],
    ),
    c(
        "ARN de rol no cubierto por regla de usuario",
        '{"arn":"arn:aws:sts::123456789012:assumed-role/AdminRole/jane.doe@example.com","sourceIPAddress":"203.0.113.44"}\n',
        ["email", "ipv4", "aws-arn-user"],
        custom_rules=[{"id": "aws-arn-user", "label": "AWS ARN user", "replacementKind": "username", "pattern": "arn:aws:iam::\\d+:user/([^\"',}\\s]+)", "groupIndex": 1}],
        sensitive=["jane.doe@example.com", "203.0.113.44"],
        must_remain=["arn:aws:sts::123456789012:assumed-role/AdminRole/", '"sourceIPAddress":"'],
    ),
    c(
        "LDAP User con email entre parentesis",
        "User='(felipe.martinez@example.com)@(LDAP_UA)' Group='CN=Finanzas,OU=Madrid,DC=corp,DC=local'\n",
        ["email", "ldap-cn"],
        custom_rules=[{"id": "ldap-cn", "label": "LDAP CN", "replacementKind": "generic", "pattern": "CN=([^,']+)", "groupIndex": 1}],
        sensitive=["felipe.martinez@example.com", "Finanzas"],
        must_remain=["User='(", ")@(LDAP_UA)' Group='CN=", ",OU=Madrid,DC=corp,DC=local'"],
    ),
    c(
        "Token base64 con slash y plus",
        "client_secret=s9X+/abCDefGhIjKlMnOpQrStUvWxYz0123456789== service=oauth\n",
        ["token"],
        sensitive=["s9X+/abCDefGhIjKlMnOpQrStUvWxYz0123456789=="],
        must_remain=["client_secret=", " service=oauth"],
    ),
    c(
        "Private key en una sola linea",
        'private_key="-----BEGIN SAMPLE PRIVATE KEY-----ABCDEF1234567890-----END SAMPLE PRIVATE KEY-----" key_id=prod-01\n',
        ["token"],
        sensitive=["-----BEGIN SAMPLE PRIVATE KEY-----ABCDEF1234567890-----END SAMPLE PRIVATE KEY-----"],
        must_remain=['private_key="', '" key_id=prod-01'],
    ),
    c(
        "SSH SHA256 fingerprint",
        "ssh fingerprint SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCD host=git.internal\n",
        ["token", "domain"],
        sensitive=["AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCD", "git.internal"],
        must_remain=["ssh fingerprint SHA256:", " host="],
    ),
    c(
        "Literal custom para tenant",
        "tenant=ContosoEU-Prod project=ContosoEU-Prod billing=shared\n",
        ["tenant"],
        custom_rules=[{"id": "tenant", "label": "Tenant literal", "mode": "literal", "value": "ContosoEU-Prod", "replacementKind": "generic"}],
        sensitive=["ContosoEU-Prod"],
        must_remain=["tenant=", " project=", " billing=shared"],
    ),
    c(
        "Hostname custom en campo device",
        'device="fw-madrid-01.corp.local" peer="fw-barcelona-02.corp.local"\n',
        ["device-host", "peer-host"],
        custom_rules=[
            {"id": "device-host", "label": "Device hostname", "replacementKind": "hostname", "pattern": 'device="([^"]+)"', "groupIndex": 1},
            {"id": "peer-host", "label": "Peer hostname", "replacementKind": "hostname", "pattern": 'peer="([^"]+)"', "groupIndex": 1},
        ],
        sensitive=["fw-madrid-01.corp.local", "fw-barcelona-02.corp.local"],
        must_remain=['device="', '" peer="', '"'],
    ),
    c(
        "Usuarios con espacios y coma",
        'user="John Smith" username=\'Doe, Jane\' login=plain.user\n',
        ["username"],
        sensitive=["John Smith", "Doe, Jane", "plain.user"],
        must_remain=['user="', '" username=\'', "' login="],
        note="Aqui funciona sin custom porque los valores estan en campos etiquetados user/username/login.",
    ),
    c(
        "Email URL-encoded y email normal en la misma linea",
        "redirect=/welcome?mail=ana.lopez%40example.es fallback=ana.lopez@example.es\n",
        ["email"],
        sensitive=["ana.lopez%40example.es", "ana.lopez@example.es"],
        must_remain=["redirect=/welcome?mail=", " fallback="],
    ),
    c(
        "Telefono internacional standalone",
        "Contact +44 20 7946 0958 for incident INC-20260705\n",
        ["phone"],
        sensitive=["+44 20 7946 0958"],
        must_remain=["Contact ", " for incident INC-20260705"],
    ),
    c(
        "Telefono nacional etiquetado",
        "mobile=0034611222333 phone=600123456 ext=42\n",
        ["phone"],
        sensitive=["0034611222333", "600123456"],
        must_remain=["mobile=", " phone=", " ext=42"],
        must_not_contain=["+1 555 010"],
        note="El valor queda anonimizado, pero no conserva formato/longitud del telefono original.",
    ),
    c(
        "XML clientSecret y refreshToken",
        "<clientSecret>clientSecretValue1234567890</clientSecret><refreshToken>refreshTokenValue1234567890</refreshToken>\n",
        ["token"],
        sensitive=["clientSecretValue1234567890", "refreshTokenValue1234567890"],
        must_remain=["<clientSecret>", "</clientSecret><refreshToken>", "</refreshToken>"],
    ),
    c(
        "SQL connection log con db_user custom",
        "db_user=app_admin db=prod host=10.0.2.15 password=dbPassword123456 duration=31ms\n",
        ["db-user", "ipv4", "token"],
        custom_rules=[{"id": "db-user", "label": "DB user", "replacementKind": "username", "pattern": "db_user=([^\\s]+)", "groupIndex": 1}],
        sensitive=["app_admin", "10.0.2.15", "dbPassword123456"],
        must_remain=["db_user=", " db=prod host=", " password=", " duration=31ms"],
    ),
    c(
        "Postgres URL no HTTP no soportada por detector URL",
        "dsn=postgres://alice:secret123@db.customer.internal:5432/payments?sslmode=require\n",
        ["url", "domain"],
        sensitive=["alice", "secret123", "db.customer.internal"],
        must_remain=["dsn=postgres://", "@", ":5432", "?q="],
        note="El detector URL cubre ahora esquemas no HTTP y sustituye usuario/password/host/path/query conservando estructura URI y puerto.",
    ),
    c(
        "S3 HTTPS con query firmado",
        "GET https://bucket.s3.amazonaws.com/private/report.csv?X-Amz-Credential=FAKE_AWS_ACCESS_KEY_ID&X-Amz-Signature=0123456789abcdef0123456789abcdef\n",
        ["url"],
        sensitive=["bucket.s3.amazonaws.com", "FAKE_AWS_ACCESS_KEY_ID", "0123456789abcdef0123456789abcdef"],
        must_remain=["GET https://"],
    ),
    c(
        "JWT sin etiqueta",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbmFAZXhhbXBsZS5lcyJ9.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk\n",
        ["token"],
        sensitive=["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbmFAZXhhbXBsZS5lcyJ9.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"],
        must_remain=["jwt="],
    ),
    c(
        "authorization lowercase bearer",
        "authorization: Bearer lowerBearerToken1234567890 remote=203.0.113.77\n",
        ["token", "ipv4"],
        sensitive=["lowerBearerToken1234567890", "203.0.113.77"],
        must_remain=["authorization: Bearer ", " remote="],
    ),
    c(
        "CEF SessionKey separado por comillas",
        "cs2Label=SessionKey cs2='vpnSessionSecretABC1234567890' msg=connected\n",
        ["token"],
        sensitive=["vpnSessionSecretABC1234567890"],
        must_remain=["cs2Label=SessionKey cs2='", "' msg=connected"],
        note="Puede resolverse con regex custom de CEF o ampliando el detector built-in para csN entre comillas.",
    ),
    c(
        "Regex custom con groupName",
        "actor=<user id='u-123' name='Pat Lee'> action=delete\n",
        ["actor-name"],
        custom_rules=[{"id": "actor-name", "label": "Actor name", "replacementKind": "username", "pattern": "name='(?P<actor>[^']+)'", "groupName": "actor"}],
        sensitive=["Pat Lee"],
        must_remain=["actor=<user id='u-123' name='", "'> action=delete"],
    ),
    c(
        "Email escapado unicode en JSON no detectado",
        '{"email":"ana\\u0040example.com","ip":"192.0.2.88"}\n',
        ["email", "ipv4"],
        sensitive=["ana\\u0040example.com", "192.0.2.88"],
        must_remain=['"email":"', '","ip":"'],
        note="The escaped-at email must be anonymized.",
    ),
    c(
        "IPv6 mapeada a IPv4",
        "client=::ffff:192.0.2.128 server=[2001:db8::10]:443\n",
        ["ipv6", "ipv4"],
        sensitive=["192.0.2.128", "2001:db8::10"],
        must_remain=["client=::ffff:", " server=[", "]:443"],
        note="Mide IPv4-mapped IPv6. Ahora se rompe la forma ::ffff:x.y.z.w y queda una direccion invalida/ambigua.",
    ),
    c(
        "Hostname con guiones bajos requiere custom",
        "host=app_node_01.corp.local backup=app-node-02.corp.local\n",
        ["host-field", "domain"],
        custom_rules=[{"id": "host-field", "label": "Host field", "replacementKind": "hostname", "pattern": "host=([^\\s]+)", "groupIndex": 1}],
        sensitive=["app_node_01.corp.local", "app-node-02.corp.local"],
        must_remain=["host=", " backup="],
    ),
    c(
        "Telefono con extension",
        "caller='+1 (415) 555-2671 ext 42' outcome=answered\n",
        ["phone"],
        sensitive=["+1 (415) 555-2671"],
        must_remain=["caller='", " ext 42' outcome=answered"],
        must_not_contain=["+1 555 010"],
        note="Igual que el telefono nacional: anonimiza, pero cambia espacios, parentesis y longitud aparente.",
    ),
    c(
        "URL con path params y query",
        "url=https://api.example.io/users;jsessionid=ABCDEF1234567890/profile?email=sara@example.io\n",
        ["url"],
        sensitive=["api.example.io", "ABCDEF1234567890", "sara@example.io"],
        must_remain=["url=https://"],
    ),
    c(
        "Email entre angulos",
        "From: <john.doe@example.com> To: <ops@example.net>\n",
        ["email"],
        sensitive=["john.doe@example.com", "ops@example.net"],
        must_remain=["From: <", "> To: <", ">"],
    ),
    c(
        "Email en campo user cuando solo se anonimiza username",
        'user="ana@example.com" login=admin\n',
        ["username"],
        sensitive=["admin"],
        must_remain=['user="ana@example.com"', '" login='],
        note="Es comportamiento esperado: si no se activa el type email, el detector username evita tocar correos.",
    ),
    c(
        "CRLF debe conservar formato de salto de linea",
        "user=alice ip=203.0.113.2\r\nuser=bob ip=203.0.113.3\r\n",
        ["username", "ipv4"],
        sensitive=["alice", "bob", "203.0.113.2", "203.0.113.3"],
        must_remain=["user=", " ip="],
        preserve_crlf=True,
        note="Python normaliza CRLF a LF al leer/escribir en modo texto.",
    ),
]


def run_cli(kind: str, input_path: Path, profile_path: Path, output_path: Path) -> dict[str, Any]:
    if kind == "python":
        cmd = [sys.executable, str(PY_CLI), str(input_path), "--profile", str(profile_path), "--out", str(output_path), "--yes", "--force", "--no-preview"]
    else:
        cmd = ["node", str(NODE_CLI), str(input_path), "--profile", str(profile_path), "--out", str(output_path), "--yes", "--force", "--no-preview"]
    completed = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    raw = output_path.read_bytes() if output_path.exists() else b""
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "output": raw.decode("utf-8", errors="replace"),
        "output_bytes": raw,
    }


def evaluate(case: Case, result: dict[str, Any]) -> tuple[str, list[str]]:
    issues: list[str] = []
    output = result["output"]
    if result["returncode"] != 0:
        issues.append(f"el CLI termino con codigo {result['returncode']}: {result['stderr'].strip()}")
        return "MAL", issues
    for value in case.sensitive:
        if value in output:
            issues.append(f"queda valor sensible sin anonimizar: {value!r}")
    for value in case.must_remain:
        if value not in output:
            issues.append(f"se modifico/perdio fragmento que debia permanecer: {value!r}")
    for value in case.must_contain:
        if value not in output:
            issues.append(f"no aparece fragmento esperado: {value!r}")
    for value in case.must_not_contain:
        if value in output:
            issues.append(f"aparece fragmento de formato no deseado: {value!r}")
    if len(case.text.splitlines()) != len(output.splitlines()):
        issues.append("cambio el numero de lineas")
    if case.preserve_crlf and b"\r\n" not in result["output_bytes"]:
        issues.append("no conserva saltos CRLF")
    return ("BIEN" if not issues else "MAL"), issues


def fence(text: str, lang: str = "") -> str:
    if text and not text.endswith("\n"):
        text = f"{text}\n"
    return f"```{lang}\n{text}```"


def build_report(results: list[dict[str, Any]]) -> str:
    total = len(results)
    py_bad = sum(1 for item in results if item["python_rating"] == "MAL")
    node_bad = sum(1 for item in results if item["node_rating"] == "MAL")
    lines = [
        "# Informe de pruebas de tortura LogAnonymizer",
        "",
        f"Casos ejecutados: {total}. Python MAL: {py_bad}. Node MAL: {node_bad}.",
        "",
        "Criterio: BIEN significa que no quedo ningun valor marcado como sensible, se conservaron los fragmentos de formato esperados y no cambio el numero de lineas. MAL incluye falsos negativos, falsos positivos o cambios de formato detectados.",
        "",
    ]
    for index, item in enumerate(results, start=1):
        case: Case = item["case"]
        lines.extend(
            [
                f"## Log {index}: {case.name}",
                "",
                f"Types usados: `{', '.join(case.enabled_types)}`",
                "",
                "Regex/literales custom usados:",
                fence(json.dumps(case.custom_rules, indent=2, ensure_ascii=False), "json"),
                "",
                "Log input:",
                fence(case.text, "log"),
                "",
                "Output Python:",
                fence(item["python"]["output"], "log"),
                "",
                f"Valoracion Python: **{item['python_rating']}** - {format_issues(item['python_issues'])}",
                "",
                "Output Node:",
                fence(item["node"]["output"], "log"),
                "",
                f"Valoracion Node: **{item['node_rating']}** - {format_issues(item['node_issues'])}",
                "",
            ]
        )
        if case.note:
            lines.extend(["Nota:", case.note, ""])
    return "\n".join(lines)


def format_issues(issues: list[str]) -> str:
    if not issues:
        return "anonimizacion y formato esperados."
    return "; ".join(issues)


def main() -> int:
    REPORT_DIR.mkdir(exist_ok=True)
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="log-anonymizer-torture-", dir="/tmp") as tmp:
        tmp_dir = Path(tmp)
        for index, case in enumerate(CASES, start=1):
            input_path = tmp_dir / f"log_{index:02d}.log"
            profile_path = tmp_dir / f"profile_{index:02d}.json"
            py_out = tmp_dir / f"log_{index:02d}.python.out"
            node_out = tmp_dir / f"log_{index:02d}.node.out"
            input_path.write_text(case.text, encoding="utf-8", newline="")
            profile_path.write_text(json.dumps({"enabledTypes": case.enabled_types, "customRules": case.custom_rules}, indent=2), encoding="utf-8")

            py_result = run_cli("python", input_path, profile_path, py_out)
            node_result = run_cli("node", input_path, profile_path, node_out)
            py_rating, py_issues = evaluate(case, py_result)
            node_rating, node_issues = evaluate(case, node_result)
            results.append(
                {
                    "case": case,
                    "python": py_result,
                    "node": node_result,
                    "python_rating": py_rating,
                    "node_rating": node_rating,
                    "python_issues": py_issues,
                    "node_issues": node_issues,
                }
            )

    report = build_report(results)
    report_path = REPORT_DIR / "anonymizer_torture_report.md"
    json_path = REPORT_DIR / "anonymizer_torture_results.json"
    report_path.write_text(report, encoding="utf-8")
    json_ready = []
    for item in results:
        case: Case = item["case"]
        json_ready.append(
            {
                "name": case.name,
                "input": case.text,
                "enabledTypes": case.enabled_types,
                "customRules": case.custom_rules,
                "mustNotContain": case.must_not_contain,
                "pythonOutput": item["python"]["output"],
                "nodeOutput": item["node"]["output"],
                "pythonRating": item["python_rating"],
                "nodeRating": item["node_rating"],
                "pythonIssues": item["python_issues"],
                "nodeIssues": item["node_issues"],
                "note": case.note,
            }
        )
    json_path.write_text(json.dumps(json_ready, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Wrote {report_path}")
    print(f"Wrote {json_path}")
    print(f"Python MAL: {sum(1 for item in results if item['python_rating'] == 'MAL')}/{len(results)}")
    print(f"Node MAL: {sum(1 for item in results if item['node_rating'] == 'MAL')}/{len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
