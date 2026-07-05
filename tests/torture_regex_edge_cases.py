#!/usr/bin/env python3

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from torture_anonymizer_cases import REPORT_DIR, ROOT, Case, evaluate, fence, format_issues, run_cli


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
        "Email con apostrofe valido",
        "mail=o'connor@example.com backup=ops@example.com\n",
        ["email"],
        sensitive=["o'connor@example.com", "ops@example.com"],
        must_remain=["mail=", " backup="],
        must_not_contain=["mail=o'"],
        note="El apostrofe en la parte local es un caso real y valido; suele romper validadores/regex simplificados.",
    ),
    c(
        "Email con signo mas y subdominio",
        "recipient=first.last+alerts@sub.mail.example.co.uk route=smtp\n",
        ["email"],
        sensitive=["first.last+alerts@sub.mail.example.co.uk"],
        must_remain=["recipient=", " route=smtp"],
    ),
    c(
        "Email escapado JSON con doble backslash",
        r'{"mail":"ana\\u0040example.com","plain":"bob@example.net"}' + "\n",
        ["email"],
        sensitive=[r"ana\\u0040example.com", "bob@example.net"],
        must_remain=['{"mail":"', '","plain":"', '"}'],
        note="Algunos logs serializan barras invertidas dobles antes de llegar al anonymizer.",
    ),
    c(
        "JSON URL with escaped slashes",
        r'{"url":"https:\/\/api.customer.internal\/v1\/users?email=ana@example.com&token=abc123456789012345"}' + "\n",
        ["url", "email", "token"],
        sensitive=["api.customer.internal", "ana@example.com", "abc123456789012345"],
        must_remain=[r'{"url":"https:\/\/', '"}'],
        note="Forma comun en JSON: https:\\/\\/ no casa con un detector URL ingenuo.",
    ),
    c(
        "URL IPv6 literal con puerto y credenciales",
        'endpoint="https://alice:secret@[2001:db8::5]:9443/admin?session=abcdef1234567890"\n',
        ["url"],
        sensitive=["alice", "secret", "2001:db8::5", "abcdef1234567890"],
        must_remain=['endpoint="https://', "@", ":9443", "?q=", '"'],
    ),
    c(
        "URL con punto final de frase",
        "Open https://portal.customer.example.com/path/to/report. Then retry.\n",
        ["url"],
        sensitive=["portal.customer.example.com", "/path/to/report"],
        must_remain=["Open https://", ". Then retry."],
    ),
    c(
        "URL con parentesis balanceados en path",
        "wiki=https://kb.example.com/display/Runbook_(EU)?owner=ops@example.com status=ok\n",
        ["url"],
        sensitive=["kb.example.com", "ops@example.com", "Runbook_(EU)"],
        must_remain=["wiki=https://", " status=ok"],
        note="Regexes that trim a trailing ')' can damage paths with parentheses.",
    ),
    c(
        "URI file con ruta local sensible",
        "attachment=file:///tmp/example-lab/customer-a/report.txt owner=sample-user\n",
        ["url", "owner"],
        custom_rules=[{"id": "owner", "label": "Owner", "replacementKind": "username", "pattern": "owner=([^\\s]+)", "groupIndex": 1}],
        sensitive=["/tmp/example-lab/customer-a/report.txt", "sample-user"],
        must_remain=["attachment=file://", " owner="],
    ),
    c(
        "Credenciales en URI MySQL de entorno",
        "DATABASE_URL=mysql://db-user:dbPass123@mysql.customer.internal:3306/payments?useSSL=true\n",
        ["url"],
        sensitive=["db-user", "dbPass123", "mysql.customer.internal", "payments"],
        must_remain=["DATABASE_URL=mysql://", "@", ":3306", "?q="],
    ),
    c(
        "IPv4 con puerto y coma en x-forwarded-for",
        'xff="198.51.100.10:443, 203.0.113.55,10.0.0.1" status=200\n',
        ["ipv4"],
        sensitive=["198.51.100.10", "203.0.113.55", "10.0.0.1"],
        must_remain=['xff="', ':443, ', ",", '" status=200'],
    ),
    c(
        "IPv4 dentro de version prefijada con v",
        "release=v1.2.3.4 remote=192.0.2.10\n",
        ["ipv4"],
        sensitive=["192.0.2.10"],
        must_remain=["release=v1.2.3.4", " remote="],
        note="Mide si el contexto de version solo protege key=value exacto o tambien prefijos habituales.",
    ),
    c(
        "IPv4 pegada a letras no debe tocarse",
        "blob=a192.168.1.1z real=192.168.1.1\n",
        ["ipv4"],
        sensitive=["real=192.168.1.1"],
        must_remain=["blob=a192.168.1.1z", " real="],
    ),
    c(
        "OID numerico no debe detectarse como IP",
        "snmp_oid=1.3.6.1.4.1.8072.3.2.10 source=203.0.113.80\n",
        ["ipv4"],
        sensitive=["203.0.113.80"],
        must_remain=["snmp_oid=1.3.6.1.4.1.8072.3.2.10", " source="],
    ),
    c(
        "IPv6 con zona de interfaz",
        "neighbor=fe80::1ff:fe23:4567:890a%eth0 router=2001:db8::1\n",
        ["ipv6"],
        sensitive=["fe80::1ff:fe23:4567:890a%eth0"],
        must_remain=["neighbor=", "%eth0 router="],
        note="IPv6 link-local con zone id es habitual en logs de red. 2001:db8::1 se trata como valor reservado/documental, no como dato real.",
    ),
    c(
        "IPv6 entre corchetes con puerto",
        "remote=[2001:db8:abcd:12::42]:8443 local=[::1]:8080\n",
        ["ipv6"],
        sensitive=["2001:db8:abcd:12::42"],
        must_remain=["remote=[", "]:8443 local=[", "]:8080"],
        note="::1 es loopback/local y no se cuenta como dato sensible.",
    ),
    c(
        "MAC Cisco con punto y sufijo VLAN",
        "mac=aabb.ccdd.eeff vlan=20 next=0011.2233.4455/30\n",
        ["mac"],
        sensitive=["aabb.ccdd.eeff", "0011.2233.4455"],
        must_remain=["mac=", " vlan=20 next=", "/30"],
    ),
    c(
        "UUID uppercase",
        "correlation=550E8400-E29B-41D4-A716-446655440000 user=svc\n",
        ["uuid", "username"],
        sensitive=["550E8400-E29B-41D4-A716-446655440000", "svc"],
        must_remain=["correlation=", " user="],
    ),
    c(
        "ULID mediante regla custom",
        "ulid=01HZY7K7M8T2Q4V5W6X7Y8Z9AB user=worker@example.com\n",
        ["email", "ulid"],
        custom_rules=[{"id": "ulid", "label": "ULID", "replacementKind": "generic", "pattern": "ulid=([0-9A-HJKMNP-TV-Z]{26})", "groupIndex": 1}],
        sensitive=["01HZY7K7M8T2Q4V5W6X7Y8Z9AB", "worker@example.com"],
        must_remain=["ulid=", " user="],
        note="ULID/KSUID son IDs frecuentes, pero se tratan mejor con regla custom por producto.",
    ),
    c(
        "Hash con prefijo sha256 dos puntos",
        "sha256:d41d8cd98f00b204e9800998ecf8427e file=empty\n",
        ["hash"],
        sensitive=["d41d8cd98f00b204e9800998ecf8427e"],
        must_remain=["sha256:", " file=empty"],
    ),
    c(
        "ETag hex que no deberia anonimizarse",
        'etag="d41d8cd98f00b204e9800998ecf8427e" cache=hit ip=198.51.100.19\n',
        ["hash", "ipv4"],
        sensitive=["198.51.100.19"],
        must_remain=['etag="d41d8cd98f00b204e9800998ecf8427e"', " cache=hit ip="],
        note="ETags suelen ser identificadores tecnicos; habilitar hash global puede ser agresivo.",
    ),
    c(
        "Password with non-alphanumeric symbols",
        'password="p@ss:w0rd!2026" user=admin\n',
        ["token", "username"],
        sensitive=["p@ss:w0rd!2026", "admin"],
        must_remain=['password="', '" user='],
        note="Many real secrets contain symbols such as @ and !.",
    ),
    c(
        "Authorization Basic",
        "Authorization: Basic YWxpY2U6c2VjcmV0MTIz remote=203.0.113.12\n",
        ["token", "ipv4"],
        sensitive=["YWxpY2U6c2VjcmV0MTIz", "203.0.113.12"],
        must_remain=["Authorization: Basic ", " remote="],
        note="Basic auth es un formato de cabecera comun distinto de Bearer.",
    ),
    c(
        "JWT con padding",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ==.abcDEF123_-=\n",
        ["token"],
        sensitive=["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ==.abcDEF123_-="],
        must_remain=["jwt="],
        note="JWT/base64url normalmente no lleva padding, pero aparece en logs imperfectos.",
    ),
    c(
        "Token JSON con array y coma",
        '{"tokens":["abc123456789012345","def987654321098765"],"ok":true}' + "\n",
        ["token", "json-array-token"],
        custom_rules=[{"id": "json-array-token", "label": "JSON array token", "replacementKind": "token", "pattern": '"([A-Za-z0-9]{15,})"', "groupIndex": 1}],
        sensitive=["abc123456789012345", "def987654321098765"],
        must_remain=['{"tokens":["', '","', '"],"ok":true}'],
    ),
    c(
        "XML token con CDATA",
        "<secretAccessKey><![CDATA[wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY]]></secretAccessKey>\n",
        ["token"],
        sensitive=["wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"],
        must_remain=["<secretAccessKey><![CDATA[", "]]></secretAccessKey>"],
        note="CDATA introduce delimitadores que no cubre el XML token basico.",
    ),
    c(
        "Private key multilinea",
        'private_key="-----BEGIN SAMPLE PRIVATE KEY-----\nABCDEF1234567890\n-----END SAMPLE PRIVATE KEY-----"\n',
        ["token"],
        sensitive=["ABCDEF1234567890"],
        must_remain=['private_key="-----BEGIN SAMPLE PRIVATE KEY-----', "-----END SAMPLE PRIVATE KEY-----"],
        note="Una key multilinea exige que el detector atraviese saltos de linea.",
    ),
    c(
        "DNI en minusculas y con guion",
        "dni=12345678-z nie=x-1234567-l valid=Y7654321T\n",
        ["dni"],
        sensitive=["12345678-z", "x-1234567-l", "Y7654321T"],
        must_remain=["dni=", " nie=", " valid="],
        note="Usuarios suelen introducir separadores aunque el formato oficial no los lleve.",
    ),
    c(
        "IBAN compacto y con guiones",
        "iban1=ES9121000418450200051332 iban2=ES91-2100-0418-4502-0005-1332\n",
        ["iban"],
        sensitive=["ES9121000418450200051332", "ES91-2100-0418-4502-0005-1332"],
        must_remain=["iban1=", " iban2="],
    ),
    c(
        "Tarjeta con espacios y AMEX",
        "visa=card 4111 1111 1111 1111 amex=card=378282246310005\n",
        ["card"],
        sensitive=["4111 1111 1111 1111", "378282246310005"],
        must_remain=["visa=card ", " amex=card="],
    ),
    c(
        "Tarjeta sin etiqueta no debe depender de card=",
        "payment failed for 4111111111111111 user=buyer@example.com\n",
        ["card", "email"],
        sensitive=["4111111111111111", "buyer@example.com"],
        must_remain=["payment failed for ", " user="],
        note="Muchas trazas imprimen PAN sin etiqueta clara.",
    ),
    c(
        "Telefono con extension x",
        "support=+34 600 123 456 x789 customer=ana@example.es\n",
        ["phone", "email"],
        sensitive=["+34 600 123 456", "ana@example.es"],
        must_remain=["support=", " x789 customer="],
    ),
    c(
        "Numero de seguimiento que parece telefono internacional",
        "tracking=+34600123456 phone=+34 611 222 333\n",
        ["phone"],
        sensitive=["+34 611 222 333"],
        must_remain=["tracking=+34600123456", " phone="],
        note="La regex standalone de telefono puede atrapar identificadores con prefijo +.",
    ),
    c(
        "Hostname con underscore solo custom",
        "src_host=app_node_01.internal dst_host=db-node-02.internal\n",
        ["src-host", "domain"],
        custom_rules=[{"id": "src-host", "label": "Source host", "replacementKind": "hostname", "pattern": "src_host=([^\\s]+)", "groupIndex": 1}],
        sensitive=["app_node_01.internal", "db-node-02.internal"],
        must_remain=["src_host=", " dst_host="],
    ),
    c(
        "Dominio punycode e IDN",
        "host=xn--exmple-cua.com url=https://münich.example.com/path\n",
        ["domain", "url"],
        sensitive=["xn--exmple-cua.com", "münich.example.com"],
        must_remain=["host=", " url=https://"],
        note="IDN/punycode suele revelar tenants o dominios reales.",
    ),
    c(
        "Localhost no sensible y TLD real no cubierto",
        "callback=http://localhost:8080/hook tenant=customer.prod.internal public=customer.production.app\n",
        ["url", "domain"],
        sensitive=["customer.prod.internal", "customer.production.app"],
        must_remain=["callback=http://localhost:8080/", " tenant=", " public="],
        note="localhost suele ser ruido no sensible; .app es un TLD real y no esta en la lista actual.",
    ),
    c(
        "Java class with lowercase TLD followed by method",
        "stack=com.acme.internal.service.UserService.find(UserService.java:9) ip=203.0.113.5\n",
        ["domain", "ipv4"],
        sensitive=["203.0.113.5"],
        must_remain=["com.acme.internal.service.UserService.find", " ip="],
        note="Otro borde de dominio vs paquete Java, con segmento lowercase antes de clase uppercase.",
    ),
    c(
        "Usuario Windows entre comillas",
        'account="ACME\\Jane Doe" action=login\n',
        ["username"],
        sensitive=["ACME", "Jane Doe"],
        must_remain=['account="', "\\", '" action=login'],
    ),
    c(
        "Usuario email en campo quoted con email activado",
        'user="ana@example.com" alt_user="bob@example.net"\n',
        ["username", "email"],
        sensitive=["ana@example.com", "bob@example.net"],
        must_remain=['user="', '" alt_user="', '"'],
    ),
    c(
        "JSON name with escaped quotes",
        r'{"userName":"Ana \"Ops\" Lopez","ip":"198.51.100.44"}' + "\n",
        ["json-user", "ipv4"],
        custom_rules=[{"id": "json-user", "label": "JSON user", "replacementKind": "username", "pattern": '"userName"\\s*:\\s*"((?:\\\\.|[^"])*)"', "groupIndex": 1}],
        sensitive=[r'Ana \"Ops\" Lopez', "198.51.100.44"],
        must_remain=['{"userName":"', '","ip":"', '"}'],
    ),
    c(
        "Custom regex lazy contra delimitador repetido",
        "principal=<CN=Garcia, Ana,OU=People,DC=corp,DC=local> role=user\n",
        ["ldap-cn"],
        custom_rules=[{"id": "ldap-cn", "label": "LDAP CN", "replacementKind": "username", "pattern": "CN=(.*?),OU=", "groupIndex": 1}],
        sensitive=["Garcia, Ana"],
        must_remain=["principal=<CN=", ",OU=People,DC=corp,DC=local> role=user"],
    ),
    c(
        "Custom regex no greedy para rango de emails",
        "from=alice@example.com to=bob@example.net cc=carol@example.org\n",
        ["from-email", "to-email", "email"],
        custom_rules=[
            {"id": "from-email", "label": "From email", "replacementKind": "email", "pattern": "from=([^\\s]+)", "groupIndex": 1},
            {"id": "to-email", "label": "To email", "replacementKind": "email", "pattern": "to=([^\\s]+)", "groupIndex": 1},
        ],
        sensitive=["alice@example.com", "bob@example.net", "carol@example.org"],
        must_remain=["from=", " to=", " cc="],
        note="La version anterior usaba una regex greedy mal definida; ahora se prueba una custom realista y acotada.",
    ),
    c(
        "Custom literal completo que no solapa parcialmente",
        "owner=ana@example.com manager=ana@example.com\n",
        ["literal-owner", "email"],
        custom_rules=[{"id": "literal-owner", "label": "Literal owner email", "mode": "literal", "value": "ana@example.com", "replacementKind": "email"}],
        sensitive=["ana@example.com"],
        must_remain=["owner=", " manager="],
        note="La regla literal debe capturar el valor sensible completo para no romper campos vecinos.",
    ),
    c(
        "Multiline custom con flag m",
        "BEGIN user=alice\nmiddle ip=203.0.113.10\nEND user=bob\n",
        ["line-user", "ipv4"],
        custom_rules=[{"id": "line-user", "label": "Line user", "replacementKind": "username", "pattern": "^END user=([^\\n]+)$", "flags": "m", "groupIndex": 1}],
        sensitive=["bob", "203.0.113.10"],
        must_remain=["BEGIN user=alice", "middle ip=", "END user="],
        note="Custom rules are applied per line; the m flag should not imply matching across the whole text.",
    ),
    c(
        "Campo token con valor vacio y token real despues",
        "token= user=alice next_token=abc123456789012345\n",
        ["token", "username"],
        sensitive=["alice", "abc123456789012345"],
        must_remain=["token= ", " user=", " next_token="],
    ),
    c(
        "Token con punto y coma como terminador",
        "api_key=abc123456789012345; path=/v1/users\n",
        ["token"],
        sensitive=["abc123456789012345"],
        must_remain=["api_key=", "; path=/v1/users"],
    ),
    c(
        "Token entre backticks",
        "secret=`abc123456789012345` user=`deploy`\n",
        ["token", "bt-user"],
        custom_rules=[{"id": "bt-user", "label": "Backtick user", "replacementKind": "username", "pattern": "user=`([^`]+)`", "groupIndex": 1}],
        sensitive=["abc123456789012345", "deploy"],
        must_remain=["secret=`", "` user=`", "`"],
    ),
    c(
        "CSV con coma dentro de comillas y email",
        'row="42","Example, Analyst","analyst.example@example.test","note, with comma"\n',
        ["csv-name", "email"],
        custom_rules=[{"id": "csv-name", "label": "CSV name", "replacementKind": "username", "pattern": '^row="\\d+","([^"]+)",', "groupIndex": 1}],
        sensitive=["Example, Analyst", "analyst.example@example.test"],
        must_remain=['row="42","', '","', '","note, with comma"'],
    ),
    c(
        "Log CRLF mixto",
        "user=alice ip=192.0.2.1\r\nuser=bob email=bob@example.net\n",
        ["username", "ipv4", "email"],
        sensitive=["alice", "192.0.2.1", "bob", "bob@example.net"],
        must_remain=["user=", " ip=", " email="],
        preserve_crlf=True,
        note="Mide que al menos no se pierdan CRLF existentes aunque haya mezcla con LF.",
    ),
    c(
        "Linea muy larga bajo limite custom",
        "prefix=" + ("x" * 9900) + " user=longrunner ip=203.0.113.200\n",
        ["username", "ipv4"],
        sensitive=["longrunner", "203.0.113.200"],
        must_remain=["prefix=" + ("x" * 20), " user=", " ip="],
    ),
    c(
        "Solapamiento URL email token con prioridad",
        "href=https://example.com/reset/ana@example.com?access_token=abcdef1234567890 email=ana@example.com\n",
        ["url", "email", "token"],
        sensitive=["example.com", "ana@example.com", "abcdef1234567890"],
        must_remain=["href=https://", " email="],
    ),
]


def build_report(results: list[dict[str, Any]]) -> str:
    total = len(results)
    py_bad = sum(1 for item in results if item["python_rating"] == "MAL")
    node_bad = sum(1 for item in results if item["node_rating"] == "MAL")
    lines = [
        "# Informe de pruebas regex-edge LogAnonymizer",
        "",
        f"Casos ejecutados: {total}. Python MAL: {py_bad}. Node MAL: {node_bad}.",
        "",
        "Criterio: BIEN significa que no quedo ningun valor marcado como sensible, se conservaron fragmentos de formato esperados y no cambio el numero de lineas. Esta tanda fuerza bordes comunes de regex: limites, escapes, solapamientos, greediness, formatos parciales y lookalikes.",
        "",
        "Nota de realismo: los dominios/correos usan placeholders seguros cuando hace falta, pero los formatos y contextos representan patrones reales vistos en logs.",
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


def main() -> int:
    REPORT_DIR.mkdir(exist_ok=True)
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="log-anonymizer-regex-edge-", dir="/tmp") as tmp:
        tmp_dir = Path(tmp)
        for index, case in enumerate(CASES, start=1):
            input_path = tmp_dir / f"regex_edge_{index:02d}.log"
            profile_path = tmp_dir / f"regex_edge_profile_{index:02d}.json"
            py_out = tmp_dir / f"regex_edge_{index:02d}.python.out"
            node_out = tmp_dir / f"regex_edge_{index:02d}.node.out"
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

    report_path = REPORT_DIR / "anonymizer_regex_edge_report.md"
    json_path = REPORT_DIR / "anonymizer_regex_edge_results.json"
    report_path.write_text(build_report(results), encoding="utf-8")
    json_ready = []
    for item in results:
        case: Case = item["case"]
        json_ready.append(
            {
                "name": case.name,
                "input": case.text,
                "enabledTypes": case.enabled_types,
                "customRules": case.custom_rules,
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
