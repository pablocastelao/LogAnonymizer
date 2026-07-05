import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "python" / "log_anonymizer.py"
SAMPLE = ROOT / "samples" / "sample.log"
GENERIC_PROFILE = ROOT / "profiles" / "generic_default.json"


class PythonCliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(CLI), *args],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
        )

    def temp_file(self, name: str, content: str = "") -> Path:
        path = Path(tempfile.mkdtemp(prefix="log-anonymizer-py-", dir="/tmp")) / name
        path.write_text(content, encoding="utf-8")
        return path

    def temp_profile(self, enabled_types: list[str], custom_rules: list[dict] | None = None) -> Path:
        return self.temp_file(
            "profile.json",
            json.dumps({"enabledTypes": enabled_types, "customRules": custom_rules or []}),
        )

    def test_anonymizes_common_token_forms(self) -> None:
        input_path = self.temp_file(
            "secrets.log",
            "\n".join(
                [
                    "api_key=abcdef1234567890",
                    "access_token: abcdef1234567890",
                    "password=SuperSecretPassword123",
                    "pwd: AnotherSecret12345",
                    "client_secret=abc123abc123abc123",
                    "Authorization: Bearer abcdef1234567890abcdef",
                    'Authorization="Bearer quotedBearer1234567890abcdef"',
                    "SessionKey='nsslvpn:69d60c4700000000'",
                ]
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "token", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotIn("abcdef1234567890", text)
        self.assertNotIn("nsslvpn:69d60c4700000000", text)
        self.assertNotIn("SuperSecretPassword123", text)
        self.assertNotIn("AnotherSecret12345", text)
        self.assertNotIn("abc123abc123abc123", text)
        self.assertNotIn("quotedBearer1234567890abcdef", text)
        self.assertIn("token_0001_redacted", text)

    def test_anonymizes_phone_numbers(self) -> None:
        input_path = self.temp_file(
            "phones.log",
            "\n".join(
                [
                    'phone="+34 600 123 456"',
                    "mobile=0034 611 222 333",
                    "Contact +44 20 7946 0958 for support",
                    "phone=600123456",
                    "mobile=0034611222333",
                    "Contact +34600123456 for support",
                ]
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "phone", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotIn("+34 600 123 456", text)
        self.assertNotIn("0034 611 222 333", text)
        self.assertNotIn("+44 20 7946 0958", text)
        self.assertNotIn("600123456", text)
        self.assertNotIn("0034611222333", text)
        self.assertNotIn("+34600123456", text)
        self.assertRegex(text, r'phone="\+\d{2} \d{3} \d{3} \d{3}"')
        self.assertRegex(text, r"mobile=\d{4} \d{3} \d{3} \d{3}")
        self.assertRegex(text, r"Contact \+\d{2} \d{2} \d{4} \d{4}")
        self.assertRegex(text, r"phone=\d{9}")
        self.assertRegex(text, r"mobile=\d{13}")
        self.assertRegex(text, r"Contact \+\d{11}")

    def test_anonymizes_common_mac_address_formats(self) -> None:
        input_path = self.temp_file(
            "macs.log",
            "\n".join(
                [
                    "mac=AA:BB:CC:DD:EE:FF",
                    "peer=aa-bb-cc-dd-ee-ff",
                    "bridge=aabb.ccdd.eeff",
                ]
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "mac", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotRegex(text, r"AA:BB:CC:DD:EE:FF")
        self.assertNotRegex(text, r"aa-bb-cc-dd-ee-ff")
        self.assertNotRegex(text, r"aabb\.ccdd\.eeff")
        self.assertIn("mac=02:00:00:00:00:01", text)
        self.assertIn("peer=02:00:00:00:00:02", text)
        self.assertIn("bridge=02:00:00:00:00:03", text)

    def test_anonymizes_username_fields_without_removing_quotes(self) -> None:
        input_path = self.temp_file(
            "users.log",
            "\n".join(
                [
                    'user="j.smith"',
                    "username='maria.garcia'",
                    "login=admin",
                    "account_name=svc-prod_01",
                    "srcuser=ACME\\operator",
                    'user="John Smith"',
                    "username='Doe, Jane'",
                    'user="ana@example.com"',
                ]
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "username", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotRegex(text, r"j\.smith")
        self.assertNotRegex(text, r"maria\.garcia")
        self.assertNotRegex(text, r"admin")
        self.assertNotRegex(text, r"svc-prod_01")
        self.assertNotRegex(text, r"ACME\\operator")
        self.assertNotRegex(text, r"John Smith")
        self.assertNotRegex(text, r"Doe, Jane")
        self.assertRegex(text, r'user="user0001"')
        self.assertRegex(text, r"username='user0002'")
        self.assertRegex(text, r"login=user0003")
        self.assertRegex(text, r"account_name=user0004")
        self.assertRegex(text, r"srcuser=DOMAIN0005\\user0005")
        self.assertRegex(text, r'user="user0006 name0006"')
        self.assertRegex(text, r"username='name0007, user0007'")
        self.assertRegex(text, r'user="ana@example\.com"')

    def test_generic_profile_treats_emails_in_user_fields_as_emails(self) -> None:
        input_path = self.temp_file(
            "user-email-fields.log",
            "\n".join(
                [
                    'user="ana@example.com"',
                    "alt_user='bob@example.net'",
                    "login=service-account",
                ]
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--profile", str(GENERIC_PROFILE), "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotRegex(text, r"ana@example\.com")
        self.assertNotRegex(text, r"bob@example\.net")
        self.assertNotIn("service-account", text)
        self.assertRegex(text, r'user="user\d{4}@example\.test"')
        self.assertRegex(text, r"alt_user='user\d{4}@example\.test'")
        self.assertRegex(text, r"login=user\d{4}")

    def test_anonymizes_secret_fields_with_varied_syntax(self) -> None:
        input_path = self.temp_file(
            "secret-variants.log",
            "\n".join(
                [
                    "authorization='Bearer lowerBearerToken1234567890'",
                    'secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"',
                    'clientSecret: "clientSecretValue1234567890"',
                    "refresh-token=refreshTokenValue1234567890",
                    "<refreshToken>xmlRefreshTokenValue1234567890</refreshToken>",
                ]
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "token", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotRegex(text, r"lowerBearerToken1234567890")
        self.assertNotRegex(text, r"wJalrXUtnFEMI/K7MDENG\+bPxRfiCYEXAMPLEKEY")
        self.assertNotIn("clientSecretValue1234567890", text)
        self.assertNotIn("refreshTokenValue1234567890", text)
        self.assertNotIn("xmlRefreshTokenValue1234567890", text)
        self.assertRegex(text, r"Bearer token_\d{4}_redacted")
        self.assertRegex(text, r'secret_access_key = "token_\d{4}_redacted"')
        self.assertRegex(text, r'clientSecret: "token_\d{4}_redacted"')
        self.assertRegex(text, r"refresh-token=token_\d{4}_redacted")
        self.assertRegex(text, r"<refreshToken>token_\d{4}_redacted</refreshToken>")

    def test_anonymizes_urls_with_credentials_and_sensitive_query_values(self) -> None:
        input_path = self.temp_file(
            "url-credentials.log",
            'url="https://alice:Passw0rd!@vpn.example.com:8443/login?redirect=https%3A%2F%2Fportal.example.com%2Fhome&token=abc12345678901234567890&email=ana@example.com"\n',
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "url", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotIn("alice", text)
        self.assertNotIn("Passw0rd", text)
        self.assertNotRegex(text, r"vpn\.example\.com")
        self.assertNotRegex(text, r"portal\.example\.com")
        self.assertNotIn("abc12345678901234567890", text)
        self.assertNotIn("ana@example.com", text)
        self.assertRegex(text, r'url="https://user0001:token_0001_redacted@domain0001\.example\.test(?::8443)?/resource0001\?q=value0001"')

    def test_keeps_email_and_domain_replacements_from_overlapping(self) -> None:
        input_path = self.temp_file(
            "email-domain-overlap.log",
            "email=Ana.Smith@Example.COM host=customer-secret.internal ref=portal.example.com\n",
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "email,domain", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotRegex(text, r"Ana\.Smith@Example\.COM")
        self.assertNotRegex(text, r"customer-secret\.internal")
        self.assertNotRegex(text, r"portal\.example\.com")
        self.assertIn("email=user0001@example.test", text)
        self.assertIn("host=domain0001.example.test", text)
        self.assertIn("ref=domain0002.example.test", text)

    def test_anonymizes_dni_and_nie_values_case_insensitively(self) -> None:
        input_path = self.temp_file("dni.log", "dni=12345678Z nie=x1234567l document=Y7654321T\n")
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "dni", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotRegex(text, r"12345678Z")
        self.assertNotRegex(text, r"x1234567l")
        self.assertNotRegex(text, r"Y7654321T")
        self.assertIn("dni=00000001R", text)
        self.assertIn("nie=00000002W", text)
        self.assertIn("document=00000003A", text)

    def test_does_not_confuse_iso_dates_with_phone_numbers(self) -> None:
        input_path = self.temp_file("dates.log", "date=2026-06-30 time=08:15:22 tracking_id=not-sensitive-but-long-000000000000\n")
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "phone", "--out", str(output_path), "--yes", "--force", "--no-preview")

        self.assertEqual(output_path.read_text(encoding="utf-8"), "date=2026-06-30 time=08:15:22 tracking_id=not-sensitive-but-long-000000000000\n")

    def test_preserves_url_credentials_shape_and_ports(self) -> None:
        input_path = self.temp_file(
            "urls.log",
            "\n".join(
                [
                    'upstream="https://alice:Passw0rd123@vpn.customer.internal:8443/login?token=abc12345678901234567890"',
                    "dsn=postgres://alice:secret123@db.customer.internal:5432/payments?sslmode=require",
                ]
            )
            + "\n",
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "url", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotIn("alice", text)
        self.assertNotIn("Passw0rd123", text)
        self.assertNotIn("secret123", text)
        self.assertIn("https://user0001:token_0001_redacted@domain0001.example.test:8443/", text)
        self.assertIn("postgres://user0002:token_0002_redacted@domain0002.example.test:5432/", text)

    def test_preserves_account_phone_card_iban_and_crlf_shapes(self) -> None:
        input_path = self.temp_file(
            "shapes.log",
            "Account Name: ACME\\jsmith mobile=0034611222333 caller='+1 (415) 555-2671 ext 42' card=4111-1111-1111-1111 iban=ES91 2100 0418 4502 0005 1332\r\n",
        )
        output_path = input_path.with_suffix(".out")
        profile = self.temp_profile(
            ["win-account", "phone", "card", "iban"],
            [{"id": "win-account", "label": "Windows account", "replacementKind": "username", "pattern": "Account Name:\\s+([^\\s]+)", "groupIndex": 1}],
        )

        self.run_cli(str(input_path), "--profile", str(profile), "--out", str(output_path), "--yes", "--force", "--no-preview")
        raw = output_path.read_bytes()
        text = raw.decode("utf-8")

        self.assertIn(b"\r\n", raw)
        self.assertIn("Account Name: DOMAIN0001\\user0001", text)
        self.assertRegex(text, r"mobile=\d{13}")
        self.assertRegex(text, r"caller='\+\d \(\d{3}\) \d{3}-\d{4} ext 42'")
        self.assertRegex(text, r"card=\d{4}-\d{4}-\d{4}-\d{4}")
        self.assertRegex(text, r"iban=ES\d{2} \d{4} \d{4} \d{4} \d{4} \d{4}")

    def test_skips_common_contextual_false_positives(self) -> None:
        input_path = self.temp_file(
            "false-positive-context.log",
            "version=1.2.3.4 trace_id=4f8a1b2c3d4e5f60718293a4b5c6d7e8 ticket=12345678Z ip=203.0.113.9 dni=87654321X hash=d41d8cd98f00b204e9800998ecf8427e\n",
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--types", "ipv4,hash,dni", "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertIn("version=1.2.3.4", text)
        self.assertIn("trace_id=4f8a1b2c3d4e5f60718293a4b5c6d7e8", text)
        self.assertIn("ticket=12345678Z", text)
        self.assertNotIn("203.0.113.9", text)
        self.assertNotIn("87654321X", text)
        self.assertNotIn("d41d8cd98f00b204e9800998ecf8427e", text)

    def test_supports_python_and_javascript_named_group_syntax(self) -> None:
        input_path = self.temp_file("named.log", "actor=<user name='Pat Lee'> alt=<user name='Sam Roe'>\n")
        output_path = input_path.with_suffix(".out")
        profile = self.temp_profile(
            ["actor", "alt"],
            [
                {"id": "actor", "label": "Actor", "replacementKind": "username", "pattern": "actor=<user name='(?P<actor>[^']+)'", "groupName": "actor"},
                {"id": "alt", "label": "Alt", "replacementKind": "username", "pattern": "alt=<user name='(?<alt>[^']+)'", "groupName": "alt"},
            ],
        )

        self.run_cli(str(input_path), "--profile", str(profile), "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotIn("Pat Lee", text)
        self.assertNotIn("Sam Roe", text)
        self.assertIn("user0001 name0001", text)
        self.assertIn("user0002 name0002", text)

    def test_rejects_unknown_detector_ids(self) -> None:
        output_path = self.temp_file("unknown.log")

        result = subprocess.run(
            [sys.executable, str(CLI), str(SAMPLE), "--types", "doesnotexist", "--out", str(output_path), "--yes", "--force"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unknown detector id", result.stderr)

    def test_rejects_unknown_detector_ids_selected_interactively(self) -> None:
        output_path = self.temp_file("interactive-unknown.log")

        result = subprocess.run(
            [sys.executable, str(CLI), str(SAMPLE), "--out", str(output_path), "--force"],
            cwd=ROOT,
            input="doesnotexist\nno\nyes\n",
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unknown detector id", result.stderr)

    def test_no_preview_suppresses_original_changed_lines(self) -> None:
        output_path = self.temp_file("no-preview.log")

        result = self.run_cli(str(SAMPLE), "--types", "email", "--out", str(output_path), "--yes", "--force", "--no-preview")

        self.assertNotIn("Preview", result.stdout)
        self.assertNotIn("analyst.one@example.test", result.stdout)

    def test_generic_profile_does_not_leak_original_user_email_domains(self) -> None:
        output_path = self.temp_file("profile.log")

        self.run_cli(str(SAMPLE), "--profile", str(GENERIC_PROFILE), "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotIn("analyst.one@example.test", text)
        self.assertNotIn("analyst.two@example.test", text)
        self.assertNotIn("sample-session-token-1234567890", text)
        self.assertIn("User='(user0001@example.test)@(LAB_DIRECTORY)'", text)

    def test_generic_profile_anonymizes_ipv6_uuid_hash_and_domains(self) -> None:
        input_path = self.temp_file(
            "structured.log",
            '2026-06-30T08:21:45Z waf01 ids: src=[2001:db8::42]:443 dst=[fe80::1ff:fe23:4567:890a]:8443 x_forwarded_for="203.0.113.15, 10.0.0.5" hostname=host-01.customer.local domain=customer-secret.internal uuid=550e8400-e29b-41d4-a716-446655440000 hash=d41d8cd98f00b204e9800998ecf8427e\n',
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--profile", str(GENERIC_PROFILE), "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotIn("2001:db8::42", text)
        self.assertNotIn("fe80::1ff:fe23:4567:890a", text)
        self.assertNotIn("203.0.113.15", text)
        self.assertNotIn("10.0.0.5", text)
        self.assertNotIn("host-01.customer.local", text)
        self.assertNotIn("customer-secret.internal", text)
        self.assertNotIn("550e8400-e29b-41d4-a716-446655440000", text)
        self.assertNotIn("d41d8cd98f00b204e9800998ecf8427e", text)
        self.assertIn("src=[2001:db8::1]:443", text)
        self.assertIn("dst=[2001:db8::2]:8443", text)
        self.assertIn("uuid=00000000-0000-4000-8000-000000000001", text)

    def test_generic_profile_handles_encoded_emails_cloud_secrets_fingerprints_and_quoted_users(self) -> None:
        input_path = self.temp_file(
            "mixed.log",
            "\n".join(
                [
                    '2026-06-30T08:15:22Z fw01.example.corp fortigate srcip=10.20.30.41 dstip=185.199.108.133 user="j.smith" email="j.smith@example.com" url="https://j.smith:Passw0rd!@vpn.example.com/login?redirect=https%3A%2F%2Fportal.example.com%2Fhome&token=abc12345678901234567890" sessionid="6f4e7d90-1111-4222-8abc-a1b2c3d4e5f6" mac=AA:BB:CC:DD:EE:FF',
                    "2026-06-30T08:17:40Z auth01 sshd[9921]: Accepted publickey for maria.garcia@example.es from 2001:db8:85a3::8a2e:370:7334 port 51222 ssh2 fingerprint SHA256:3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA user=m.garcia alt_user='maria.garcia'",
                    '2026-06-30T08:18:11Z reverse-proxy nginx: remote_addr=198.51.100.44 host=api.internal.corp request="GET /v1/accounts/tenant-very-secret-001/users?email=ana.doe%40example.net HTTP/1.1" status=200 Authorization="Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbmEuZG9lQGV4YW1wbGUubmV0IiwidGVuYW50IjoiYWNtZS1jb3JwIn0.c2lnbmF0dXJlMTIzNDU2"',
                    '{"ts":"2026-06-30T08:19:02Z","event":"cloudtrail","sourceIPAddress":"54.240.196.186","userIdentity":{"arn":"arn:aws:iam::123456789012:user/jane.doe","userName":"jane.doe","accessKeyId":"FAKE_AWS_ACCESS_KEY_ID"},"requestParameters":{"secretAccessKey":"fake-secret-access-key-value","x-api-key":"xak_example_1234567890abcdef1234567890"}}',
                ]
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--profile", str(GENERIC_PROFILE), "--out", str(output_path), "--yes", "--force", "--no-preview")
        text = output_path.read_text(encoding="utf-8")

        self.assertNotRegex(text, r"j\.smith")
        self.assertNotRegex(text, r"maria\.garcia")
        self.assertNotRegex(text, r"m\.garcia")
        self.assertNotRegex(text, r"ana\.doe%40example\.net")
        self.assertNotRegex(text, r"ana\.doe%domain")
        self.assertNotRegex(text, r"jane\.doe")
        self.assertNotRegex(text, r"3q2\+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        self.assertNotRegex(text, r"wJalrXUtnFEMI")
        self.assertNotRegex(text, r"FAKE_AWS_ACCESS_KEY_ID")
        self.assertRegex(text, r'user="user\d{4}"')
        self.assertRegex(text, r"alt_user='user\d{4}'")
        self.assertRegex(text, r"email=user\d{4}%40example\.test")
        self.assertRegex(text, r'secretAccessKey":"token_\d{4}_redacted"')

    def test_replaces_the_requested_capture_group_when_values_repeat(self) -> None:
        input_path = self.temp_file("repeated.log", "xx\n")
        profile_path = self.temp_file(
            "repeated-profile.json",
            json.dumps(
                {
                    "enabledTypes": ["second"],
                    "customRules": [
                        {
                            "id": "second",
                            "label": "Second",
                            "replacementKind": "generic",
                            "pattern": "(x)(x)",
                            "groupIndex": 2,
                        }
                    ],
                }
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--profile", str(profile_path), "--out", str(output_path), "--yes", "--force", "--no-preview")

        self.assertEqual(output_path.read_text(encoding="utf-8"), "xvalue0001\n")

    def test_supports_multiline_custom_regex_flags(self) -> None:
        input_path = self.temp_file("flags.log", "foo\nbar\n")
        profile_path = self.temp_file(
            "flags-profile.json",
            json.dumps(
                {
                    "enabledTypes": ["line"],
                    "customRules": [
                        {
                            "id": "line",
                            "label": "Line",
                            "replacementKind": "generic",
                            "pattern": "^bar$",
                            "flags": "m",
                        }
                    ],
                }
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--profile", str(profile_path), "--out", str(output_path), "--yes", "--force", "--no-preview")

        self.assertEqual(output_path.read_text(encoding="utf-8"), "foo\nvalue0001\n")

    def test_accepts_legacy_global_regex_flag_without_requiring_it(self) -> None:
        input_path = self.temp_file("legacy-flags.log", "foo\nbar\n")
        profile_path = self.temp_file(
            "legacy-flags-profile.json",
            json.dumps(
                {
                    "enabledTypes": ["line"],
                    "customRules": [
                        {
                            "id": "line",
                            "label": "Line",
                            "replacementKind": "generic",
                            "pattern": "^bar$",
                            "flags": "gm",
                        }
                    ],
                }
            ),
        )
        output_path = input_path.with_suffix(".out")

        self.run_cli(str(input_path), "--profile", str(profile_path), "--out", str(output_path), "--yes", "--force", "--no-preview")

        self.assertEqual(output_path.read_text(encoding="utf-8"), "foo\nvalue0001\n")

    def test_rejects_unsupported_custom_regex_flags(self) -> None:
        input_path = self.temp_file("badflags.log", "foo\n")
        profile_path = self.temp_file(
            "badflags-profile.json",
            json.dumps(
                {
                    "enabledTypes": ["line"],
                    "customRules": [
                        {
                            "id": "line",
                            "label": "Line",
                            "replacementKind": "generic",
                            "pattern": "foo",
                            "flags": "x",
                        }
                    ],
                }
            ),
        )

        result = subprocess.run(
            [sys.executable, str(CLI), str(input_path), "--profile", str(profile_path), "--out", str(input_path.with_suffix(".out")), "--yes", "--force", "--no-preview"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unsupported regex flag", result.stderr)

    def test_rejects_profiles_with_invalid_capture_groups(self) -> None:
        input_path = self.temp_file("badgroup.log", "one two\n")
        profile_path = self.temp_file(
            "badgroup-profile.json",
            json.dumps(
                {
                    "enabledTypes": ["missing"],
                    "customRules": [
                        {
                            "id": "missing",
                            "label": "Missing",
                            "replacementKind": "generic",
                            "pattern": "(one)",
                            "groupIndex": 2,
                        }
                    ],
                }
            ),
        )

        result = subprocess.run(
            [sys.executable, str(CLI), str(input_path), "--profile", str(profile_path), "--out", str(input_path.with_suffix(".out")), "--yes", "--force", "--no-preview"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("references groupIndex 2", result.stderr)

    def test_rejects_profiles_with_invalid_replacement_kinds(self) -> None:
        input_path = self.temp_file("badkind.log", "one\n")
        profile_path = self.temp_file(
            "badkind-profile.json",
            json.dumps(
                {
                    "enabledTypes": ["bad"],
                    "customRules": [
                        {
                            "id": "bad",
                            "label": "Bad",
                            "replacementKind": "not-a-kind",
                            "pattern": "one",
                        }
                    ],
                }
            ),
        )

        result = subprocess.run(
            [sys.executable, str(CLI), str(input_path), "--profile", str(profile_path), "--out", str(input_path.with_suffix(".out")), "--yes", "--force", "--no-preview"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unknown replacementKind", result.stderr)

    def test_rejects_custom_regex_on_very_long_lines(self) -> None:
        input_path = self.temp_file("longline.log", f"{'a' * 10001}\n")
        profile_path = self.temp_file(
            "longline-profile.json",
            json.dumps(
                {
                    "enabledTypes": ["custom"],
                    "customRules": [
                        {
                            "id": "custom",
                            "label": "Custom",
                            "replacementKind": "generic",
                            "pattern": "a+",
                        }
                    ],
                }
            ),
        )

        result = subprocess.run(
            [sys.executable, str(CLI), str(input_path), "--profile", str(profile_path), "--out", str(input_path.with_suffix(".out")), "--yes", "--force", "--no-preview"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot run on a line longer than 10000", result.stderr)

    def test_rejects_custom_regex_patterns_with_unsafe_backtracking_shape(self) -> None:
        input_path = self.temp_file("redos.log", "aaaaaaaaaaaa!\n")
        profile_path = self.temp_file(
            "redos-profile.json",
            json.dumps(
                {
                    "enabledTypes": ["custom"],
                    "customRules": [
                        {
                            "id": "custom",
                            "label": "Custom",
                            "replacementKind": "generic",
                            "pattern": "(a+)+$",
                        }
                    ],
                }
            ),
        )

        result = subprocess.run(
            [sys.executable, str(CLI), str(input_path), "--profile", str(profile_path), "--out", str(input_path.with_suffix(".out")), "--yes", "--force", "--no-preview"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("catastrophic backtracking", result.stderr)

    def test_does_not_overwrite_existing_output_without_force_in_non_interactive_mode(self) -> None:
        output_path = self.temp_file("existing.log", "keep me\n")

        result = subprocess.run(
            [sys.executable, str(CLI), str(SAMPLE), "--types", "email", "--out", str(output_path), "--yes", "--no-preview"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Output file already exists", result.stderr)
        self.assertEqual(output_path.read_text(encoding="utf-8"), "keep me\n")

    def test_rejects_preview_limits_above_100(self) -> None:
        result = subprocess.run(
            [sys.executable, str(CLI), str(SAMPLE), "--preview-lines", "101", "--yes", "--force"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot be greater than 100", result.stderr)


if __name__ == "__main__":
    unittest.main()
