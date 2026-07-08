import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";

const cli = resolve("node/log-anonymizer.mjs");
const sample = resolve("samples/sample.log");
const genericProfile = resolve("profiles/generic_default.json");
const CLI_TIMEOUT_MS = 10000;

async function tempFile(name, content = "") {
  const dir = await mkdtemp(join("/tmp", "log-anonymizer-node-"));
  const path = join(dir, name);
  await writeFile(path, content, "utf8");
  return path;
}

async function tempProfile(enabledTypes, customRules = []) {
  return tempFile("profile.json", JSON.stringify({ enabledTypes, customRules }));
}

async function runCli(args, options = {}) {
  const { input, ...execOptions } = options;
  return new Promise((resolvePromise, rejectPromise) => {
    const child = execFile(
      process.execPath,
      [cli, ...args],
      { cwd: resolve("."), timeout: CLI_TIMEOUT_MS, ...execOptions },
      (error, stdout, stderr) => {
        if (error) {
          error.stdout = stdout;
          error.stderr = stderr;
          rejectPromise(error);
          return;
        }
        resolvePromise({ stdout, stderr });
      }
    );
    if (input !== undefined) child.stdin.end(input);
  });
}

test("anonymizes common token forms", async () => {
  const input = await tempFile("secrets.log", [
    "api_key=abcdef1234567890",
    "access_token: abcdef1234567890",
    "password=SuperSecretPassword123",
    "pwd: AnotherSecret12345",
    "client_secret=abc123abc123abc123",
    "Authorization: Bearer abcdef1234567890abcdef",
    'Authorization="Bearer quotedBearer1234567890abcdef"',
    "SessionKey='nsslvpn:69d60c4700000000'"
  ].join("\n"));
  const output = `${input}.out`;

  await runCli([input, "--types", "token", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /abcdef1234567890/);
  assert.doesNotMatch(text, /nsslvpn:69d60c4700000000/);
  assert.doesNotMatch(text, /SuperSecretPassword123/);
  assert.doesNotMatch(text, /AnotherSecret12345/);
  assert.doesNotMatch(text, /abc123abc123abc123/);
  assert.doesNotMatch(text, /quotedBearer1234567890abcdef/);
  assert.match(text, /token_0001_redacted/);
});

test("anonymizes phone numbers", async () => {
  const input = await tempFile("phones.log", [
    'phone="+34 600 123 456"',
    "mobile=0034 611 222 333",
    "Contact +44 20 7946 0958 for support",
    "phone=600123456",
    "mobile=0034611222333",
    "Contact +34600123456 for support"
  ].join("\n"));
  const output = `${input}.out`;

  await runCli([input, "--types", "phone", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /\+34 600 123 456/);
  assert.doesNotMatch(text, /0034 611 222 333/);
  assert.doesNotMatch(text, /\+44 20 7946 0958/);
  assert.doesNotMatch(text, /600123456/);
  assert.doesNotMatch(text, /0034611222333/);
  assert.doesNotMatch(text, /\+34600123456/);
  assert.match(text, /phone="\+\d{2} \d{3} \d{3} \d{3}"/);
  assert.match(text, /mobile=\d{4} \d{3} \d{3} \d{3}/);
  assert.match(text, /Contact \+\d{2} \d{2} \d{4} \d{4}/);
  assert.match(text, /phone=\d{9}/);
  assert.match(text, /mobile=\d{13}/);
  assert.match(text, /Contact \+\d{11}/);
});

test("anonymizes common mac address formats", async () => {
  const input = await tempFile("macs.log", [
    "mac=AA:BB:CC:DD:EE:FF",
    "peer=aa-bb-cc-dd-ee-ff",
    "bridge=aabb.ccdd.eeff"
  ].join("\n"));
  const output = `${input}.out`;

  await runCli([input, "--types", "mac", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /AA:BB:CC:DD:EE:FF/i);
  assert.doesNotMatch(text, /aa-bb-cc-dd-ee-ff/i);
  assert.doesNotMatch(text, /aabb\.ccdd\.eeff/i);
  assert.match(text, /mac=02:00:00:00:00:01/);
  assert.match(text, /peer=02:00:00:00:00:02/);
  assert.match(text, /bridge=02:00:00:00:00:03/);
});

test("anonymizes username fields without removing quotes", async () => {
  const input = await tempFile("users.log", [
    'user="j.smith"',
    "username='maria.garcia'",
    "login=admin",
    "account_name=svc-prod_01",
    "srcuser=ACME\\operator",
    'user="John Smith"',
    "username='Doe, Jane'",
    'user="ana@example.com"'
  ].join("\n"));
  const output = `${input}.out`;

  await runCli([input, "--types", "username", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /j\.smith/);
  assert.doesNotMatch(text, /maria\.garcia/);
  assert.doesNotMatch(text, /admin/);
  assert.doesNotMatch(text, /svc-prod_01/);
  assert.doesNotMatch(text, /ACME\\operator/);
  assert.doesNotMatch(text, /John Smith/);
  assert.doesNotMatch(text, /Doe, Jane/);
  assert.match(text, /user="user0001"/);
  assert.match(text, /username='user0002'/);
  assert.match(text, /login=user0003/);
  assert.match(text, /account_name=user0004/);
  assert.match(text, /srcuser=DOMAIN0005\\user0005/);
  assert.match(text, /user="user0006 name0006"/);
  assert.match(text, /username='name0007, user0007'/);
  assert.match(text, /user="ana@example\.com"/);
});

test("generic profile treats emails in user fields as emails", async () => {
  const input = await tempFile("user-email-fields.log", [
    'user="ana@example.com"',
    "alt_user='bob@example.net'",
    "login=service-account"
  ].join("\n"));
  const output = `${input}.out`;

  await runCli([input, "--profile", genericProfile, "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /ana@example\.com/);
  assert.doesNotMatch(text, /bob@example\.net/);
  assert.doesNotMatch(text, /service-account/);
  assert.match(text, /user="user\d{4}@example\.test"/);
  assert.match(text, /alt_user='user\d{4}@example\.test'/);
  assert.match(text, /login=user\d{4}/);
});

test("anonymizes secret fields with varied syntax", async () => {
  const input = await tempFile("secret-variants.log", [
    "authorization='Bearer lowerBearerToken1234567890'",
    'secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"',
    'clientSecret: "clientSecretValue1234567890"',
    "refresh-token=refreshTokenValue1234567890",
    "<refreshToken>xmlRefreshTokenValue1234567890</refreshToken>"
  ].join("\n"));
  const output = `${input}.out`;

  await runCli([input, "--types", "token", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /lowerBearerToken1234567890/);
  assert.doesNotMatch(text, /wJalrXUtnFEMI\/K7MDENG\+bPxRfiCYEXAMPLEKEY/);
  assert.doesNotMatch(text, /clientSecretValue1234567890/);
  assert.doesNotMatch(text, /refreshTokenValue1234567890/);
  assert.doesNotMatch(text, /xmlRefreshTokenValue1234567890/);
  assert.match(text, /Bearer token_\d{4}_redacted/);
  assert.match(text, /secret_access_key = "token_\d{4}_redacted"/);
  assert.match(text, /clientSecret: "token_\d{4}_redacted"/);
  assert.match(text, /refresh-token=token_\d{4}_redacted/);
  assert.match(text, /<refreshToken>token_\d{4}_redacted<\/refreshToken>/);
});

test("anonymizes urls with credentials and sensitive query values", async () => {
  const input = await tempFile(
    "url-credentials.log",
    'url="https://alice:Passw0rd!@vpn.example.com:8443/login?redirect=https%3A%2F%2Fportal.example.com%2Fhome&token=abc12345678901234567890&email=ana@example.com"\n'
  );
  const output = `${input}.out`;

  await runCli([input, "--types", "url", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /alice/);
  assert.doesNotMatch(text, /Passw0rd/);
  assert.doesNotMatch(text, /vpn\.example\.com/);
  assert.doesNotMatch(text, /portal\.example\.com/);
  assert.doesNotMatch(text, /abc12345678901234567890/);
  assert.doesNotMatch(text, /ana@example\.com/);
  assert.match(text, /url="https:\/\/user0001:token_0001_redacted@domain0001\.example\.test(?::8443)?\/resource0001\?q=value0001"/);
});

test("keeps email and domain replacements from overlapping", async () => {
  const input = await tempFile(
    "email-domain-overlap.log",
    "email=Ana.Smith@Example.COM host=customer-secret.internal ref=portal.example.com\n"
  );
  const output = `${input}.out`;

  await runCli([input, "--types", "email,domain", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /Ana\.Smith@Example\.COM/i);
  assert.doesNotMatch(text, /customer-secret\.internal/);
  assert.doesNotMatch(text, /portal\.example\.com/);
  assert.match(text, /email=user0001@example\.test/);
  assert.match(text, /host=domain0001\.example\.test/);
  assert.match(text, /ref=domain0002\.example\.test/);
});

test("anonymizes dni and nie values case-insensitively", async () => {
  const input = await tempFile("dni.log", "dni=12345678Z nie=x1234567l document=Y7654321T\n");
  const output = `${input}.out`;

  await runCli([input, "--types", "dni", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /12345678Z/i);
  assert.doesNotMatch(text, /x1234567l/i);
  assert.doesNotMatch(text, /Y7654321T/i);
  assert.match(text, /dni=00000001R/);
  assert.match(text, /nie=00000002W/);
  assert.match(text, /document=00000003A/);
});

test("does not confuse ISO dates with phone numbers", async () => {
  const input = await tempFile("dates.log", "date=2026-06-30 time=08:15:22 tracking_id=not-sensitive-but-long-000000000000\n");
  const output = `${input}.out`;

  await runCli([input, "--types", "phone", "--out", output, "--yes", "--force", "--no-preview"]);

  assert.equal(await readFile(output, "utf8"), "date=2026-06-30 time=08:15:22 tracking_id=not-sensitive-but-long-000000000000\n");
});

test("preserves url credential shape and ports", async () => {
  const input = await tempFile("urls.log", [
    'upstream="https://alice:Passw0rd123@vpn.customer.internal:8443/login?token=abc12345678901234567890"',
    "dsn=postgres://alice:secret123@db.customer.internal:5432/payments?sslmode=require"
  ].join("\n") + "\n");
  const output = `${input}.out`;

  await runCli([input, "--types", "url", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /alice|Passw0rd123|secret123/);
  assert.match(text, /https:\/\/user0001:token_0001_redacted@domain0001\.example\.test:8443\//);
  assert.match(text, /postgres:\/\/user0002:token_0002_redacted@domain0002\.example\.test:5432\//);
});

test("preserves account phone card and iban shapes", async () => {
  const input = await tempFile(
    "shapes.log",
    "Account Name: ACME\\jsmith mobile=0034611222333 caller='+1 (415) 555-2671 ext 42' card=4111-1111-1111-1111 iban=ES91 2100 0418 4502 0005 1332\n"
  );
  const output = `${input}.out`;
  const profile = await tempProfile(["win-account", "phone", "card", "iban"], [
    { id: "win-account", label: "Windows account", replacementKind: "username", pattern: "Account Name:\\s+([^\\s]+)", groupIndex: 1 }
  ]);

  await runCli([input, "--profile", profile, "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.match(text, /Account Name: DOMAIN0001\\user0001/);
  assert.match(text, /mobile=\d{13}/);
  assert.match(text, /caller='\+\d \(\d{3}\) \d{3}-\d{4} ext 42'/);
  assert.match(text, /card=\d{4}-\d{4}-\d{4}-\d{4}/);
  assert.match(text, /iban=ES\d{2} \d{4} \d{4} \d{4} \d{4} \d{4}/);
});

test("skips common contextual false positives", async () => {
  const input = await tempFile(
    "false-positive-context.log",
    "version=1.2.3.4 trace_id=4f8a1b2c3d4e5f60718293a4b5c6d7e8 ticket=12345678Z ip=203.0.113.9 dni=87654321X hash=d41d8cd98f00b204e9800998ecf8427e\n"
  );
  const output = `${input}.out`;

  await runCli([input, "--types", "ipv4,hash,dni", "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.match(text, /version=1\.2\.3\.4/);
  assert.match(text, /trace_id=4f8a1b2c3d4e5f60718293a4b5c6d7e8/);
  assert.match(text, /ticket=12345678Z/);
  assert.doesNotMatch(text, /203\.0\.113\.9|87654321X|d41d8cd98f00b204e9800998ecf8427e/);
});

test("supports python and javascript named group syntax", async () => {
  const input = await tempFile("named.log", "actor=<user name='Pat Lee'> alt=<user name='Sam Roe'>\n");
  const output = `${input}.out`;
  const profile = await tempProfile(["actor", "alt"], [
    { id: "actor", label: "Actor", replacementKind: "username", pattern: "actor=<user name='(?P<actor>[^']+)'", groupName: "actor" },
    { id: "alt", label: "Alt", replacementKind: "username", pattern: "alt=<user name='(?<alt>[^']+)'", groupName: "alt" }
  ]);

  await runCli([input, "--profile", profile, "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /Pat Lee|Sam Roe/);
  assert.match(text, /user0001 name0001/);
  assert.match(text, /user0002 name0002/);
});

test("rejects unknown detector ids", async () => {
  await assert.rejects(async () => {
    try {
      await runCli([sample, "--types", "doesnotexist", "--out", await tempFile("unknown.log"), "--yes", "--force"]);
    } catch (error) {
      assert.match(error.stderr, /Unknown detector id/);
      throw error;
    }
  });
});

test("rejects unknown detector ids selected interactively", async () => {
  await assert.rejects(async () => {
    try {
      await runCli([sample, "--out", await tempFile("interactive-unknown.log"), "--force"], { input: "doesnotexist\nno\nyes\n" });
    } catch (error) {
      assert.match(error.stderr, /Unknown detector id/);
      throw error;
    }
  });
});

test("--no-preview suppresses original changed lines", async () => {
  const { stdout } = await runCli([sample, "--types", "email", "--out", await tempFile("no-preview.log"), "--yes", "--force", "--no-preview"]);

  assert.doesNotMatch(stdout, /Preview/);
  assert.doesNotMatch(stdout, /analyst\.one@example\.test/);
});

test("generic profile does not leak original user email domains", async () => {
  const output = await tempFile("profile.log");

  await runCli([sample, "--profile", genericProfile, "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /analyst\.one@example\.test/);
  assert.doesNotMatch(text, /analyst\.two@example\.test/);
  assert.doesNotMatch(text, /sample-session-token-1234567890/);
  assert.match(text, /User='\(user0001@example\.test\)@\(LAB_DIRECTORY\)'/);
});

test("generic profile anonymizes ipv6 uuid hash and domains", async () => {
  const input = await tempFile("structured.log", "2026-06-30T08:21:45Z waf01 ids: src=[2001:db8::42]:443 dst=[fe80::1ff:fe23:4567:890a]:8443 x_forwarded_for=\"203.0.113.15, 10.0.0.5\" hostname=host-01.customer.local domain=customer-secret.internal uuid=550e8400-e29b-41d4-a716-446655440000 hash=d41d8cd98f00b204e9800998ecf8427e\n");
  const output = `${input}.out`;

  await runCli([input, "--profile", genericProfile, "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /2001:db8::42/);
  assert.doesNotMatch(text, /fe80::1ff:fe23:4567:890a/);
  assert.doesNotMatch(text, /203\.0\.113\.15/);
  assert.doesNotMatch(text, /10\.0\.0\.5/);
  assert.doesNotMatch(text, /host-01\.customer\.local/);
  assert.doesNotMatch(text, /customer-secret\.internal/);
  assert.doesNotMatch(text, /550e8400-e29b-41d4-a716-446655440000/);
  assert.doesNotMatch(text, /d41d8cd98f00b204e9800998ecf8427e/);
  assert.doesNotMatch(text, /\+34 600 123 456/);
  assert.match(text, /src=\[2001:db8::1\]:443/);
  assert.match(text, /dst=\[2001:db8::2\]:8443/);
  assert.match(text, /uuid=00000000-0000-4000-8000-000000000001/);
});

test("generic profile handles encoded emails cloud secrets fingerprints and quoted users", async () => {
  const input = await tempFile("mixed.log", [
    '2026-06-30T08:15:22Z fw01.example.corp fortigate srcip=10.20.30.41 dstip=185.199.108.133 user="j.smith" email="j.smith@example.com" url="https://j.smith:Passw0rd!@vpn.example.com/login?redirect=https%3A%2F%2Fportal.example.com%2Fhome&token=abc12345678901234567890" sessionid="6f4e7d90-1111-4222-8abc-a1b2c3d4e5f6" mac=AA:BB:CC:DD:EE:FF',
    "2026-06-30T08:17:40Z auth01 sshd[9921]: Accepted publickey for maria.garcia@example.es from 2001:db8:85a3::8a2e:370:7334 port 51222 ssh2 fingerprint SHA256:3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA user=m.garcia alt_user='maria.garcia'",
    '2026-06-30T08:18:11Z reverse-proxy nginx: remote_addr=198.51.100.44 host=api.internal.corp request="GET /v1/accounts/tenant-very-secret-001/users?email=ana.doe%40example.net HTTP/1.1" status=200 Authorization="Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbmEuZG9lQGV4YW1wbGUubmV0IiwidGVuYW50IjoiYWNtZS1jb3JwIn0.c2lnbmF0dXJlMTIzNDU2"',
    '{"ts":"2026-06-30T08:19:02Z","event":"cloudtrail","sourceIPAddress":"54.240.196.186","userIdentity":{"arn":"arn:aws:iam::123456789012:user/jane.doe","userName":"jane.doe","accessKeyId":"FAKE_AWS_ACCESS_KEY_ID"},"requestParameters":{"secretAccessKey":"fake-secret-access-key-value","x-api-key":"xak_example_1234567890abcdef1234567890"}}'
  ].join("\n"));
  const output = `${input}.out`;

  await runCli([input, "--profile", genericProfile, "--out", output, "--yes", "--force", "--no-preview"]);
  const text = await readFile(output, "utf8");

  assert.doesNotMatch(text, /j\.smith/);
  assert.doesNotMatch(text, /maria\.garcia/);
  assert.doesNotMatch(text, /m\.garcia/);
  assert.doesNotMatch(text, /ana\.doe%40example\.net/);
  assert.doesNotMatch(text, /ana\.doe%domain/);
  assert.doesNotMatch(text, /jane\.doe/);
  assert.doesNotMatch(text, /3q2\+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/);
  assert.doesNotMatch(text, /wJalrXUtnFEMI/);
  assert.doesNotMatch(text, /FAKE_AWS_ACCESS_KEY_ID/);
  assert.match(text, /user="user\d{4}"/);
  assert.match(text, /alt_user='user\d{4}'/);
  assert.match(text, /email=user\d{4}%40example\.test/);
  assert.match(text, /secretAccessKey":"token_\d{4}_redacted"/);
});

test("replaces the requested capture group when values repeat", async () => {
  const input = await tempFile("repeated.log", "xx\n");
  const profile = await tempFile("repeated-profile.json", JSON.stringify({
    enabledTypes: ["second"],
    customRules: [{
      id: "second",
      label: "Second",
      replacementKind: "generic",
      pattern: "(x)(x)",
      groupIndex: 2
    }]
  }));
  const output = `${input}.out`;

  await runCli([input, "--profile", profile, "--out", output, "--yes", "--force", "--no-preview"]);

  assert.equal(await readFile(output, "utf8"), "xvalue0001\n");
});

test("supports multiline custom regex flags", async () => {
  const input = await tempFile("flags.log", "foo\nbar\n");
  const profile = await tempFile("flags-profile.json", JSON.stringify({
    enabledTypes: ["line"],
    customRules: [{
      id: "line",
      label: "Line",
      replacementKind: "generic",
      pattern: "^bar$",
      flags: "m"
    }]
  }));
  const output = `${input}.out`;

  await runCli([input, "--profile", profile, "--out", output, "--yes", "--force", "--no-preview"]);

  assert.equal(await readFile(output, "utf8"), "foo\nvalue0001\n");
});

test("accepts legacy global regex flag without requiring it", async () => {
  const input = await tempFile("legacy-flags.log", "foo\nbar\n");
  const profile = await tempFile("legacy-flags-profile.json", JSON.stringify({
    enabledTypes: ["line"],
    customRules: [{
      id: "line",
      label: "Line",
      replacementKind: "generic",
      pattern: "^bar$",
      flags: "gm"
    }]
  }));
  const output = `${input}.out`;

  await runCli([input, "--profile", profile, "--out", output, "--yes", "--force", "--no-preview"]);

  assert.equal(await readFile(output, "utf8"), "foo\nvalue0001\n");
});

test("rejects unsupported custom regex flags", async () => {
  const input = await tempFile("badflags.log", "foo\n");
  const profile = await tempFile("badflags-profile.json", JSON.stringify({
    enabledTypes: ["line"],
    customRules: [{
      id: "line",
      label: "Line",
      replacementKind: "generic",
      pattern: "foo",
      flags: "x"
    }]
  }));

  await assert.rejects(async () => {
    try {
      await runCli([input, "--profile", profile, "--out", `${input}.out`, "--yes", "--force", "--no-preview"]);
    } catch (error) {
      assert.match(error.stderr, /Unsupported regex flag/);
      throw error;
    }
  });
});

test("rejects profiles with invalid capture groups", async () => {
  const input = await tempFile("badgroup.log", "one two\n");
  const profile = await tempFile("badgroup-profile.json", JSON.stringify({
    enabledTypes: ["missing"],
    customRules: [{
      id: "missing",
      label: "Missing",
      replacementKind: "generic",
      pattern: "(one)",
      groupIndex: 2
    }]
  }));

  await assert.rejects(async () => {
    try {
      await runCli([input, "--profile", profile, "--out", `${input}.out`, "--yes", "--force", "--no-preview"]);
    } catch (error) {
      assert.match(error.stderr, /references groupIndex 2/);
      throw error;
    }
  });
});

test("rejects profiles with invalid replacement kinds", async () => {
  const input = await tempFile("badkind.log", "one\n");
  const profile = await tempFile("badkind-profile.json", JSON.stringify({
    enabledTypes: ["bad"],
    customRules: [{
      id: "bad",
      label: "Bad",
      replacementKind: "not-a-kind",
      pattern: "one"
    }]
  }));

  await assert.rejects(async () => {
    try {
      await runCli([input, "--profile", profile, "--out", `${input}.out`, "--yes", "--force", "--no-preview"]);
    } catch (error) {
      assert.match(error.stderr, /Unknown replacementKind/);
      throw error;
    }
  });
});

test("rejects custom regex on very long lines", async () => {
  const input = await tempFile("longline.log", `${"a".repeat(10001)}\n`);
  const profile = await tempFile("longline-profile.json", JSON.stringify({
    enabledTypes: ["custom"],
    customRules: [{
      id: "custom",
      label: "Custom",
      replacementKind: "generic",
      pattern: "a+"
    }]
  }));

  await assert.rejects(async () => {
    try {
      await runCli([input, "--profile", profile, "--out", `${input}.out`, "--yes", "--force", "--no-preview"]);
    } catch (error) {
      assert.match(error.stderr, /cannot run on a line longer than 10000/);
      throw error;
    }
  });
});

test("rejects custom regex patterns with unsafe backtracking shape", async () => {
  const input = await tempFile("redos.log", "aaaaaaaaaaaa!\n");
  const profile = await tempFile("redos-profile.json", JSON.stringify({
    enabledTypes: ["custom"],
    customRules: [{
      id: "custom",
      label: "Custom",
      replacementKind: "generic",
      pattern: "(a+)+$"
    }]
  }));

  await assert.rejects(async () => {
    try {
      await runCli([input, "--profile", profile, "--out", `${input}.out`, "--yes", "--force", "--no-preview"]);
    } catch (error) {
      assert.match(error.stderr, /catastrophic backtracking/);
      throw error;
    }
  });
});

test("does not overwrite existing output without force in non-interactive mode", async () => {
  const output = await tempFile("existing.log", "keep me\n");

  await assert.rejects(async () => {
    try {
      await runCli([sample, "--types", "email", "--out", output, "--yes", "--no-preview"]);
    } catch (error) {
      assert.match(error.stderr, /Output file already exists/);
      throw error;
    }
  });
  assert.equal(await readFile(output, "utf8"), "keep me\n");
});

test("rejects options missing a value", async () => {
  await assert.rejects(async () => {
    try {
      await runCli([sample, "--out", "--yes"]);
    } catch (error) {
      assert.match(error.stderr, /--out requires a value/);
      throw error;
    }
  });
});

test("rejects preview limits above 100", async () => {
  await assert.rejects(async () => {
    try {
      await runCli([sample, "--preview-lines", "101", "--yes", "--force"]);
    } catch (error) {
      assert.match(error.stderr, /cannot be greater than 100/);
      throw error;
    }
  });
});
