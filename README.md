# LogAnonymizer

LogAnonymizer is a local-first utility for anonymizing security and operational logs before they are shared with third parties, attached to support cases, or pasted into AI assistants for investigation.

It is especially useful in SIEM and SOC workflows, where analysts often need to preserve the technical shape of events while removing sensitive values such as IP addresses, usernames, emails, tokens, URLs, hostnames, payment identifiers, and national IDs.

The project provides equivalent CLIs in Node.js and Python:

- `node/log-anonymizer.mjs`
- `python/log_anonymizer.py`

Both implementations are dependency-light, run locally, and do not write any original-to-anonymized mapping to disk.

## Why This Exists

Security logs are rich in context, but they also contain sensitive data. A single SIEM event can include source and destination IPs, account names, VPN usernames, authorization headers, session keys, device MAC addresses, URLs, cloud ARNs, and customer identifiers.

That creates friction when teams want to:

- ask an AI assistant to explain an alert or correlate log lines;
- share suspicious events with an external vendor;
- publish detection engineering examples;
- reproduce a parsing issue without exposing customer or employee data;
- build training material from real incidents.

LogAnonymizer helps keep the investigation value of the log while replacing sensitive values with realistic, consistent fake values.

## Key Features

- Local execution with no SaaS dependency.
- Node.js and Python CLIs with equivalent behavior.
- Automatic detection for common SIEM log artifacts.
- Custom profiles for vendor-specific formats.
- Consistent replacement within each run, so repeated entities remain correlated.
- Structure-preserving replacements that keep logs readable and parser-friendly.
- Interactive mode for exploratory use.
- Non-interactive mode for repeatable pipelines.
- Changed-line preview before writing output.
- Safe output handling with explicit overwrite controls.
- Validation for unknown detector IDs, custom replacement kinds, and risky custom regexes.

## Example

Input:

```text
<182>1 2026-04-08T10:08:15+02:00 vpn.example.test logserver - - Src='10.20.30.41:58785' User='(analyst.one@example.test)@(LAB_DIRECTORY)' Command='Flow:TCP' Dest='172.25.11.131:443' SessionKey='sample-session-token-1234567890'
```

Command:

```bash
node node/log-anonymizer.mjs samples/sample.log --profile profiles/generic_default.json --out samples/sample.anonymized.log --yes --force
```

The output keeps the log format intact while replacing sensitive entities with deterministic fake values for that run.

## Quick Start

Clone the repository and run one of the CLIs from the project root.

A small synthetic sample is included for quick local testing. For real work, use a local export from your SIEM, EDR, firewall, VPN, cloud audit trail, or application logs.

### Node.js

```bash
node node/log-anonymizer.mjs samples/sample.log
node node/log-anonymizer.mjs samples/sample.log --types ipv4,email,url --yes
node node/log-anonymizer.mjs samples/sample.log --profile profiles/generic_default.json --out samples/sample.anonymized.log --yes --force
```

You can also use the npm script:

```bash
npm run anonymize -- samples/sample.log --profile profiles/generic_default.json --yes
```

### Python

```bash
python3 python/log_anonymizer.py samples/sample.log
python3 python/log_anonymizer.py samples/sample.log --types ipv4,email,url --yes
python3 python/log_anonymizer.py samples/sample.log --profile profiles/generic_default.json --out samples/sample.anonymized.log --yes --force
```

## CLI Options

| Option | Description |
| --- | --- |
| `--out`, `-o` | Output file. Defaults to `<input>.anonymized.<ext>`. |
| `--types` | Comma-separated automatic detector IDs, for example `ipv4,email,url`. |
| `--profile` | JSON profile with `enabledTypes` and `customRules`. |
| `--yes`, `-y` | Non-interactive mode. |
| `--force`, `-f` | Overwrite output file. |
| `--no-preview` | Do not print the changed-line preview. |
| `--preview-lines` | Number of changed lines to show. Defaults to `100` and cannot exceed `100`. |

## Built-In Detectors

LogAnonymizer includes detectors for:

```text
url, email, phone, username, token, mac, uuid, ipv6, ipv4, dni, card, iban, hash, domain
```

These cover many values commonly found in SIEM, EDR, firewall, VPN, cloud, authentication, and application logs.

Examples include:

- source and destination IP addresses;
- user, login, account, source user, and destination user fields;
- emails and URL-encoded emails;
- URLs, domains, and hostnames;
- bearer tokens, API keys, passwords, client secrets, session keys, JWT-like values, and selected XML secrets;
- MAC addresses and UUIDs;
- IBANs, payment cards, hashes, DNI/NIE values, and phone numbers.

## Replacement Behavior

Replacements are designed to remain useful for analysis:

- the same original value maps to the same anonymized value during a run;
- replacement values match the broad type of the original value;
- log syntax around captured values is preserved where possible;
- overlapping matches are resolved by priority;
- custom rules can target only a capture group, leaving the surrounding event unchanged.

For example, a username field remains a username-like value, an IPv4 address remains an IPv4-like value, and a token becomes a clearly redacted token placeholder.

## Profiles

Profiles make anonymization repeatable for a specific SIEM source, vendor, product, parser, or customer environment.

Use one profile per log source when generic detection is not enough:

```text
profiles/vendor_product_name.json
```

Examples:

```text
profiles/fortinet_fortigate_traffic.json
profiles/aws_cloudtrail_default.json
profiles/paloalto_threat_default.json
profiles/okta_system_log_default.json
```

`profiles/generic_default.json` is included as a starting point. It enables common detectors and adds custom rules for values such as emails embedded in user fields, JSON usernames, and AWS IAM user ARNs.

## Profile Format

```json
{
  "enabledTypes": [
    "ipv4",
    "ipv6",
    "email",
    "phone",
    "username",
    "url",
    "mac",
    "uuid",
    "hash",
    "dni",
    "domain",
    "token",
    "user-email"
  ],
  "customRules": [
    {
      "id": "user-email",
      "label": "User email",
      "replacementKind": "email",
      "pattern": "User='\\(([^)]+)\\)@",
      "groupIndex": 1
    }
  ]
}
```

`groupIndex: 1` means only the first capture group is replaced. This is useful for logs where the sensitive value is embedded inside vendor-specific syntax.

Supported regex flags in profiles are `i`, `m`, and `s` in both CLIs. Custom regex rules are always applied globally, so a `g` flag is not needed. Existing profiles that include `g` are still accepted for compatibility.

## Replacement Kinds

Custom rules can use these replacement kinds:

```text
generic, username, hostname, domain, email, urlencoded_email, phone, ipv4, ipv6, url, mac, uuid, hash, dni, card, iban, token
```

## SIEM and AI Workflow

A typical workflow looks like this:

1. Export the relevant SIEM events to a local log file.
2. Run LogAnonymizer with a generic or product-specific profile.
3. Review the changed-line preview.
4. Share only the anonymized output with an AI assistant, vendor, teammate, or public issue.

Example:

```bash
python3 python/log_anonymizer.py exported-siem-events.log \
  --profile profiles/generic_default.json \
  --out exported-siem-events.anonymized.log \
  --yes \
  --force
```

For highly sensitive workflows, use `--no-preview` if terminal output may be captured by shell history, CI logs, screen recording, or shared terminals.

## Safety Notes

- No original-to-anonymized mapping is written to disk.
- Unknown detector IDs in `--types` or `enabledTypes` fail with an error instead of writing unchanged logs.
- Unknown `replacementKind` values in custom rules fail with an error.
- Output files are created exclusively unless `--force` or an interactive overwrite confirmation is used.
- Custom regex rules are validated before use.
- Missing capture groups, unsupported flags, overly long patterns, common catastrophic-backtracking shapes, and lines over 10000 characters fail fast.
- The default preview prints original and anonymized changed lines. Use `--no-preview` when console output may be stored or shared.
- This tool reduces exposure risk, but it is not a formal compliance guarantee. Review anonymized output before sharing it outside your organization.

## False Positive Controls

The built-in detectors include safeguards for common log-analysis false positives, including:

- versions, releases, builds, protocol versions, and SNMP OIDs that can look like IPv4 addresses;
- trace IDs, span IDs, correlation IDs, request IDs, event IDs, cache keys, and ETags that can look like hashes;
- ticket, case, issue, incident, reference, order, invoice, shipment, and tracking IDs that can resemble personal identifiers or phone numbers;
- Java package, class, logger, exception, and stack trace values that can look like domains;
- local-only URLs such as `localhost`, `127.0.0.1`, `::1`, and `0.0.0.0`.

Vendor-specific logs can still contain ambiguous fields, so profiles are recommended for production-like SIEM workflows.

## Testing

Run both test suites:

```bash
npm test
```

Run each implementation separately:

```bash
npm run test:node
npm run test:python
```

The tests use synthetic data and cover common secrets, phone formats, MAC addresses, username fields, URL credentials and query values, email/domain overlaps, identifier false positives, custom regex validation, and edge cases captured in the torture test suites.

## Repository Layout

```text
node/log-anonymizer.mjs          Node.js CLI
python/log_anonymizer.py         Python CLI
profiles/generic_default.json    Reusable default profile
samples/sample.log               Small synthetic example log
tests/                           Node.js and Python test suites
```

## Contributing Profiles

Profiles are most useful when they are specific and conservative. When adding a new profile:

- name it after the vendor and product;
- enable only the detectors that make sense for that source;
- use custom rules for fields that generic detectors cannot safely infer;
- prefer capture groups that replace only the sensitive value;
- validate changes against local synthetic data before publishing;
- avoid committing real production logs.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
