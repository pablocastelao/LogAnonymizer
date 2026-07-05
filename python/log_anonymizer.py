#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


REPLACEMENT_KINDS = [
    "generic",
    "username",
    "hostname",
    "domain",
    "email",
    "urlencoded_email",
    "phone",
    "ipv4",
    "ipv6",
    "url",
    "mac",
    "uuid",
    "hash",
    "dni",
    "card",
    "iban",
    "token",
]

MAX_REGEX_PATTERN_LENGTH = 1000
MAX_CUSTOM_REGEX_LINE_LENGTH = 10000
DEFAULT_PREVIEW_LINES = 100
MAX_PREVIEW_LINES = 100

DETECTORS = [
    {"id": "url", "label": "JSON escaped URL", "replacementKind": "url", "priority": 9, "pattern": r"\bhttps?:\\\/\\\/[^\s'\"<>]+", "flags": "i"},
    {"id": "url", "label": "URL", "replacementKind": "url", "priority": 10, "pattern": r"\bhttps?://[^\s'\"<>]+", "flags": "i"},
    {"id": "url", "label": "URI", "replacementKind": "url", "priority": 11, "pattern": r"\b[a-z][a-z0-9+.-]*://[^\s'\"<>]+", "flags": "i"},
    {"id": "email", "label": "URL-encoded email", "replacementKind": "urlencoded_email", "priority": 19, "pattern": r"\b[A-Z0-9.!#$%&'*+?^_`{|}~-]+%40[A-Z0-9.-]+\.[A-Z]{2,}\b", "flags": "i"},
    {"id": "email", "label": "JSON escaped email", "replacementKind": "email", "priority": 19, "pattern": r"\b[A-Z0-9.!#$%&'*+?^_`{|}~-]+\\+u0040[A-Z0-9.-]+\.[A-Z]{2,}\b", "flags": "i"},
    {"id": "email", "label": "Email", "replacementKind": "email", "priority": 20, "pattern": r"\b[A-Z0-9.!#$%&'*+?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", "flags": "i"},
    {"id": "phone", "label": "Phone number", "replacementKind": "phone", "priority": 22, "pattern": r"\b(?:phone|tel|telephone|mobile|cell|msisdn)\s*[:=]\s*['\"]?(\+?[0-9][0-9 ().-]{6,}[0-9])", "flags": "i", "groupIndex": 1},
    {"id": "phone", "label": "International phone number", "replacementKind": "phone", "priority": 23, "pattern": r"(^|[^\w-])((?:\+[1-9]\d{0,2}|00[1-9]\d{0,2})[ .-]?(?:\(?\d{1,4}\)?[ .-]?){2,5}\d)(?![\w])", "groupIndex": 2},
    {"id": "username", "label": "Double-quoted username field", "replacementKind": "username", "priority": 24, "pattern": r"\b(?:user|username|userName|user_name|alt_user|login|login_name|account|account_name|srcuser|dstuser|src_user|dst_user)\s*[:=]\s*\"(?![^\"]*@)([^\"]{1,128})\"", "flags": "i", "groupIndex": 1},
    {"id": "username", "label": "Single-quoted username field", "replacementKind": "username", "priority": 24, "pattern": r"\b(?:user|username|userName|user_name|alt_user|login|login_name|account|account_name|srcuser|dstuser|src_user|dst_user)\s*[:=]\s*'(?![^']*@)([^']{1,128})'", "flags": "i", "groupIndex": 1},
    {"id": "username", "label": "Username field", "replacementKind": "username", "priority": 24, "pattern": r"\b(?:user|username|userName|user_name|alt_user|login|login_name|account|account_name|srcuser|dstuser|src_user|dst_user)\s*[:=]\s*(?![^\s'\",;}\]]*@)([^\s'\",;}\]]{1,128})", "flags": "i", "groupIndex": 1},
    {"id": "username", "label": "Sudo target user", "replacementKind": "username", "priority": 24, "pattern": r"\bsudo: .*?\bfor user ([^\s]+) by [^\s(]+\(uid=", "flags": "i", "groupIndex": 1},
    {"id": "username", "label": "Sudo invoking user", "replacementKind": "username", "priority": 24, "pattern": r"\bsudo: .*?\bfor user [^\s]+ by ([^\s(]+)\(uid=", "flags": "i", "groupIndex": 1},
    {"id": "token", "label": "Private key body", "replacementKind": "token", "priority": 23, "pattern": r"\bprivate[_-]?key\s*['\"]?\s*[:=]\s*['\"]?-{5}BEGIN [^'\"]+?-{5}([\s\S]*?)-{5}END [^'\"]+?-{5}", "flags": "i", "groupIndex": 1},
    {"id": "token", "label": "Quoted token / secret", "replacementKind": "token", "priority": 24, "pattern": r"\b(?:api[_-]?key|[A-Za-z0-9_-]*token[A-Za-z0-9_-]*|access[_-]?key(?:[_-]?id)?|accessKeyId|password|passwd|pwd|client[_-]?secret|clientSecret|gcp[_-]?key|secretAccessKey|secret[_-]?access[_-]?key|session(?:key)?|sid|secret)\s*[:=]\s*([`'\"])([^`'\"]{8,})\1", "flags": "i", "groupIndex": 2},
    {"id": "token", "label": "Token / secret", "replacementKind": "token", "priority": 25, "pattern": r"\b(?:api[_-]?key|[A-Za-z0-9_-]*token[A-Za-z0-9_-]*|access[_-]?key(?:[_-]?id)?|accessKeyId|password|passwd|pwd|client[_-]?secret|clientSecret|gcp[_-]?key|secretAccessKey|secret[_-]?access[_-]?key|session(?:key)?|sid|secret)\s*['\"]?\s*[:=]\s*['\"]?([^\s'\"`;]{8,})", "flags": "i", "groupIndex": 1},
    {"id": "token", "label": "Bearer token", "replacementKind": "token", "priority": 26, "pattern": r"\bAuthorization\s*[:=]\s*['\"]?Bearer\s+([A-Za-z0-9._~+/=-]{12,})", "flags": "i", "groupIndex": 1},
    {"id": "token", "label": "Basic auth token", "replacementKind": "token", "priority": 26, "pattern": r"\bAuthorization\s*[:=]\s*['\"]?Basic\s+([A-Za-z0-9+/=]{12,})", "flags": "i", "groupIndex": 1},
    {"id": "token", "label": "JWT", "replacementKind": "token", "priority": 27, "pattern": r"\beyJ[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_.=-]+\b"},
    {"id": "token", "label": "SSH fingerprint", "replacementKind": "token", "priority": 28, "pattern": r"\bSHA256:([A-Za-z0-9+/=]{16,})", "groupIndex": 1},
    {"id": "token", "label": "CEF labelled secret", "replacementKind": "token", "priority": 29, "pattern": r"\bcs\d+Label=SessionKey\s+cs\d+=['\"]?([^\s;'\",]+)", "flags": "i", "groupIndex": 1},
    {"id": "token", "label": "XML CDATA token", "replacementKind": "token", "priority": 29, "pattern": r"<(?:accessToken|clientSecret|refreshToken|secretAccessKey)><!\[CDATA\[([\s\S]{8,}?)\]\]></[^>]+>", "flags": "i", "groupIndex": 1},
    {"id": "token", "label": "XML token", "replacementKind": "token", "priority": 29, "pattern": r"<(?:accessToken|clientSecret|refreshToken|secretAccessKey)>([^<]{8,})</[^>]+>", "flags": "i", "groupIndex": 1},
    {"id": "card", "label": "Standalone payment card", "replacementKind": "card", "priority": 30, "pattern": r"(^|[^\w])((?:\d[ -]?){13,19}\d)(?![\w])", "groupIndex": 2},
    {"id": "card", "label": "Payment card", "replacementKind": "card", "priority": 31, "pattern": r"\b(?:card|pan|credit[_-]?card|cc)\s*[:=]\s*['\"]?((?:\d[ -]?){13,19}\d)\b", "flags": "i", "groupIndex": 1},
    {"id": "iban", "label": "IBAN", "replacementKind": "iban", "priority": 32, "pattern": r"\b(?:[A-Z]{2}\d{2}[A-Z0-9]{11,30}|[A-Z]{2}\d{2}(?:[ -][A-Z0-9]{4}){2,7})\b", "flags": "i"},
    {"id": "mac", "label": "MAC", "replacementKind": "mac", "priority": 30, "pattern": r"\b(?:[0-9A-F]{2}(?::[0-9A-F]{2}){5}|[0-9A-F]{2}(?:-[0-9A-F]{2}){5}|[0-9A-F]{4}(?:\.[0-9A-F]{4}){2})\b", "flags": "i"},
    {"id": "uuid", "label": "UUID", "replacementKind": "uuid", "priority": 35, "pattern": r"\b[0-9A-F]{8}-[0-9A-F]{4}-[1-5][0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\b", "flags": "i"},
    {"id": "ipv6", "label": "IPv4-mapped IPv6", "replacementKind": "ipv6", "priority": 39, "pattern": r"(^|[^A-Fa-f0-9:.])(::ffff:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d.])", "flags": "i", "groupIndex": 2},
    {
        "id": "ipv6",
        "label": "IPv6",
        "replacementKind": "ipv6",
        "priority": 40,
        "pattern": r"(^|[^A-Fa-f0-9:])((?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}|(?:[A-Fa-f0-9]{1,4}:){1,7}:|(?:[A-Fa-f0-9]{1,4}:){1,6}:[A-Fa-f0-9]{1,4}|(?:[A-Fa-f0-9]{1,4}:){1,5}(?::[A-Fa-f0-9]{1,4}){1,2}|(?:[A-Fa-f0-9]{1,4}:){1,4}(?::[A-Fa-f0-9]{1,4}){1,3}|(?:[A-Fa-f0-9]{1,4}:){1,3}(?::[A-Fa-f0-9]{1,4}){1,4}|(?:[A-Fa-f0-9]{1,4}:){1,2}(?::[A-Fa-f0-9]{1,4}){1,5}|[A-Fa-f0-9]{1,4}:(?:(?::[A-Fa-f0-9]{1,4}){1,6})|:(?:(?::[A-Fa-f0-9]{1,4}){1,7}|:))(?![A-Fa-f0-9:])",
        "groupIndex": 2,
    },
    {"id": "ipv4", "label": "IPv4", "replacementKind": "ipv4", "priority": 45, "pattern": r"(^|[^\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d.])", "groupIndex": 2},
    {"id": "dni", "label": "DNI / NIE", "replacementKind": "dni", "priority": 50, "pattern": r"\b(?:\d{8}-?[A-Z]|[XYZ]-?\d{7}-?[A-Z])\b", "flags": "i"},
    {"id": "hash", "label": "Hex hash", "replacementKind": "hash", "priority": 60, "pattern": r"\b[A-Fa-f0-9]{32,64}\b"},
    {"id": "domain", "label": "Domain / FQDN", "replacementKind": "domain", "priority": 70, "pattern": r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|es|local|test|dev|cloud|internal|corp|lan|edu|gov|mil|info|biz|app|ai)\b(?!\.[A-Z])", "flags": "i"},
]

DETECTOR_IDS = {rule["id"] for rule in DETECTORS}

FALSE_POSITIVE_FIELDS_BY_TYPE = {
    "ipv4": {
        "version",
        "ver",
        "release",
        "build",
        "api_version",
        "schema_version",
        "protocol_version",
        "snmp_oid",
        "oid",
    },
    "phone": {
        "tracking",
        "tracking_id",
        "shipment",
        "shipment_id",
        "order",
        "order_id",
        "invoice",
        "invoice_id",
        "ticket",
        "ticket_id",
        "ref",
        "reference",
    },
    "hash": {
        "etag",
        "trace_id",
        "traceid",
        "span_id",
        "spanid",
        "correlation_id",
        "request_id",
        "event_id",
        "cache_key",
    },
    "dni": {
        "ticket",
        "ticket_id",
        "case",
        "case_id",
        "issue",
        "issue_id",
        "incident",
        "ref",
        "reference",
    },
    "domain": {
        "class",
        "exception",
        "logger",
        "package",
        "stack",
        "stacktrace",
        "source_class",
        "java_class",
    },
    "url": {
        "healthcheck",
        "local_callback",
    },
}

LOCAL_URL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


@dataclass(frozen=True)
class Rule:
    id: str
    label: str
    replacement_kind: str
    pattern: str
    priority: int = 100
    flags: int = 0
    group_index: int = 0
    group_name: str = ""
    is_custom: bool = False


@dataclass(frozen=True)
class Match:
    type: str
    label: str
    replacement_kind: str
    priority: int
    value: str
    start: int
    end: int


def main() -> int:
    args = parse_args()
    try:
        source_path = Path(args.input)
        source_text = read_text_file(source_path)
        profile = load_profile(Path(args.profile)) if args.profile else None
        validate_selection(args, profile)

        selected_profile = profile or (build_non_interactive_profile(source_text, args) if args.yes else build_interactive_profile(source_text, args))
        result_text, summary = anonymize_text(source_text, selected_profile)

        print_summary(summary, "Anonymization summary")
        if not args.no_preview:
            print_preview(build_preview(source_text, result_text, args.preview_lines))

        if not args.yes and not profile and ask_choice("Write anonymized file?", ["yes", "no"], "yes") != "yes":
            print("Aborted. No file was written.")
            return 0

        output_path = Path(args.out) if args.out else default_output_path(source_path)
        allow_overwrite = args.force
        if output_path.exists() and not args.force:
            if args.yes:
                raise ValueError(f"Output file already exists: {output_path}. Use --force to overwrite it.")
            if ask_choice(f"Output exists ({output_path}). Overwrite?", ["yes", "no"], "no") != "yes":
                print("Aborted. No file was written.")
                return 0
            allow_overwrite = True

        write_output_file(output_path, result_text, allow_overwrite)
        print(f"\nWrote anonymized logs to {output_path}")
        return 0
    except (EOFError, OSError, ValueError, json.JSONDecodeError, re.error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def build_interactive_profile(text: str, args: argparse.Namespace) -> dict[str, Any]:
    scan = scan_candidates(text)
    default_types = parse_types(args.types) if args.types else [item["id"] for item in scan["detections"]]
    print_summary(scan["detections"], "Automatic detection")

    enabled_types = parse_types(args.types) if args.types else ask_type_selection(scan["detections"], default_types)
    validate_type_ids(enabled_types, DETECTOR_IDS, "interactive type selection")
    custom_rules: list[dict[str, Any]] = []
    while ask_choice("Add a custom anonymization rule?", ["no", "yes"], "no") == "yes":
        custom_rule = rule_to_profile_dict(normalize_custom_rule(ask_custom_rule()))
        validate_rules([normalize_custom_rule(custom_rule)])
        custom_rules.append(custom_rule)
        custom_scan = scan_candidates(text, custom_rules=custom_rules)
        custom_ids = {rule["id"] for rule in custom_rules}
        print_summary([item for item in custom_scan["detections"] if item["id"] in custom_ids], "Custom rule matches")

    return {"enabledTypes": [*enabled_types, *[rule["id"] for rule in custom_rules]], "customRules": custom_rules}


def build_non_interactive_profile(text: str, args: argparse.Namespace) -> dict[str, Any]:
    scan = scan_candidates(text)
    print_summary(scan["detections"], "Automatic detection")
    return {"enabledTypes": parse_types(args.types) if args.types else [item["id"] for item in scan["detections"]], "customRules": []}


def scan_candidates(text: str, custom_rules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    custom_rules = custom_rules or []
    rules = [normalize_rule(item) for item in DETECTORS] + [normalize_custom_rule(item) for item in custom_rules]
    matches = collect_matches(text, rules)
    by_type: dict[str, dict[str, Any]] = {}

    for raw_rule in [*DETECTORS, *custom_rules]:
        rule = normalize_rule(raw_rule)
        by_type.setdefault(rule.id, {"id": rule.id, "label": rule.label, "replacementKind": rule.replacement_kind, "count": 0})

    for match in matches:
        item = by_type.setdefault(match.type, {"id": match.type, "label": match.label, "replacementKind": match.replacement_kind, "count": 0})
        item["count"] += 1

    return {"detections": [item for item in by_type.values() if item["count"] > 0], "matches": matches}


def anonymize_text(text: str, profile: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    enabled = set(profile.get("enabledTypes", []))
    custom_rules = profile.get("customRules", [])
    rules = [normalize_rule(item) for item in DETECTORS] + [normalize_custom_rule(item) for item in custom_rules]
    selected_rules = [rule for rule in rules if rule.id in enabled]
    matches = filter_overlapping_matches(collect_matches(text, selected_rules))
    state: dict[str, Any] = {"counters": {}, "values": {}}
    replacements = [(match, replacement_for_value(state, match.replacement_kind, match.value)) for match in matches]
    summary: dict[str, dict[str, Any]] = {}
    parts: list[str] = []
    cursor = 0

    for match, replacement in sorted(replacements, key=lambda item: item[0].start):
        parts.append(text[cursor : match.start])
        parts.append(replacement)
        cursor = match.end
        item = summary.setdefault(match.type, {"id": match.type, "label": match.label, "replacementKind": match.replacement_kind, "count": 0, "values": set()})
        item["count"] += 1
        item["values"].add(match.value)
    parts.append(text[cursor:])

    summary_rows = [
        {"id": item["id"], "label": item["label"], "replacementKind": item["replacementKind"], "count": item["count"], "uniqueValues": len(item["values"])}
        for item in summary.values()
    ]
    return "".join(parts), summary_rows


def collect_matches(text: str, rules: list[Rule]) -> list[Match]:
    matches: list[Match] = []
    for rule in rules:
        if not rule.pattern:
            continue
        if rule.is_custom:
            matches.extend(collect_custom_rule_matches(text, rule))
            continue
        for re_match in re.finditer(rule.pattern, text, rule.flags):
            candidate = candidate_from_match(rule, re_match)
            if candidate and candidate.value:
                matches.append(candidate)
    return matches


def collect_custom_rule_matches(text: str, rule: Rule) -> list[Match]:
    matches: list[Match] = []
    for line, offset in line_spans(text):
        if len(line) > MAX_CUSTOM_REGEX_LINE_LENGTH:
            raise ValueError(f'Custom regex rule "{rule.id}" cannot run on a line longer than {MAX_CUSTOM_REGEX_LINE_LENGTH} characters.')
        for re_match in re.finditer(rule.pattern, line, rule.flags):
            candidate = candidate_from_match(rule, re_match, offset)
            if candidate and candidate.value:
                matches.append(candidate)
    return matches


def line_spans(text: str) -> list[tuple[str, int]]:
    spans: list[tuple[str, int]] = []
    start = 0
    while start < len(text):
        newline = text.find("\n", start)
        raw_end = len(text) if newline == -1 else newline
        end = raw_end - 1 if raw_end > start and text[raw_end - 1] == "\r" else raw_end
        spans.append((text[start:end], start))
        start = len(text) if newline == -1 else newline + 1
    return spans


def candidate_from_match(rule: Rule, re_match: re.Match[str], base_offset: int = 0) -> Match | None:
    try:
        if rule.group_name:
            value = re_match.group(rule.group_name)
            start = re_match.start(rule.group_name)
            end = re_match.end(rule.group_name)
        elif rule.group_index > 0:
            value = re_match.group(rule.group_index)
            start = re_match.start(rule.group_index)
            end = re_match.end(rule.group_index)
        else:
            value = re_match.group(0)
            start = re_match.start(0)
            end = re_match.end(0)
    except IndexError as exc:
        raise ValueError(f'Rule "{rule.id}" matched, but capture {capture_description(rule)} does not exist.') from exc

    trimmed = re.sub(r"[),.;\]}]+$", "", value or "") if not rule.group_name and rule.group_index == 0 else value or ""
    if not trimmed:
        return None
    trim_left = value.find(trimmed)
    start += base_offset + max(0, trim_left)
    candidate = Match(rule.id, rule.label, rule.replacement_kind, rule.priority, trimmed, start, start + len(trimmed))
    if not rule.is_custom and should_skip_contextual_false_positive(rule.id, re_match.string, start - base_offset, trimmed):
        return None
    return candidate


def should_skip_contextual_false_positive(rule_id: str, text: str, start: int, value: str) -> bool:
    key = field_name_before(text, start)
    if key in FALSE_POSITIVE_FIELDS_BY_TYPE.get(rule_id, set()):
        return True
    if rule_id in {"ipv4", "ipv6"} and has_embedded_identifier_boundary(text, start, start + len(value)):
        return True
    if rule_id == "url" and is_local_url(value):
        return True
    if rule_id == "card" and not luhn_valid(value):
        return True
    return False


def has_embedded_identifier_boundary(text: str, start: int, end: int) -> bool:
    before = text[start - 1] if start > 0 else ""
    after = text[end] if end < len(text) else ""
    return bool((before and (before.isalpha() or before == "_")) or (after and (after.isalpha() or after == "_")))


def is_local_url(value: str) -> bool:
    parsed = urlsplit(value.replace("\\/", "/"))
    return parsed.hostname in LOCAL_URL_HOSTS


def luhn_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def field_name_before(text: str, start: int) -> str:
    prefix = text[max(0, start - 80) : start]
    match = re.search(r"([A-Za-z_][A-Za-z0-9_.-]{0,40})\s*[:=]\s*['\"]?$", prefix)
    return slug(match.group(1)).replace("-", "_") if match else ""


def filter_overlapping_matches(matches: list[Match]) -> list[Match]:
    accepted: list[Match] = []
    for match in sorted(matches, key=lambda item: (item.priority, item.start, -(item.end - item.start))):
        insert_at = insertion_index_by_start(accepted, match.start)
        previous = accepted[insert_at - 1] if insert_at > 0 else None
        next_item = accepted[insert_at] if insert_at < len(accepted) else None
        if (previous is None or not overlaps(previous, match)) and (next_item is None or not overlaps(next_item, match)):
            accepted.insert(insert_at, match)
    return sorted(accepted, key=lambda item: item.start)


def insertion_index_by_start(items: list[Match], start: int) -> int:
    low = 0
    high = len(items)
    while low < high:
        mid = (low + high) // 2
        if items[mid].start < start:
            low = mid + 1
        else:
            high = mid
    return low


def overlaps(left: Match, right: Match) -> bool:
    return left.start < right.end and right.start < left.end


def normalize_custom_rule(raw: dict[str, Any]) -> Rule:
    raw = {"priority": 5, **raw, "isCustom": True}
    if raw.get("mode") == "literal":
        raw = {**raw, "pattern": re.escape(str(raw.get("value", ""))), "groupIndex": 0, "groupName": ""}
    return normalize_rule(raw)


def normalize_rule(raw: dict[str, Any]) -> Rule:
    replacement_kind = normalize_replacement_kind(raw.get("replacementKind"))
    flags = normalize_flags(raw.get("flags", ""))
    return Rule(
        id=slug(raw.get("id") or raw.get("label") or "custom"),
        label=str(raw.get("label") or raw.get("id") or "Custom"),
        replacement_kind=replacement_kind,
        priority=int(raw.get("priority") or 100),
        pattern=normalize_regex_syntax(str(raw.get("pattern") or "")),
        flags=flags,
        group_index=int(raw.get("groupIndex") or 0),
        group_name=str(raw.get("groupName") or ""),
        is_custom=bool(raw.get("isCustom")),
    )


def normalize_regex_syntax(pattern: str) -> str:
    return re.sub(r"\(\?<([A-Za-z_][A-Za-z0-9_]*)>", r"(?P<\1>", pattern)


def normalize_replacement_kind(value: Any) -> str:
    replacement_kind = value or "generic"
    if replacement_kind not in REPLACEMENT_KINDS:
        raise ValueError(f"Unknown replacementKind: {replacement_kind}.")
    return str(replacement_kind)


def normalize_flags(raw_flags: Any) -> int:
    flag_text = str(raw_flags or "")
    unknown = sorted({flag for flag in flag_text if flag not in "gims"})
    if unknown:
        raise ValueError(f"Unsupported regex flag(s): {', '.join(unknown)}.")
    flags = 0
    if "i" in flag_text:
        flags |= re.IGNORECASE
    if "m" in flag_text:
        flags |= re.MULTILINE
    if "s" in flag_text:
        flags |= re.DOTALL
    return flags


def replacement_for_value(state: dict[str, Any], kind: str, value: str) -> str:
    key = f"{kind}\0{value}"
    if key in state["values"]:
        return state["values"][key]
    index = state["counters"].get(kind, 0) + 1
    state["counters"][kind] = index
    replacement = replacement_for_kind(kind, value, index)
    state["values"][key] = replacement
    return replacement


def replacement_for_kind(kind: str, original: str, index: int) -> str:
    if kind == "ipv4":
        return replacement_ipv4(index)
    if kind == "ipv6":
        if original.lower().startswith("::ffff:"):
            return f"::ffff:{replacement_ipv4(index)}"
        return f"2001:db8::{index:x}"
    if kind == "email":
        return f"user{pad(index)}@example.test"
    if kind == "urlencoded_email":
        return f"user{pad(index)}%40example.test"
    if kind == "phone":
        return replacement_digits_preserving_format(original, index)
    if kind == "url":
        return replacement_url(original, index)
    if kind == "domain":
        return f"domain{pad(index)}.example.test"
    if kind == "hostname":
        return f"host{pad(index)}.example.test"
    if kind == "username":
        return replacement_username(original, index)
    if kind == "mac":
        return f"02:00:00:00:{index // 256:02x}:{index % 256:02x}"
    if kind == "uuid":
        return f"00000000-0000-4000-8000-{str(index).zfill(12)[-12:]}"
    if kind == "hash":
        suffix = f"{index:x}".zfill(min(len(original), 12))
        return ("a" * max(0, len(original) - len(suffix)) + suffix)[: len(original)]
    if kind == "dni":
        number = str(index).zfill(8)[-8:]
        return f"{number}{'TRWAGMYFPDXBNJZSQVHLCKE'[int(number) % 23]}"
    if kind == "card":
        return replacement_digits_preserving_format(original, index, prefix="411111")
    if kind == "iban":
        return replacement_iban(original, index)
    if kind == "token":
        return replacement_token(original, index)
    return f"value{pad(index)}"


def replacement_ipv4(index: int) -> str:
    return f"10.10.{((index - 1) // 254) % 255}.{((index - 1) % 254) + 1}"


def replacement_url(original: str, index: int) -> str:
    escaped_slashes = "\\/" in original
    source = original.replace("\\/", "/") if escaped_slashes else original
    parsed = urlsplit(source)
    if not parsed.scheme or not parsed.netloc:
        if parsed.scheme == "file":
            replacement = urlunsplit(("file", "", f"/resource{pad(index)}", "", ""))
            return replacement.replace("/", "\\/") if escaped_slashes else replacement
        return f"https://domain{pad(index)}.example.test/resource{pad(index)}"
    if parsed.scheme == "file":
        replacement = urlunsplit(("file", "", f"/resource{pad(index)}", "", ""))
        return replacement.replace("/", "\\/") if escaped_slashes else replacement
    path = f"/resource{pad(index)}" if parsed.path and parsed.path != "/" else "/"
    query = urlencode({"q": f"value{pad(index)}"}) if parse_qsl(parsed.query) else ""
    credentials = ""
    if parsed.username is not None:
        credentials = f"user{pad(index)}"
        if parsed.password is not None:
            credentials += f":token_{pad(index)}_redacted"
        credentials += "@"
    port = f":{parsed.port}" if parsed.port else ""
    replacement = urlunsplit((parsed.scheme, f"{credentials}domain{pad(index)}.example.test{port}", path, query, ""))
    return replacement.replace("/", "\\/") if escaped_slashes else replacement


def replacement_username(original: str, index: int) -> str:
    user = f"user{pad(index)}"
    family = f"name{pad(index)}"
    if "\\" in original:
        return f"DOMAIN{pad(index)}\\{user}"
    if "," in original:
        return f"{family}, {user}"
    if re.search(r"\s", original.strip()):
        return f"{user} {family}"
    return user


def replacement_digits_preserving_format(original: str, index: int, prefix: str = "") -> str:
    digit_count = sum(1 for char in original if char.isdigit())
    digits = (prefix + str(index).zfill(digit_count))[-digit_count:]
    cursor = 0
    result = []
    for char in original:
        if char.isdigit():
            result.append(digits[cursor])
            cursor += 1
        else:
            result.append(char)
    return "".join(result)


def replacement_iban(original: str, index: int) -> str:
    alnum_count = sum(1 for char in original if char.isalnum())
    raw = ("ES00" + str(index).zfill(max(0, alnum_count - 4)))[:alnum_count]
    cursor = 0
    result = []
    for char in original:
        if char.isalnum():
            result.append(raw[cursor])
            cursor += 1
        else:
            result.append(char)
    return "".join(result)


def replacement_token(original: str, index: int) -> str:
    replacement = f"token_{pad(index)}_redacted"
    if "\n" not in original:
        return replacement
    lines = original.splitlines(keepends=True)
    return "".join(("\n" if line == "\n" else replacement + ("\n" if line.endswith("\n") else "")) for line in lines)


def build_preview(original_text: str, anonymized_text: str, max_lines: int) -> list[dict[str, Any]]:
    rows = []
    before = original_text.splitlines()
    after = anonymized_text.splitlines()
    for index, (before_line, after_line) in enumerate(zip(before, after), start=1):
        if before_line != after_line:
            rows.append({"line": index, "before": before_line, "after": after_line})
        if len(rows) >= max_lines:
            break
    return rows


def ask_type_selection(detections: list[dict[str, Any]], default_types: list[str]) -> list[str]:
    if not detections:
        print("No automatic patterns were detected. Add custom rules to anonymize ambiguous values.")
        return []
    answer = input(f"Types to anonymize [{','.join(default_types)}] (comma ids, all, none): ").strip().lower()
    if not answer:
        return default_types
    if answer == "all":
        return [item["id"] for item in detections]
    if answer == "none":
        return []
    return [slug(item) for item in answer.split(",") if item.strip()]


def ask_custom_rule() -> dict[str, Any]:
    mode = ask_choice("Rule mode?", ["regex", "literal"], "regex")
    label = input("Rule label (for example Username): ").strip() or "Custom value"
    rule_id = slug(label)
    replacement_kind = ask_choice(f"Replacement kind ({', '.join(REPLACEMENT_KINDS)}):", REPLACEMENT_KINDS, "generic")
    if mode == "literal":
        return {"id": rule_id, "label": label, "mode": mode, "value": input("Literal value to replace: "), "replacementKind": replacement_kind}

    capture = input("Capture to replace (0 whole match, 1 first group, or group name) [0]: ").strip()
    rule: dict[str, Any] = {"id": rule_id, "label": label, "mode": mode, "pattern": input("Regex pattern: "), "replacementKind": replacement_kind}
    if capture.isdigit():
        rule["groupIndex"] = int(capture)
    elif capture:
        rule["groupName"] = capture
    return rule


def ask_choice(question: str, choices: list[str], default: str) -> str:
    while True:
        answer = input(f"{question} [{default}]: ").strip() or default
        if answer in choices:
            return answer
        print(f"Choose one of: {', '.join(choices)}")


def print_summary(items: list[dict[str, Any]], title: str) -> None:
    print(f"\n{title}")
    if not items:
        print("  No matches.")
        return
    for item in items:
        unique = f" · {item['uniqueValues']} unique" if "uniqueValues" in item else ""
        print(f"  {item['id']:<12} {item['count']:>5} matches{unique}")


def print_preview(rows: list[dict[str, Any]]) -> None:
    print("\nPreview")
    if not rows:
        print("  No changed lines.")
        return
    for row in rows:
        print(f"  line {row['line']}")
        print(f"    - {row['before']}")
        print(f"    + {row['after']}")


def load_profile(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    custom_rules = raw.get("customRules", []) if isinstance(raw.get("customRules", []), list) else []
    normalized_custom_rules = [rule_to_profile_dict(normalize_custom_rule(rule)) for rule in custom_rules]
    return {"enabledTypes": [slug(item) for item in raw.get("enabledTypes", [])], "customRules": normalized_custom_rules}


def validate_selection(args: argparse.Namespace, profile: dict[str, Any] | None) -> None:
    if profile:
        custom_rules = [normalize_custom_rule(rule) for rule in profile.get("customRules", [])]
        custom_ids = {rule.id for rule in custom_rules}
        validate_type_ids(profile.get("enabledTypes", []), DETECTOR_IDS | custom_ids, "profile enabledTypes")
        validate_rules(custom_rules)
        return
    validate_type_ids(parse_types(args.types), DETECTOR_IDS, "--types")


def validate_type_ids(types: list[str], valid_ids: set[str], source: str) -> None:
    unknown = sorted(set(types) - valid_ids)
    if unknown:
        raise ValueError(f"Unknown detector id in {source}: {', '.join(unknown)}.")


def validate_rules(rules: list[Rule]) -> None:
    for rule in rules:
        validate_rule(rule)


def validate_rule(rule: Rule) -> None:
    if not rule.pattern:
        return
    if len(rule.pattern) > MAX_REGEX_PATTERN_LENGTH:
        raise ValueError(f'Rule "{rule.id}" regex is too long.')
    if has_unsafe_regex_shape(rule.pattern):
        raise ValueError(f'Rule "{rule.id}" regex uses a pattern shape that may cause catastrophic backtracking.')
    compiled = re.compile(rule.pattern, rule.flags)
    if rule.group_index > compiled.groups:
        raise ValueError(f'Rule "{rule.id}" references groupIndex {rule.group_index}, but the pattern has {compiled.groups} capture group(s).')
    if rule.group_name and rule.group_name not in compiled.groupindex:
        raise ValueError(f'Rule "{rule.id}" references groupName "{rule.group_name}", but the pattern does not define it.')


def has_unsafe_regex_shape(pattern: str) -> bool:
    nested_quantifier = re.search(r"\((?:\\.|[^()[\]\\]|\[[^\]]*\])*[*+](?:\\.|[^()[\]\\]|\[[^\]]*\])*\)\s*(?:[*+]|\{\d*,?\d*\})", pattern)
    quantified_wildcard = re.search(r"\.\*\s*(?:[*+]|\{\d*,?\d*\})", pattern)
    backreference = re.search(r"\\[1-9]|\\g<|\\k<", pattern)
    return bool(nested_quantifier or quantified_wildcard or backreference)


def rule_to_profile_dict(rule: Rule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "label": rule.label,
        "replacementKind": rule.replacement_kind,
        "pattern": rule.pattern,
        "priority": rule.priority,
        "flags": flags_to_profile_text(rule.flags),
        "groupIndex": rule.group_index,
        "groupName": rule.group_name,
    }


def flags_to_profile_text(flags: int) -> str:
    text = ""
    if flags & re.IGNORECASE:
        text += "i"
    if flags & re.MULTILINE:
        text += "m"
    if flags & re.DOTALL:
        text += "s"
    return text


def capture_description(rule: Rule) -> str:
    return f'groupName "{rule.group_name}"' if rule.group_name else f"groupIndex {rule.group_index}"


def default_output_path(input_path: Path) -> Path:
    suffix = input_path.suffix or ".log"
    return input_path.with_name(f"{input_path.stem}.anonymized{suffix}")


def read_text_file(path: Path) -> str:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return handle.read()


def write_output_file(path: Path, text: str, allow_overwrite: bool) -> None:
    if allow_overwrite:
        with path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        return
    with path.open("x", encoding="utf-8", newline="") as handle:
        handle.write(text)


def parse_types(value: str | None) -> list[str]:
    return [slug(item) for item in (value or "").split(",") if item.strip()]


def slug(value: Any) -> str:
    return re.sub(r"[^a-z0-9_-]+", "-", str(value).strip().lower()) or "custom"


def pad(index: int) -> str:
    return str(index).zfill(4)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Anonymize local log files before sharing them.")
    parser.add_argument("input", help="Input log file")
    parser.add_argument("--out", "-o", help="Output file. Defaults to <input>.anonymized.<ext>")
    parser.add_argument("--types", help="Comma-separated detector ids, e.g. ipv4,email,url")
    parser.add_argument("--profile", help="JSON profile with enabledTypes and customRules")
    parser.add_argument("--yes", "-y", action="store_true", help="Run without interactive prompts")
    parser.add_argument("--force", "-f", action="store_true", help="Overwrite output file")
    parser.add_argument("--no-preview", action="store_true", help="Do not print changed-line preview")
    parser.add_argument("--preview-lines", type=int, default=DEFAULT_PREVIEW_LINES, help="Changed lines to show in preview (default 100, max 100)")
    args = parser.parse_args()
    if args.preview_lines < 0:
        parser.error("--preview-lines must be a non-negative integer.")
    if args.preview_lines > MAX_PREVIEW_LINES:
        parser.error(f"--preview-lines cannot be greater than {MAX_PREVIEW_LINES}.")
    return args


if __name__ == "__main__":
    raise SystemExit(main())
