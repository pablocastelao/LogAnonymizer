#!/usr/bin/env node

import { existsSync } from "node:fs";
import { open, readFile, writeFile } from "node:fs/promises";
import { basename, dirname, extname, join } from "node:path";
import { createInterface } from "node:readline";
import { stdin as input, stdout as output } from "node:process";

const REPLACEMENT_KINDS = [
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
  "token"
];

const MAX_REGEX_PATTERN_LENGTH = 1000;
const MAX_CUSTOM_REGEX_LINE_LENGTH = 10000;
const DEFAULT_PREVIEW_LINES = 100;
const MAX_PREVIEW_LINES = 100;

const DETECTORS = [
  { id: "url", label: "JSON escaped URL", replacementKind: "url", priority: 9, pattern: "\\bhttps?:\\\\\\/\\\\\\/[^\\s'\"<>]+", flags: "gi" },
  { id: "url", label: "URL", replacementKind: "url", priority: 10, pattern: "\\bhttps?:\\/\\/[^\\s'\"<>]+", flags: "gi" },
  { id: "url", label: "URI", replacementKind: "url", priority: 11, pattern: "\\b[a-z][a-z0-9+.-]*:\\/\\/[^\\s'\"<>]+", flags: "gi" },
  { id: "email", label: "URL-encoded email", replacementKind: "urlencoded_email", priority: 19, pattern: "\\b[A-Z0-9.!#$%&'*+?^_`{|}~-]+%40[A-Z0-9.-]+\\.[A-Z]{2,}\\b", flags: "gi" },
  { id: "email", label: "JSON escaped email", replacementKind: "email", priority: 19, pattern: "\\b[A-Z0-9.!#$%&'*+?^_`{|}~-]+\\\\+u0040[A-Z0-9.-]+\\.[A-Z]{2,}\\b", flags: "gi" },
  { id: "email", label: "Email", replacementKind: "email", priority: 20, pattern: "\\b[A-Z0-9.!#$%&'*+?^_`{|}~-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b", flags: "gi" },
  { id: "phone", label: "Phone number", replacementKind: "phone", priority: 22, pattern: "\\b(?:phone|tel|telephone|mobile|cell|msisdn)\\s*[:=]\\s*['\"]?(\\+?[0-9][0-9 ().-]{6,}[0-9])", flags: "gi", groupIndex: 1 },
  { id: "phone", label: "International phone number", replacementKind: "phone", priority: 23, pattern: "(^|[^\\w-])((?:\\+[1-9]\\d{0,2}|00[1-9]\\d{0,2})[ .-]?(?:\\(?\\d{1,4}\\)?[ .-]?){2,5}\\d)(?![\\w])", flags: "g", groupIndex: 2 },
  { id: "username", label: "Double-quoted username field", replacementKind: "username", priority: 24, pattern: "\\b(?:user|username|userName|user_name|alt_user|login|login_name|account|account_name|srcuser|dstuser|src_user|dst_user)\\s*[:=]\\s*\"(?![^\"]*@)([^\"]{1,128})\"", flags: "gi", groupIndex: 1 },
  { id: "username", label: "Single-quoted username field", replacementKind: "username", priority: 24, pattern: "\\b(?:user|username|userName|user_name|alt_user|login|login_name|account|account_name|srcuser|dstuser|src_user|dst_user)\\s*[:=]\\s*'(?![^']*@)([^']{1,128})'", flags: "gi", groupIndex: 1 },
  { id: "username", label: "Username field", replacementKind: "username", priority: 24, pattern: "\\b(?:user|username|userName|user_name|alt_user|login|login_name|account|account_name|srcuser|dstuser|src_user|dst_user)\\s*[:=]\\s*(?![^\\s'\",;}\\]]*@)([^\\s'\",;}\\]]{1,128})", flags: "gi", groupIndex: 1 },
  { id: "username", label: "Sudo target user", replacementKind: "username", priority: 24, pattern: "\\bsudo: .*?\\bfor user ([^\\s]+) by [^\\s(]+\\(uid=", flags: "gi", groupIndex: 1 },
  { id: "username", label: "Sudo invoking user", replacementKind: "username", priority: 24, pattern: "\\bsudo: .*?\\bfor user [^\\s]+ by ([^\\s(]+)\\(uid=", flags: "gi", groupIndex: 1 },
  { id: "token", label: "Private key body", replacementKind: "token", priority: 23, pattern: "\\bprivate[_-]?key\\s*['\"]?\\s*[:=]\\s*['\"]?-{5}BEGIN [^'\"]+?-{5}([\\s\\S]*?)-{5}END [^'\"]+?-{5}", flags: "gi", groupIndex: 1 },
  { id: "token", label: "Quoted token / secret", replacementKind: "token", priority: 24, pattern: "\\b(?:api[_-]?key|[A-Za-z0-9_-]*token[A-Za-z0-9_-]*|access[_-]?key(?:[_-]?id)?|accessKeyId|password|passwd|pwd|client[_-]?secret|clientSecret|gcp[_-]?key|secretAccessKey|secret[_-]?access[_-]?key|session(?:key)?|sid|secret)\\s*[:=]\\s*([`'\"])([^`'\"]{8,})\\1", flags: "gi", groupIndex: 2 },
  { id: "token", label: "Token / secret", replacementKind: "token", priority: 25, pattern: "\\b(?:api[_-]?key|[A-Za-z0-9_-]*token[A-Za-z0-9_-]*|access[_-]?key(?:[_-]?id)?|accessKeyId|password|passwd|pwd|client[_-]?secret|clientSecret|gcp[_-]?key|secretAccessKey|secret[_-]?access[_-]?key|session(?:key)?|sid|secret)\\s*['\"]?\\s*[:=]\\s*['\"]?([^\\s'\"`;]{8,})", flags: "gi", groupIndex: 1 },
  { id: "token", label: "Bearer token", replacementKind: "token", priority: 26, pattern: "\\bAuthorization\\s*[:=]\\s*['\"]?Bearer\\s+([A-Za-z0-9._~+/=-]{12,})", flags: "gi", groupIndex: 1 },
  { id: "token", label: "Basic auth token", replacementKind: "token", priority: 26, pattern: "\\bAuthorization\\s*[:=]\\s*['\"]?Basic\\s+([A-Za-z0-9+/=]{12,})", flags: "gi", groupIndex: 1 },
  { id: "token", label: "JWT", replacementKind: "token", priority: 27, pattern: "\\beyJ[A-Za-z0-9_=-]+\\.[A-Za-z0-9_=-]+\\.[A-Za-z0-9_.=-]+\\b", flags: "g" },
  { id: "token", label: "SSH fingerprint", replacementKind: "token", priority: 28, pattern: "\\bSHA256:([A-Za-z0-9+/=]{16,})", flags: "g", groupIndex: 1 },
  { id: "token", label: "CEF labelled secret", replacementKind: "token", priority: 29, pattern: "\\bcs\\d+Label=SessionKey\\s+cs\\d+=['\"]?([^\\s;'\",]+)", flags: "gi", groupIndex: 1 },
  { id: "token", label: "XML CDATA token", replacementKind: "token", priority: 29, pattern: "<(?:accessToken|clientSecret|refreshToken|secretAccessKey)><!\\[CDATA\\[([\\s\\S]{8,}?)\\]\\]><\\/[^>]+>", flags: "gi", groupIndex: 1 },
  { id: "token", label: "XML token", replacementKind: "token", priority: 29, pattern: "<(?:accessToken|clientSecret|refreshToken|secretAccessKey)>([^<]{8,})<\\/[^>]+>", flags: "gi", groupIndex: 1 },
  { id: "card", label: "Standalone payment card", replacementKind: "card", priority: 30, pattern: "(^|[^\\w])((?:\\d[ -]?){13,19}\\d)(?![\\w])", flags: "g", groupIndex: 2 },
  { id: "card", label: "Payment card", replacementKind: "card", priority: 31, pattern: "\\b(?:card|pan|credit[_-]?card|cc)\\s*[:=]\\s*['\"]?((?:\\d[ -]?){13,19}\\d)\\b", flags: "gi", groupIndex: 1 },
  { id: "iban", label: "IBAN", replacementKind: "iban", priority: 32, pattern: "\\b(?:[A-Z]{2}\\d{2}[A-Z0-9]{11,30}|[A-Z]{2}\\d{2}(?:[ -][A-Z0-9]{4}){2,7})\\b", flags: "gi" },
  { id: "mac", label: "MAC", replacementKind: "mac", priority: 30, pattern: "\\b(?:[0-9A-F]{2}(?::[0-9A-F]{2}){5}|[0-9A-F]{2}(?:-[0-9A-F]{2}){5}|[0-9A-F]{4}(?:\\.[0-9A-F]{4}){2})\\b", flags: "gi" },
  { id: "uuid", label: "UUID", replacementKind: "uuid", priority: 35, pattern: "\\b[0-9A-F]{8}-[0-9A-F]{4}-[1-5][0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\\b", flags: "gi" },
  { id: "ipv6", label: "IPv4-mapped IPv6", replacementKind: "ipv6", priority: 39, pattern: "(^|[^A-Fa-f0-9:.])(::ffff:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3})(?![\\d.])", flags: "gi", groupIndex: 2 },
  { id: "ipv6", label: "IPv6", replacementKind: "ipv6", priority: 40, pattern: "(^|[^A-Fa-f0-9:])((?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}|(?:[A-Fa-f0-9]{1,4}:){1,7}:|(?:[A-Fa-f0-9]{1,4}:){1,6}:[A-Fa-f0-9]{1,4}|(?:[A-Fa-f0-9]{1,4}:){1,5}(?::[A-Fa-f0-9]{1,4}){1,2}|(?:[A-Fa-f0-9]{1,4}:){1,4}(?::[A-Fa-f0-9]{1,4}){1,3}|(?:[A-Fa-f0-9]{1,4}:){1,3}(?::[A-Fa-f0-9]{1,4}){1,4}|(?:[A-Fa-f0-9]{1,4}:){1,2}(?::[A-Fa-f0-9]{1,4}){1,5}|[A-Fa-f0-9]{1,4}:(?:(?::[A-Fa-f0-9]{1,4}){1,6})|:(?:(?::[A-Fa-f0-9]{1,4}){1,7}|:))(?![A-Fa-f0-9:])", flags: "g", groupIndex: 2 },
  { id: "ipv4", label: "IPv4", replacementKind: "ipv4", priority: 45, pattern: "(^|[^\\d.])((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3})(?![\\d.])", flags: "g", groupIndex: 2 },
  { id: "dni", label: "DNI / NIE", replacementKind: "dni", priority: 50, pattern: "\\b(?:\\d{8}-?[A-Z]|[XYZ]-?\\d{7}-?[A-Z])\\b", flags: "gi" },
  { id: "hash", label: "Hex hash", replacementKind: "hash", priority: 60, pattern: "\\b[A-Fa-f0-9]{32,64}\\b", flags: "g" },
  { id: "domain", label: "Domain / FQDN", replacementKind: "domain", priority: 70, pattern: "\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:com|net|org|io|es|local|test|dev|cloud|internal|corp|lan|edu|gov|mil|info|biz|app|ai)\\b(?!\\.[A-Z])", flags: "gi" }
];

const DETECTOR_IDS = new Set(DETECTORS.map((rule) => rule.id));

const FALSE_POSITIVE_FIELDS_BY_TYPE = {
  ipv4: new Set(["version", "ver", "release", "build", "api_version", "schema_version", "protocol_version", "snmp_oid", "oid"]),
  phone: new Set(["tracking", "tracking_id", "shipment", "shipment_id", "order", "order_id", "invoice", "invoice_id", "ticket", "ticket_id", "ref", "reference"]),
  hash: new Set(["etag", "trace_id", "traceid", "span_id", "spanid", "correlation_id", "request_id", "event_id", "cache_key"]),
  dni: new Set(["ticket", "ticket_id", "case", "case_id", "issue", "issue_id", "incident", "ref", "reference"]),
  domain: new Set(["class", "exception", "logger", "package", "stack", "stacktrace", "source_class", "java_class"]),
  url: new Set(["healthcheck", "local_callback"])
};

const LOCAL_URL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "0.0.0.0"]);

class Prompter {
  constructor(inputStream, outputStream) {
    this.output = outputStream;
    this.lines = [];
    this.waiters = [];
    this.closed = false;
    this.rl = createInterface({ input: inputStream, terminal: Boolean(inputStream.isTTY) });
    this.rl.on("line", (line) => {
      const waiter = this.waiters.shift();
      if (waiter) waiter.resolve(line);
      else this.lines.push(line);
    });
    this.rl.on("close", () => {
      this.closed = true;
      for (const waiter of this.waiters.splice(0)) waiter.reject(new Error("Input ended before all prompts were answered."));
    });
  }

  async question(prompt) {
    this.output.write(prompt);
    if (this.lines.length) return this.lines.shift();
    if (this.closed) throw new Error("Input ended before all prompts were answered.");
    return new Promise((resolve, reject) => this.waiters.push({ resolve, reject }));
  }

  close() {
    this.rl.close();
  }
}

let rl = null;
try {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.inputPath) {
    printUsage();
    process.exit(args.help ? 0 : 1);
  }

  const sourceText = await readFile(args.inputPath, "utf8");
  const profile = args.profilePath ? normalizeProfile(JSON.parse(await readFile(args.profilePath, "utf8"))) : null;
  validateSelection(args, profile);
  rl = args.yes ? null : new Prompter(input, output);

  const selectedProfile = profile || (args.yes ? buildNonInteractiveProfile(sourceText, args) : await buildInteractiveProfile(sourceText, rl, args));
  const result = anonymizeText(sourceText, selectedProfile);

  printSummary(result.summary, "Anonymization summary");
  if (!args.noPreview) printPreview(buildPreview(sourceText, result.text, args.previewLines));

  if (!args.yes && !profile) {
    const confirmed = await askChoice(rl, "Write anonymized file?", ["yes", "no"], "yes");
    if (confirmed !== "yes") {
      console.log("Aborted. No file was written.");
      process.exit(0);
    }
  }

  const outputPath = args.outputPath || buildDefaultOutputPath(args.inputPath);
  let allowOverwrite = args.force;
  if (existsSync(outputPath) && !args.force) {
    if (!rl) throw new Error(`Output file already exists: ${outputPath}. Use --force to overwrite it.`);
    const overwrite = await askChoice(rl, `Output exists (${outputPath}). Overwrite?`, ["yes", "no"], "no");
    if (overwrite !== "yes") {
      console.log("Aborted. No file was written.");
      process.exit(0);
    }
    allowOverwrite = true;
  }

  await writeOutputFile(outputPath, result.text, allowOverwrite);
  console.log(`\nWrote anonymized logs to ${outputPath}`);
} catch (error) {
  console.error(`Error: ${error.message}`);
  process.exit(1);
} finally {
  rl?.close();
}

function scanCandidates(text, options = {}) {
  const customRules = options.customRules || [];
  const normalizedCustomRules = customRules.map(normalizeCustomRule);
  const matches = collectMatches(text, [...DETECTORS.map(normalizeRule), ...normalizedCustomRules]);
  const byType = new Map();

  for (const normalized of [...DETECTORS.map(normalizeRule), ...normalizedCustomRules]) {
    if (!byType.has(normalized.id)) {
      byType.set(normalized.id, { id: normalized.id, label: normalized.label, replacementKind: normalized.replacementKind, count: 0 });
    }
  }

  for (const match of matches) {
    const item = byType.get(match.type) || { id: match.type, label: match.label, replacementKind: match.replacementKind, count: 0 };
    item.count += 1;
    byType.set(match.type, item);
  }

  return { detections: Array.from(byType.values()).filter((item) => item.count > 0), matches };
}

function anonymizeText(text, options = {}) {
  const enabledTypes = new Set(options.enabledTypes || []);
  const customRules = options.customRules || [];
  const rules = [...DETECTORS.map(normalizeRule), ...customRules.map(normalizeCustomRule)].filter((rule) => enabledTypes.has(rule.id));
  const matches = filterOverlappingMatches(collectMatches(text, rules));
  const state = { counters: new Map(), values: new Map() };
  const replacements = matches.map((match) => ({ match, replacement: replacementForValue(state, match.replacementKind, match.value) }));
  const summaryMap = new Map();
  const parts = [];
  let cursor = 0;

  for (const { match, replacement } of [...replacements].sort((a, b) => a.match.start - b.match.start)) {
    parts.push(text.slice(cursor, match.start), replacement);
    cursor = match.end;
    const summary = summaryMap.get(match.type) || { id: match.type, label: match.label, replacementKind: match.replacementKind, count: 0, values: new Set() };
    summary.count += 1;
    summary.values.add(match.value);
    summaryMap.set(match.type, summary);
  }
  parts.push(text.slice(cursor));

  return {
    text: parts.join(""),
    summary: Array.from(summaryMap.values()).map((item) => ({
      id: item.id,
      label: item.label,
      replacementKind: item.replacementKind,
      count: item.count,
      uniqueValues: item.values.size
    }))
  };
}

function collectMatches(text, rules) {
  const matches = [];
  for (const rule of rules) {
    if (!rule.pattern) continue;
    if (rule.isCustom) {
      matches.push(...collectCustomRuleMatches(text, rule));
      continue;
    }
    const regex = buildRegex(rule);
    let match;
    while ((match = regex.exec(text)) !== null) {
      const candidate = candidateFromMatch(rule, match);
      if (candidate?.value) matches.push(candidate);
      if (match[0] === "") regex.lastIndex += 1;
    }
  }
  return matches;
}

function collectCustomRuleMatches(text, rule) {
  const matches = [];
  const regex = buildRegex(rule);
  for (const line of lineSpans(text)) {
    if (line.text.length > MAX_CUSTOM_REGEX_LINE_LENGTH) {
      throw new Error(`Custom regex rule "${rule.id}" cannot run on a line longer than ${MAX_CUSTOM_REGEX_LINE_LENGTH} characters.`);
    }
    regex.lastIndex = 0;
    let match;
    while ((match = regex.exec(line.text)) !== null) {
      const candidate = candidateFromMatch(rule, match, line.offset);
      if (candidate?.value) matches.push(candidate);
      if (match[0] === "") regex.lastIndex += 1;
    }
  }
  return matches;
}

function* lineSpans(text) {
  let start = 0;
  while (start < text.length) {
    const newline = text.indexOf("\n", start);
    const rawEnd = newline === -1 ? text.length : newline;
    const end = rawEnd > start && text[rawEnd - 1] === "\r" ? rawEnd - 1 : rawEnd;
    yield { text: text.slice(start, end), offset: start };
    start = newline === -1 ? text.length : newline + 1;
  }
}

function candidateFromMatch(rule, match, baseOffset = 0) {
  const selectedValue = rule.groupName ? match.groups?.[rule.groupName] : rule.groupIndex > 0 ? match[rule.groupIndex] : match[0];
  if (selectedValue === undefined) throw new Error(`Rule "${rule.id}" matched, but capture ${captureDescription(rule)} does not exist.`);
  if (!selectedValue) return null;
  const indexedRange = rangeFromMatch(rule, match);

  const shouldTrim = !rule.groupName && rule.groupIndex === 0;
  const trimmed = shouldTrim ? String(selectedValue).replace(/[),.;\]}]+$/g, "") : String(selectedValue);
  const trimOffset = selectedValue.indexOf(trimmed);
  const start = baseOffset + (indexedRange ? indexedRange.start : fallbackStart(rule, match, selectedValue)) + Math.max(0, trimOffset);
  const candidate = {
    type: rule.id,
    label: rule.label,
    replacementKind: rule.replacementKind,
    priority: rule.priority,
    value: trimmed,
    start,
    end: start + trimmed.length
  };
  const localStart = start - baseOffset;
  if (!rule.isCustom && shouldSkipContextualFalsePositive(rule.id, match.input, localStart, trimmed)) return null;
  return candidate;
}

function shouldSkipContextualFalsePositive(ruleId, text, start, value) {
  const key = fieldNameBefore(text, start);
  if (FALSE_POSITIVE_FIELDS_BY_TYPE[ruleId]?.has(key)) return true;
  if ((ruleId === "ipv4" || ruleId === "ipv6") && hasEmbeddedIdentifierBoundary(text, start, start + String(value).length)) return true;
  if (ruleId === "url" && isLocalUrl(value)) return true;
  if (ruleId === "card" && !luhnValid(value)) return true;
  return false;
}

function hasEmbeddedIdentifierBoundary(text, start, end) {
  const before = start > 0 ? String(text)[start - 1] : "";
  const after = end < String(text).length ? String(text)[end] : "";
  return Boolean((before && /[A-Za-z_]/.test(before)) || (after && /[A-Za-z_]/.test(after)));
}

function isLocalUrl(value) {
  try {
    const url = new URL(String(value).replaceAll("\\/", "/"));
    return LOCAL_URL_HOSTS.has(url.hostname);
  } catch {
    return false;
  }
}

function luhnValid(value) {
  const digits = String(value).replace(/\D/g, "").split("").map(Number);
  if (digits.length < 13 || digits.length > 19) return false;
  let total = 0;
  const parity = digits.length % 2;
  for (let index = 0; index < digits.length; index += 1) {
    let digit = digits[index];
    if (index % 2 === parity) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    total += digit;
  }
  return total % 10 === 0;
}

function fieldNameBefore(text, start) {
  const prefix = String(text).slice(Math.max(0, start - 80), start);
  const match = /([A-Za-z_][A-Za-z0-9_.-]{0,40})\s*[:=]\s*['"]?$/.exec(prefix);
  return match ? slug(match[1]).replace(/-/g, "_") : "";
}

function rangeFromMatch(rule, match) {
  if (!match.indices) return null;
  const range = rule.groupName ? match.indices.groups?.[rule.groupName] : rule.groupIndex > 0 ? match.indices[rule.groupIndex] : match.indices[0];
  if (!range || range[0] < 0) return null;
  return { start: range[0], end: range[1] };
}

function fallbackStart(rule, match, selectedValue) {
  const fullMatch = match[0];
  const offset = rule.groupName || rule.groupIndex > 0 ? fullMatch.indexOf(selectedValue) : 0;
  return offset < 0 ? match.index : match.index + offset;
}

function filterOverlappingMatches(matches) {
  const sorted = [...matches].sort((a, b) => a.priority - b.priority || a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted = [];
  for (const match of sorted) {
    const insertAt = insertionIndexByStart(accepted, match.start);
    const previous = accepted[insertAt - 1];
    const next = accepted[insertAt];
    if ((!previous || !overlaps(previous, match)) && (!next || !overlaps(next, match))) accepted.splice(insertAt, 0, match);
  }
  return accepted.sort((a, b) => a.start - b.start);
}

function insertionIndexByStart(items, start) {
  let low = 0;
  let high = items.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (items[mid].start < start) low = mid + 1;
    else high = mid;
  }
  return low;
}

function overlaps(left, right) {
  return left.start < right.end && right.start < left.end;
}

async function buildInteractiveProfile(text, readline, options) {
  const scan = scanCandidates(text);
  const defaultTypes = options.types.length ? options.types : scan.detections.map((item) => item.id);
  printSummary(scan.detections, "Automatic detection");

  const enabledTypes = options.types.length ? options.types : await askTypeSelection(readline, scan.detections, defaultTypes);
  validateTypeIds(enabledTypes, DETECTOR_IDS, "interactive type selection");
  const customRules = [];
  while (await askChoice(readline, "Add a custom anonymization rule?", ["no", "yes"], "no") === "yes") {
    const customRule = normalizeCustomRule(await askCustomRule(readline));
    validateRules([customRule]);
    customRules.push(customRule);
    const customScan = scanCandidates(text, { customRules });
    printSummary(customScan.detections.filter((item) => customRules.some((rule) => rule.id === item.id)), "Custom rule matches");
  }
  return { enabledTypes: [...enabledTypes, ...customRules.map((rule) => rule.id)], customRules };
}

function buildNonInteractiveProfile(text, options) {
  const scan = scanCandidates(text);
  printSummary(scan.detections, "Automatic detection");
  return { enabledTypes: options.types.length ? options.types : scan.detections.map((item) => item.id), customRules: [] };
}

async function askTypeSelection(readline, detections, defaultTypes) {
  if (!detections.length) {
    console.log("No automatic patterns were detected. Add custom rules to anonymize ambiguous values.");
    return [];
  }
  const answer = (await readline.question(`Types to anonymize [${defaultTypes.join(",")}] (comma ids, all, none): `)).trim().toLowerCase();
  if (!answer) return defaultTypes;
  if (answer === "all") return detections.map((item) => item.id);
  if (answer === "none") return [];
  return answer.split(",").map(slug).filter(Boolean);
}

async function askCustomRule(readline) {
  const mode = await askChoice(readline, "Rule mode?", ["regex", "literal"], "regex");
  const label = (await readline.question("Rule label (for example Username): ")).trim() || "Custom value";
  const id = slug(label);
  const replacementKind = await askChoice(readline, `Replacement kind (${REPLACEMENT_KINDS.join(", ")}):`, REPLACEMENT_KINDS, "generic");
  if (mode === "literal") {
    return { id, label, mode, value: await readline.question("Literal value to replace: "), replacementKind };
  }
  const pattern = await readline.question("Regex pattern: ");
  const capture = (await readline.question("Capture to replace (0 whole match, 1 first group, or group name) [0]: ")).trim();
  return {
    id,
    label,
    mode,
    pattern,
    replacementKind,
    ...(capture && /^\d+$/.test(capture) ? { groupIndex: Number(capture) } : {}),
    ...(capture && !/^\d+$/.test(capture) ? { groupName: capture } : {})
  };
}

function normalizeProfile(profile = {}) {
  const customRules = Array.isArray(profile.customRules) ? profile.customRules.map(normalizeCustomRule) : [];
  return {
    enabledTypes: Array.isArray(profile.enabledTypes) ? profile.enabledTypes.map(slug) : [],
    customRules
  };
}

function normalizeCustomRule(rule) {
  const normalized = normalizeRule({ priority: 5, ...rule, isCustom: true });
  if (rule.mode === "literal") {
    return { ...normalized, pattern: escapeRegex(String(rule.value || "")), flags: "", groupIndex: 0, groupName: "" };
  }
  return normalized;
}

function normalizeRule(rule) {
  const replacementKind = normalizeReplacementKind(rule.replacementKind);
  return {
    id: slug(rule.id || rule.label || "custom"),
    label: String(rule.label || rule.id || "Custom"),
    replacementKind,
    priority: Number(rule.priority || 100),
    pattern: normalizeRegexSyntax(String(rule.pattern || "")),
    flags: normalizeFlags(rule.flags || ""),
    groupIndex: Number.isInteger(rule.groupIndex) ? rule.groupIndex : Number(rule.groupIndex || 0),
    groupName: rule.groupName ? String(rule.groupName) : "",
    isCustom: Boolean(rule.isCustom)
  };
}

function normalizeRegexSyntax(pattern) {
  return pattern.replace(/\(\?P<([A-Za-z_][A-Za-z0-9_]*)>/g, "(?<$1>");
}

function normalizeReplacementKind(value) {
  const replacementKind = value || "generic";
  if (!REPLACEMENT_KINDS.includes(replacementKind)) throw new Error(`Unknown replacementKind: ${replacementKind}.`);
  return replacementKind;
}

function replacementForValue(state, kind, value) {
  const key = `${kind}\0${value}`;
  if (state.values.has(key)) return state.values.get(key);
  const index = (state.counters.get(kind) || 0) + 1;
  state.counters.set(kind, index);
  const replacement = replacementForKind(kind, value, index);
  state.values.set(key, replacement);
  return replacement;
}

function replacementForKind(kind, original, index) {
  switch (kind) {
    case "ipv4": return replacementIpv4(index);
    case "ipv6": return String(original).toLowerCase().startsWith("::ffff:") ? `::ffff:${replacementIpv4(index)}` : `2001:db8::${index.toString(16)}`;
    case "email": return `user${pad(index)}@example.test`;
    case "urlencoded_email": return `user${pad(index)}%40example.test`;
    case "phone": return replacementDigitsPreservingFormat(original, index);
    case "url": return replacementUrl(original, index);
    case "domain": return `domain${pad(index)}.example.test`;
    case "hostname": return `host${pad(index)}.example.test`;
    case "username": return replacementUsername(original, index);
    case "mac": return `02:00:00:00:${Math.floor(index / 256).toString(16).padStart(2, "0").slice(-2)}:${(index % 256).toString(16).padStart(2, "0")}`;
    case "uuid": return `00000000-0000-4000-8000-${String(index).padStart(12, "0").slice(-12)}`;
    case "hash": return `${"a".repeat(Math.max(0, String(original).length - 12))}${index.toString(16).padStart(Math.min(String(original).length, 12), "0")}`.slice(0, String(original).length);
    case "dni": return replacementDni(index);
    case "card": return replacementDigitsPreservingFormat(original, index, "411111");
    case "iban": return replacementIban(original, index);
    case "token": return replacementToken(original, index);
    default: return `value${pad(index)}`;
  }
}

function replacementIpv4(index) {
  return `10.10.${Math.floor((index - 1) / 254) % 255}.${((index - 1) % 254) + 1}`;
}

function replacementUrl(original, index) {
  const escapedSlashes = String(original).includes("\\/");
  const source = escapedSlashes ? String(original).replaceAll("\\/", "/") : String(original);
  try {
    const url = new URL(source);
    if (url.protocol === "file:") {
      const replacement = `file:///resource${pad(index)}`;
      return escapedSlashes ? replacement.replaceAll("/", "\\/") : replacement;
    }
    if (url.username || url.password) {
      url.username = `user${pad(index)}`;
      if (url.password) url.password = `token_${pad(index)}_redacted`;
    }
    url.hostname = `domain${pad(index)}.example.test`;
    url.pathname = url.pathname && url.pathname !== "/" ? `/resource${pad(index)}` : "/";
    if (url.search) url.search = `?q=value${pad(index)}`;
    const replacement = url.toString();
    return escapedSlashes ? replacement.replaceAll("/", "\\/") : replacement;
  } catch {
    const replacement = `https://domain${pad(index)}.example.test/resource${pad(index)}`;
    return escapedSlashes ? replacement.replaceAll("/", "\\/") : replacement;
  }
}

function replacementDni(index) {
  const number = String(index).padStart(8, "0").slice(-8);
  return `${number}${"TRWAGMYFPDXBNJZSQVHLCKE"[Number(number) % 23]}`;
}

function replacementUsername(original, index) {
  const user = `user${pad(index)}`;
  const family = `name${pad(index)}`;
  if (String(original).includes("\\")) return `DOMAIN${pad(index)}\\${user}`;
  if (String(original).includes(",")) return `${family}, ${user}`;
  if (/\s/.test(String(original).trim())) return `${user} ${family}`;
  return user;
}

function replacementDigitsPreservingFormat(original, index, prefix = "") {
  const text = String(original);
  const digitCount = (text.match(/\d/g) || []).length;
  const digits = `${prefix}${String(index).padStart(digitCount, "0")}`.slice(-digitCount);
  let cursor = 0;
  return text.replace(/\d/g, () => digits[cursor++]);
}

function replacementIban(original, index) {
  const text = String(original);
  const alnumCount = (text.match(/[A-Za-z0-9]/g) || []).length;
  const raw = `ES00${String(index).padStart(Math.max(0, alnumCount - 4), "0")}`.slice(0, alnumCount);
  let cursor = 0;
  return text.replace(/[A-Za-z0-9]/g, () => raw[cursor++]);
}

function replacementToken(original, index) {
  const replacement = `token_${pad(index)}_redacted`;
  const text = String(original);
  if (!text.includes("\n")) return replacement;
  return text.replace(/[^\n]+/g, replacement);
}

function buildPreview(originalText, anonymizedText, maxLines = DEFAULT_PREVIEW_LINES) {
  const before = originalText.split(/\r?\n/);
  const after = anonymizedText.split(/\r?\n/);
  const rows = [];
  for (let index = 0; index < Math.min(before.length, after.length); index += 1) {
    if (before[index] !== after[index]) rows.push({ line: index + 1, before: before[index], after: after[index] });
    if (rows.length >= maxLines) break;
  }
  return rows;
}

function printSummary(items, title) {
  console.log(`\n${title}`);
  if (!items.length) {
    console.log("  No matches.");
    return;
  }
  for (const item of items) {
    const unique = item.uniqueValues === undefined ? "" : ` · ${item.uniqueValues} unique`;
    console.log(`  ${item.id.padEnd(12)} ${String(item.count).padStart(5)} matches${unique}`);
  }
}

function printPreview(rows) {
  console.log("\nPreview");
  if (!rows.length) {
    console.log("  No changed lines.");
    return;
  }
  for (const row of rows) {
    console.log(`  line ${row.line}`);
    console.log(`    - ${row.before}`);
    console.log(`    + ${row.after}`);
  }
}

async function askChoice(readline, question, choices, defaultChoice) {
  const choiceSet = new Set(choices);
  while (true) {
    const answer = (await readline.question(`${question} [${defaultChoice}]: `)).trim() || defaultChoice;
    if (choiceSet.has(answer)) return answer;
    console.log(`Choose one of: ${choices.join(", ")}`);
  }
}

function parseArgs(rawArgs) {
  const parsed = { inputPath: "", outputPath: "", profilePath: "", types: [], yes: false, force: false, help: false, previewLines: DEFAULT_PREVIEW_LINES, noPreview: false };
  for (let index = 0; index < rawArgs.length; index += 1) {
    const arg = rawArgs[index];
    if (arg === "--help" || arg === "-h") parsed.help = true;
    else if (arg === "--yes" || arg === "-y") parsed.yes = true;
    else if (arg === "--force" || arg === "-f") parsed.force = true;
    else if (arg === "--no-preview") parsed.noPreview = true;
    else if (arg === "--out" || arg === "-o") {
      const option = readOptionValue(rawArgs, index, arg);
      parsed.outputPath = option.value;
      index = option.index;
    } else if (arg === "--profile") {
      const option = readOptionValue(rawArgs, index, arg);
      parsed.profilePath = option.value;
      index = option.index;
    } else if (arg === "--types") {
      const option = readOptionValue(rawArgs, index, arg);
      parsed.types = option.value.split(",").map(slug).filter(Boolean);
      index = option.index;
    } else if (arg === "--preview-lines") {
      const option = readOptionValue(rawArgs, index, arg);
      parsed.previewLines = parsePreviewLines(option.value);
      index = option.index;
    }
    else if (!parsed.inputPath) parsed.inputPath = arg;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return parsed;
}

function readOptionValue(rawArgs, index, optionName) {
  const value = rawArgs[index + 1];
  if (!value || value.startsWith("-")) throw new Error(`${optionName} requires a value.`);
  return { value, index: index + 1 };
}

function parsePreviewLines(value) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0) throw new Error("--preview-lines must be a non-negative integer.");
  if (parsed > MAX_PREVIEW_LINES) throw new Error(`--preview-lines cannot be greater than ${MAX_PREVIEW_LINES}.`);
  return parsed;
}

function validateSelection(args, profile) {
  if (profile) {
    const customIds = new Set(profile.customRules.map((rule) => rule.id));
    validateTypeIds(profile.enabledTypes, new Set([...DETECTOR_IDS, ...customIds]), "profile enabledTypes");
    validateRules(profile.customRules);
    return;
  }
  validateTypeIds(args.types, DETECTOR_IDS, "--types");
}

function validateTypeIds(types, validIds, source) {
  const unknown = [...new Set(types)].filter((type) => !validIds.has(type));
  if (unknown.length) throw new Error(`Unknown detector id in ${source}: ${unknown.join(", ")}.`);
}

function buildDefaultOutputPath(inputPath) {
  const extension = extname(inputPath);
  return join(dirname(inputPath), `${basename(inputPath, extension)}.anonymized${extension || ".log"}`);
}

async function writeOutputFile(path, text, allowOverwrite) {
  if (allowOverwrite) {
    await writeFile(path, text, "utf8");
    return;
  }
  const handle = await open(path, "wx");
  try {
    await handle.writeFile(text, "utf8");
  } finally {
    await handle.close();
  }
}

function ensureGlobalFlags(flags) {
  return Array.from(new Set(`${flags || ""}g`.split(""))).join("");
}

function normalizeFlags(flags) {
  const normalized = String(flags || "");
  const unknown = [...normalized].filter((flag) => !/^[gims]$/.test(flag));
  if (unknown.length) throw new Error(`Unsupported regex flag(s): ${[...new Set(unknown)].join(", ")}.`);
  return normalized;
}

function buildRegex(rule) {
  const baseFlags = ensureGlobalFlags(rule.flags);
  try {
    return new RegExp(rule.pattern, ensureGlobalFlags(`${baseFlags}d`));
  } catch (error) {
    if (error instanceof SyntaxError && String(error.message).includes("Invalid flags")) return new RegExp(rule.pattern, baseFlags);
    throw error;
  }
}

function validateRules(rules) {
  for (const rule of rules) validateRule(rule);
}

function validateRule(rule) {
  if (!rule.pattern) return;
  if (rule.pattern.length > MAX_REGEX_PATTERN_LENGTH) throw new Error(`Rule "${rule.id}" regex is too long.`);
  if (hasUnsafeRegexShape(rule.pattern)) throw new Error(`Rule "${rule.id}" regex uses a pattern shape that may cause catastrophic backtracking.`);
  const regex = buildRegex(rule);
  const captures = analyzeCaptures(rule.pattern);
  if (rule.groupIndex > captures.count) throw new Error(`Rule "${rule.id}" references groupIndex ${rule.groupIndex}, but the pattern has ${captures.count} capture group(s).`);
  if (rule.groupName && !captures.names.has(rule.groupName)) throw new Error(`Rule "${rule.id}" references groupName "${rule.groupName}", but the pattern does not define it.`);
  regex.test("");
}

function hasUnsafeRegexShape(pattern) {
  const nestedQuantifier = /\((?:\\.|[^()[\]\\]|\[[^\]]*\])*[*+](?:\\.|[^()[\]\\]|\[[^\]]*\])*\)\s*(?:[*+]|\{\d*,?\d*\})/.test(pattern);
  const quantifiedWildcard = /\.\*\s*(?:[*+]|\{\d*,?\d*\})/.test(pattern);
  const backreference = /\\[1-9]|\\k</.test(pattern);
  return nestedQuantifier || quantifiedWildcard || backreference;
}

function analyzeCaptures(pattern) {
  let count = 0;
  const names = new Set();
  let inClass = false;
  for (let index = 0; index < pattern.length; index += 1) {
    const char = pattern[index];
    if (char === "\\") {
      index += 1;
      continue;
    }
    if (char === "[" && !inClass) {
      inClass = true;
      continue;
    }
    if (char === "]" && inClass) {
      inClass = false;
      continue;
    }
    if (inClass || char !== "(") continue;
    const next = pattern[index + 1];
    if (next !== "?") {
      count += 1;
      continue;
    }
    if (pattern[index + 2] === "<" && pattern[index + 3] !== "=" && pattern[index + 3] !== "!") {
      const end = pattern.indexOf(">", index + 3);
      if (end > index) {
        count += 1;
        names.add(pattern.slice(index + 3, end));
      }
    }
  }
  return { count, names };
}

function captureDescription(rule) {
  return rule.groupName ? `groupName "${rule.groupName}"` : `groupIndex ${rule.groupIndex}`;
}

function slug(value) {
  return String(value).trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-") || "custom";
}

function pad(index) {
  return String(index).padStart(4, "0");
}

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function printUsage() {
  console.log(`
Usage:
  node node/log-anonymizer.mjs <input.log> [--out output.log]
  node node/log-anonymizer.mjs <input.log> --profile profiles/generic_default.json --yes

Options:
  --out, -o <file>       Output file. Defaults to <input>.anonymized.<ext>
  --types <ids>          Comma-separated detector ids, e.g. ipv4,email,url
  --profile <file>       JSON profile with enabledTypes and customRules
  --yes, -y              Non-interactive mode
  --force, -f            Overwrite output file
  --no-preview           Do not print changed-line preview
  --preview-lines <n>    Changed lines to show in preview (default 100, max 100)
`);
}
