import fs from "node:fs/promises";
import path from "node:path";

export interface Allowlist {
  domains: Set<string>;
  ips: Set<string>;
}

export interface ExtractedIocs {
  public_ips: string[];
  private_ips: string[];
  domains: string[];
  urls: string[];
  hashes: string[];
}

export interface DeterministicPipelineOutput {
  raw_iocs: ExtractedIocs;
  defanged_iocs: ExtractedIocs;
  sanitized_defanged_text: string;
  redaction_counts: Record<string, number>;
  allowlist_counts: { domains: number; ips: number };
}

const EXCLUDED_FILE_EXTENSIONS = new Set([
  "7z",
  "apk",
  "asp",
  "aspx",
  "bak",
  "bash",
  "bat",
  "bin",
  "bmp",
  "bz2",
  "cab",
  "cer",
  "cfg",
  "cmd",
  "conf",
  "crt",
  "css",
  "csv",
  "dat",
  "db",
  "deb",
  "dll",
  "dmp",
  "doc",
  "docx",
  "drv",
  "dylib",
  "elf",
  "eml",
  "evtx",
  "exe",
  "gif",
  "gz",
  "hta",
  "htm",
  "html",
  "ico",
  "img",
  "inf",
  "ini",
  "ipa",
  "iso",
  "jar",
  "jpeg",
  "jpg",
  "js",
  "json",
  "jsp",
  "jsx",
  "key",
  "lnk",
  "log",
  "md",
  "mp3",
  "mp4",
  "msg",
  "msi",
  "msp",
  "ost",
  "p12",
  "pcap",
  "pcapng",
  "pdf",
  "pem",
  "pfx",
  "php",
  "png",
  "ppt",
  "pptx",
  "ps1",
  "psd1",
  "psm1",
  "pst",
  "py",
  "pyc",
  "rar",
  "rpm",
  "rst",
  "scr",
  "sh",
  "so",
  "sql",
  "sqlite",
  "svg",
  "sys",
  "tar",
  "tmp",
  "ts",
  "tsx",
  "txt",
  "vbe",
  "vbs",
  "vhd",
  "vhdx",
  "war",
  "webp",
  "xls",
  "xlsx",
  "xlsm",
  "xml",
  "xz",
  "yaml",
  "yml",
  "zip",
]);

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function dedupePreserveOrder(items: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of items) {
    if (!seen.has(item)) {
      seen.add(item);
      result.push(item);
    }
  }
  return result;
}

export async function loadAllowlist(filepath = "allowlist.json"): Promise<Allowlist> {
  try {
    const raw = await fs.readFile(path.resolve(filepath), "utf8");
    const data = JSON.parse(raw) as { domains?: unknown; ips?: unknown };
    if (!data || typeof data !== "object") {
      return { domains: new Set(), ips: new Set() };
    }
    const rawDomains = Array.isArray(data.domains) ? data.domains : [];
    const rawIps = Array.isArray(data.ips) ? data.ips : [];

    const domains = new Set(
      rawDomains
        .filter((d): d is string => typeof d === "string" && d.trim().length > 0)
        .map((d) => d.trim().toLowerCase().replace(/^\.+/, ""))
    );
    const ips = new Set(
      rawIps
        .filter((ip): ip is string => typeof ip === "string" && ip.trim().length > 0)
        .map((ip) => ip.trim())
    );
    return { domains, ips };
  } catch {
    return { domains: new Set(), ips: new Set() };
  }
}

export function refangText(text: string): string {
  if (!text) return "";
  let normalized = text;
  normalized = normalized.replace(/\bhxxps(?=\s*(?:\[:\]|:)\/\/)/gi, "https");
  normalized = normalized.replace(/\bhxxp(?=\s*(?:\[:\]|:)\/\/)/gi, "http");
  normalized = normalized.replace(/hxxps:\/\//gi, "https://");
  normalized = normalized.replace(/hxxp:\/\//gi, "http://");
  normalized = normalized.replace(/\[:\]\/\//g, "://");
  normalized = normalized.replace(/\[:\]/g, ":");
  normalized = normalized
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/\{\.\}/g, ".");
  normalized = normalized
    .replace(/\[@\]/g, "@")
    .replace(/\(@\)/g, "@")
    .replace(/\{@\}/g, "@");
  return normalized;
}

export function defangIoc(ioc: string): string {
  if (!ioc) return "";
  let clean = refangText(ioc.trim());
  clean = clean.replace(/^https:\/\//i, "hxxps://");
  clean = clean.replace(/^http:\/\//i, "hxxp://");
  clean = clean.replace(/@/g, "[@]").replace(/\./g, "[.]");
  return clean;
}

function parseValidIpv4Octets(candidate: string): [number, number, number, number] | null {
  const parts = candidate.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    octets.push(num);
  }
  return [octets[0], octets[1], octets[2], octets[3]];
}

function isPrivateOrInternalIp(octets: [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
  return false;
}

function isAllowlistedDomain(domain: string, allowlistedDomains: Set<string>): boolean {
  if (allowlistedDomains.size === 0) return false;
  const lowered = domain.toLowerCase();
  for (const allowed of allowlistedDomains) {
    if (lowered === allowed || lowered.endsWith(`.${allowed}`)) {
      return true;
    }
  }
  return false;
}

function stripUrlTrailingPunctuation(url: string): string {
  return url.replace(/[.,;:!?"']+$/g, "");
}

export function extractIocs(rawText: string, allowlist: Allowlist): ExtractedIocs {
  if (!rawText) {
    return {
      public_ips: [],
      private_ips: [],
      domains: [],
      urls: [],
      hashes: [],
    };
  }

  const normalized = refangText(rawText);

  const ipv4Re = /(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])/g;
  const publicIps: string[] = [];
  const privateIps: string[] = [];

  for (const match of normalized.matchAll(ipv4Re)) {
    const candidate = match[1];
    const octets = parseValidIpv4Octets(candidate);
    if (!octets) continue;
    const ipStr = octets.join(".");
    if (allowlist.ips.has(ipStr)) continue;
    if (isPrivateOrInternalIp(octets)) {
      privateIps.push(ipStr);
    } else {
      publicIps.push(ipStr);
    }
  }

  const urlRe = /https?:\/\/[^\s<>"'`\])]+/gi;
  const urls: string[] = [];
  for (const match of normalized.matchAll(urlRe)) {
    const cleanUrl = stripUrlTrailingPunctuation(match[0]);
    if (!cleanUrl) continue;
    let host = "";
    try {
      host = new URL(cleanUrl).hostname.toLowerCase();
    } catch {
      host = "";
    }
    if (host && (allowlist.ips.has(host) || isAllowlistedDomain(host, allowlist.domains))) {
      continue;
    }
    urls.push(cleanUrl);
  }

  const domainRe =
    /(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9_.-])/g;
  const domains: string[] = [];
  for (const match of normalized.matchAll(domainRe)) {
    const candidate = match[1].toLowerCase();
    if (parseValidIpv4Octets(candidate)) continue;
    const parts = candidate.split(".");
    const tld = parts[parts.length - 1];
    if (EXCLUDED_FILE_EXTENSIONS.has(tld)) continue;
    if (isAllowlistedDomain(candidate, allowlist.domains)) continue;
    domains.push(candidate);
  }

  const hashRe = /(?<![A-Fa-f0-9])([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])/g;
  const hashes: string[] = [];
  for (const match of normalized.matchAll(hashRe)) {
    const h = match[1].toLowerCase();
    if (new Set(h).size <= 1) continue;
    hashes.push(h);
  }

  return {
    public_ips: dedupePreserveOrder(publicIps),
    private_ips: dedupePreserveOrder(privateIps),
    domains: dedupePreserveOrder(domains),
    urls: dedupePreserveOrder(urls),
    hashes: dedupePreserveOrder(hashes),
  };
}

function replaceAndCount(
  input: string,
  regex: RegExp,
  replacer: string | ((...args: string[]) => string)
): { output: string; count: number } {
  let count = 0;
  const output = input.replace(regex, (...args) => {
    count += 1;
    if (typeof replacer === "function") {
      return replacer(...(args as string[]));
    }
    return replacer.replace(/\$(\d+)/g, (_, idxStr: string) => {
      const idx = Number(idxStr);
      return typeof args[idx] === "string" ? args[idx] : "";
    });
  });
  return { output, count };
}

export function sanitizeForAi(
  text: string,
  redactEmails = true
): { sanitizedText: string; redactionCounts: Record<string, number> } {
  const counts: Record<string, number> = {
    private_keys: 0,
    jwts: 0,
    bearer_tokens: 0,
    secrets_and_passwords: 0,
    url_secret_params: 0,
    emails: 0,
  };

  if (!text) {
    return { sanitizedText: "", redactionCounts: counts };
  }

  let sanitized = text;

  // 1. PEM private keys
  {
    const res = replaceAndCount(
      sanitized,
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi,
      "[REDACTED_PRIVATE_KEY]"
    );
    sanitized = res.output;
    counts.private_keys += res.count;
  }

  // 2. Bearer tokens
  {
    const res = replaceAndCount(
      sanitized,
      /\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*/gi,
      "$1 [REDACTED_TOKEN]"
    );
    sanitized = res.output;
    counts.bearer_tokens += res.count;
  }

  // 3. Standalone JWTs
  {
    const res = replaceAndCount(
      sanitized,
      /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
      "[REDACTED_JWT]"
    );
    sanitized = res.output;
    counts.jwts += res.count;
  }

  // 4. Known cloud / SaaS token formats
  const knownTokens: Array<[RegExp, string]> = [
    [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]"],
    [/\bAIza[0-9A-Za-z\-_]{35}\b/g, "[REDACTED_API_KEY]"],
    [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "[REDACTED_GITHUB_TOKEN]"],
    [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED_SLACK_TOKEN]"],
  ];
  for (const [pattern, replacement] of knownTokens) {
    const res = replaceAndCount(sanitized, pattern, replacement);
    sanitized = res.output;
    counts.secrets_and_passwords += res.count;
  }

  // 5. Sensitive URL query parameters
  {
    const res = replaceAndCount(
      sanitized,
      /([?&](?:token|key|api_key|apikey|access_token|auth|secret|password|pwd|sig|signature|session)=)([^&\s"'<>]+)/gi,
      "$1[REDACTED_PARAM]"
    );
    sanitized = res.output;
    counts.url_secret_params += res.count;
  }

  // 6. Key-value passwords, secrets, and API keys
  {
    let kvCount = 0;
    sanitized = sanitized.replace(
      /\b(password|passwd|pwd|secret|client_secret|api_key|apikey|access_token|auth_token|refresh_token|id_token|session_id|sessionid|private_key|authorization|x-api-key)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;"']+)/gi,
      (full, keyName: string, sep: string, value: string) => {
        if (value.includes("[REDACTED")) {
          return full;
        }
        kvCount += 1;
        return `${keyName}${sep}[REDACTED_SECRET]`;
      }
    );
    counts.secrets_and_passwords += kvCount;
  }

  // 7. Optional email redaction (enabled by default)
  if (redactEmails) {
    const res = replaceAndCount(
      sanitized,
      /\b[A-Za-z0-9._%+-]+(?:@|\[@\]|\(@\))[A-Za-z0-9.-]+(?:\.|\[\.\]|\(\.\))[A-Za-z]{2,24}\b/g,
      "[REDACTED_EMAIL]"
    );
    sanitized = res.output;
    counts.emails += res.count;
  }

  return { sanitizedText: sanitized, redactionCounts: counts };
}

export function defangFullText(text: string): string {
  if (!text) return "";
  let working = refangText(text);
  const allIocs = extractIocs(working, { domains: new Set(), ips: new Set() });

  // 1. Defang full URLs longest-first
  for (const url of [...allIocs.urls].sort((a, b) => b.length - a.length)) {
    working = working.split(url).join(defangIoc(url));
  }

  // 2. Defang remaining email '@' signs if email redaction was disabled
  working = working.replace(
    /([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})/g,
    (_, user: string, host: string) => `${user}[@]${host.replace(/\./g, "[.]")}`
  );

  // 3. Defang standalone domains longest-first
  for (const domain of [...allIocs.domains].sort((a, b) => b.length - a.length)) {
    const pattern = new RegExp(
      `(?<![A-Za-z0-9_.\\[])(${escapeRegex(domain)})(?![A-Za-z0-9_.\\]])`,
      "gi"
    );
    working = working.replace(pattern, (matched) => defangIoc(matched));
  }

  // 4. Defang all IPv4 addresses (public and private) longest-first
  const allIps = Array.from(new Set([...allIocs.public_ips, ...allIocs.private_ips])).sort(
    (a, b) => b.length - a.length
  );
  for (const ip of allIps) {
    const pattern = new RegExp(`(?<![\\d.\\[])(${escapeRegex(ip)})(?![\\d.\\]])`, "g");
    working = working.replace(pattern, defangIoc(ip));
  }

  // 5. Defang any remaining bare schemes
  working = working.replace(/https:\/\//gi, "hxxps://");
  working = working.replace(/http:\/\//gi, "hxxp://");
  return working;
}

export async function runDeterministicPipeline(
  rawText: string,
  redactEmails: boolean,
  allowlistPath = "allowlist.json"
): Promise<DeterministicPipelineOutput> {
  const allowlist = await loadAllowlist(allowlistPath);
  const raw_iocs = extractIocs(rawText, allowlist);
  const defanged_iocs: ExtractedIocs = {
    public_ips: raw_iocs.public_ips.map(defangIoc),
    private_ips: raw_iocs.private_ips.map(defangIoc),
    domains: raw_iocs.domains.map(defangIoc),
    urls: raw_iocs.urls.map(defangIoc),
    hashes: raw_iocs.hashes.map(defangIoc),
  };
  const { sanitizedText, redactionCounts } = sanitizeForAi(rawText, redactEmails);
  const sanitized_defanged_text = defangFullText(sanitizedText);

  return {
    raw_iocs,
    defanged_iocs,
    sanitized_defanged_text,
    redaction_counts: redactionCounts,
    allowlist_counts: {
      domains: allowlist.domains.size,
      ips: allowlist.ips.size,
    },
  };
}
