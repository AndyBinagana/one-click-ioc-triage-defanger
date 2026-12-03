import "dotenv/config";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { GoogleGenAI } from "@google/genai";
import express from "express";
import type { Request, Response } from "express";
import { createServer as createViteServer } from "vite";
import { runDeterministicPipeline } from "./src/lib/deterministicTriage.ts";
import type { ExtractedIocs } from "./src/lib/deterministicTriage.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const VT_BASE_URL = "https://www.virustotal.com/api/v3";
const ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check";
const GEMINI_MODEL = "gemini-3.8-flash";

const SYSTEM_INSTRUCTION = `You are a senior SOC analyst mentoring a junior L1/L2 analyst.
You will be given:
1. Sanitized and defanged log/alert text.
2. Deterministically extracted and defanged IOCs.
3. Real Threat Intelligence API lookup results (VirusTotal v3 and AbuseIPDB v2).

STRICT RULES (NON-NEGOTIABLE):
- Keep ALL IOCs defanged (use hxxp://, hxxps://, [.], [@]). NEVER output live clickable URLs, raw IPs, or raw domains.
- Ground severity and findings STRICTLY in the provided log evidence and the provided Threat Intelligence results.
- NEVER invent, assume, or hallucinate malicious detections, malware families, or threat actor attributions when an IOC's result is "Clean", "Not Found", "Internal Only", or "Skipped". State clearly when external Threat Intel was skipped or returned no detections.
- Respect redaction placeholders like [REDACTED_TOKEN], [REDACTED_SECRET], [REDACTED_EMAIL], [REDACTED_JWT]; do not speculate about redacted values.

Output MUST use clean Markdown with exactly these 5 sections:
## 1. Alert Summary
## 2. Estimated Severity
## 3. Key Findings
## 4. Recommended Next Steps
(Provide 3 to 5 concrete, beginner-friendly L1/L2 verification/containment actions.)
## 5. Ready-to-Paste Ticket Note
(Provide a concise, copy-ready incident ticket summary with defanged IOCs.)`;

interface TiRow {
  Type: string;
  "Defanged IOC": string;
  Scope: string;
  VirusTotal: string;
  AbuseIPDB: string;
  Notes: string;
}

interface CacheEntry {
  verdict: string;
  notes: string;
}

const tiSessionCache = new Map<string, CacheEntry>();

function classifyHash(hashValue: string): string {
  const len = hashValue.trim().length;
  if (len === 32) return "MD5";
  if (len === 40) return "SHA-1";
  if (len === 64) return "SHA-256";
  return "Hash";
}

function defangIocFallback(ioc: string): string {
  return ioc
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/@/g, "[@]")
    .replace(/\./g, "[.]");
}

function toVtUrlId(url: string): string {
  return Buffer.from(url, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function vtPassiveGet(
  endpoint: string,
  vtApiKey: string
): Promise<{ verdict: string; notes: string; hitRateLimit: boolean }> {
  try {
    const resp = await fetch(`${VT_BASE_URL}/${endpoint}`, {
      method: "GET",
      headers: {
        "x-apikey": vtApiKey,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(5000),
    });

    if (resp.status === 200) {
      const payload = (await resp.json()) as {
        data?: {
          attributes?: {
            last_analysis_stats?: Record<string, number>;
            reputation?: number;
            country?: string;
            as_owner?: string;
          };
        };
      };
      const attrs = payload.data?.attributes ?? {};
      const stats = attrs.last_analysis_stats ?? {};
      const malicious = Number(stats.malicious ?? 0);
      const suspicious = Number(stats.suspicious ?? 0);
      const harmless = Number(stats.harmless ?? 0);
      const undetected = Number(stats.undetected ?? 0);
      const total = malicious + suspicious + harmless + undetected;

      let verdict = "No Detections";
      if (malicious > 0) verdict = `Malicious (${malicious}/${total})`;
      else if (suspicious > 0) verdict = `Suspicious (${suspicious}/${total})`;
      else if (total > 0) verdict = `Clean (0/${total})`;

      const extra: string[] = [];
      if (attrs.reputation !== undefined) extra.push(`rep=${attrs.reputation}`);
      if (attrs.country) extra.push(`country=${attrs.country}`);
      if (attrs.as_owner) extra.push(`asn=${attrs.as_owner}`);
      return { verdict, notes: extra.join(", "), hitRateLimit: false };
    }

    if (resp.status === 404) {
      return {
        verdict: "Not Found",
        notes: "No existing VirusTotal record (passive GET only)",
        hitRateLimit: false,
      };
    }
    if (resp.status === 429) {
      return {
        verdict: "Rate Limited (429)",
        notes: "VirusTotal rate limit reached; remaining lookups skipped",
        hitRateLimit: true,
      };
    }
    if (resp.status === 401 || resp.status === 403) {
      return {
        verdict: "Auth Error",
        notes: `VirusTotal HTTP ${resp.status} (check VT_API_KEY)`,
        hitRateLimit: false,
      };
    }
    return {
      verdict: `HTTP ${resp.status}`,
      notes: "Unexpected VirusTotal response",
      hitRateLimit: false,
    };
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === "TimeoutError";
    return {
      verdict: isTimeout ? "Lookup Error (Timeout)" : "Lookup Error",
      notes: isTimeout ? "VirusTotal request timed out" : "VirusTotal network error",
      hitRateLimit: false,
    };
  }
}

async function abuseIpDbGet(
  ipAddress: string,
  abuseApiKey: string
): Promise<{ score: string; notes: string; hitRateLimit: boolean }> {
  try {
    const url = `${ABUSEIPDB_CHECK_URL}?ipAddress=${encodeURIComponent(ipAddress)}&maxAgeInDays=90`;
    const resp = await fetch(url, {
      method: "GET",
      headers: {
        Key: abuseApiKey,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(5000),
    });

    if (resp.status === 200) {
      const payload = (await resp.json()) as {
        data?: {
          abuseConfidenceScore?: number;
          totalReports?: number;
          countryCode?: string;
          isp?: string;
        };
      };
      const data = payload.data ?? {};
      const score = Number(data.abuseConfidenceScore ?? 0);
      const reports = Number(data.totalReports ?? 0);
      const country = data.countryCode || "Unknown";
      const isp = data.isp ? `, ${data.isp}` : "";
      return {
        score: `${score}%`,
        notes: `${reports} reports, ${country}${isp}`,
        hitRateLimit: false,
      };
    }
    if (resp.status === 429) {
      return {
        score: "Rate Limited (429)",
        notes: "AbuseIPDB rate limit reached",
        hitRateLimit: true,
      };
    }
    if (resp.status === 401 || resp.status === 403) {
      return {
        score: "Auth Error",
        notes: `AbuseIPDB HTTP ${resp.status}`,
        hitRateLimit: false,
      };
    }
    return {
      score: `HTTP ${resp.status}`,
      notes: "Unexpected AbuseIPDB response",
      hitRateLimit: false,
    };
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === "TimeoutError";
    return {
      score: isTimeout ? "Timeout" : "Error",
      notes: isTimeout ? "AbuseIPDB request timed out" : "AbuseIPDB network error",
      hitRateLimit: false,
    };
  }
}

async function enrichIocsServer(
  rawIocs: ExtractedIocs,
  defangedIocs: ExtractedIocs,
  options: {
    offlineMode: boolean;
    enableVtUrls: boolean;
    maxVtLookups: number;
  }
): Promise<{
  results: TiRow[];
  stats: { vt_requests_made: number; vt_cache_hits: number; abuse_requests_made: number };
}> {
  const vtApiKey = (process.env.VT_API_KEY || "").trim();
  const abuseApiKey = (process.env.ABUSEIPDB_API_KEY || "").trim();

  const vtOutcomes = new Map<string, { verdict: string; notes: string }>();
  const abuseOutcomes = new Map<string, { score: string; notes: string }>();
  const vtJobs: Array<{ cacheKey: string; endpoint: string }> = [];
  const abuseJobs: Array<{ cacheKey: string; ipValue: string }> = [];

  let vtPlanned = 0;
  let vtCacheHits = 0;

  const planVt = (iocType: string, value: string, endpoint: string): string => {
    const cacheKey = `vt:${iocType}:${value}`;
    if (options.offlineMode) {
      vtOutcomes.set(cacheKey, {
        verdict: "Skipped (Offline Mode)",
        notes: "External lookups disabled",
      });
      return cacheKey;
    }
    if (iocType === "URL" && !options.enableVtUrls) {
      vtOutcomes.set(cacheKey, {
        verdict: "Skipped (URL Opt-In Off)",
        notes: "Enable VT URL lookups in sidebar to check",
      });
      return cacheKey;
    }
    if (!vtApiKey) {
      vtOutcomes.set(cacheKey, {
        verdict: "Skipped (No VT_API_KEY)",
        notes: "Configure VT_API_KEY in .env",
      });
      return cacheKey;
    }

    const cached = tiSessionCache.get(cacheKey);
    if (cached) {
      vtCacheHits += 1;
      vtOutcomes.set(cacheKey, {
        verdict: cached.verdict,
        notes: cached.notes ? `${cached.notes} (cached)` : "(cached)",
      });
      return cacheKey;
    }

    if (vtPlanned >= options.maxVtLookups) {
      vtOutcomes.set(cacheKey, {
        verdict: `Skipped (Cap ${options.maxVtLookups} Reached)`,
        notes: "Protected free-tier VT rate limit",
      });
      return cacheKey;
    }

    vtPlanned += 1;
    vtJobs.push({ cacheKey, endpoint });
    return cacheKey;
  };

  const planAbuse = (ipValue: string): string => {
    const cacheKey = `abuseipdb:ip:${ipValue}`;
    if (options.offlineMode) {
      abuseOutcomes.set(cacheKey, { score: "Skipped (Offline Mode)", notes: "" });
      return cacheKey;
    }
    if (!abuseApiKey) {
      abuseOutcomes.set(cacheKey, { score: "Skipped (No ABUSEIPDB_API_KEY)", notes: "" });
      return cacheKey;
    }

    const cached = tiSessionCache.get(cacheKey);
    if (cached) {
      abuseOutcomes.set(cacheKey, {
        score: cached.verdict,
        notes: cached.notes ? `${cached.notes} (cached)` : "(cached)",
      });
      return cacheKey;
    }

    abuseJobs.push({ cacheKey, ipValue });
    return cacheKey;
  };

  // Plan lookups upfront in strict priority order: hashes -> public_ips -> domains -> urls
  const hashPlans = rawIocs.hashes.map((h, i) => ({
    h,
    defanged: defangedIocs.hashes[i] || defangIocFallback(h),
    vtKey: planVt("Hash", h, `files/${h}`),
  }));

  const ipPlans = rawIocs.public_ips.map((ip, i) => ({
    ip,
    defanged: defangedIocs.public_ips[i] || defangIocFallback(ip),
    vtKey: planVt("IP", ip, `ip_addresses/${ip}`),
    abuseKey: planAbuse(ip),
  }));

  const domainPlans = rawIocs.domains.map((domain, i) => ({
    domain,
    defanged: defangedIocs.domains[i] || defangIocFallback(domain),
    vtKey: planVt("Domain", domain, `domains/${domain}`),
  }));

  const urlPlans = rawIocs.urls.map((url, i) => ({
    url,
    defanged: defangedIocs.urls[i] || defangIocFallback(url),
    vtKey: planVt("URL", url, `urls/${toVtUrlId(url)}`),
  }));

  // Execute all uncached VirusTotal + AbuseIPDB requests concurrently
  let vtRequestsMade = 0;
  let abuseRequestsMade = 0;

  await Promise.all([
    ...vtJobs.map(async ({ cacheKey, endpoint }) => {
      const res = await vtPassiveGet(endpoint, vtApiKey);
      vtRequestsMade += 1;
      vtOutcomes.set(cacheKey, { verdict: res.verdict, notes: res.notes });
      if (!res.hitRateLimit) {
        tiSessionCache.set(cacheKey, { verdict: res.verdict, notes: res.notes });
      }
    }),
    ...abuseJobs.map(async ({ cacheKey, ipValue }) => {
      const res = await abuseIpDbGet(ipValue, abuseApiKey);
      abuseRequestsMade += 1;
      abuseOutcomes.set(cacheKey, { score: res.score, notes: res.notes });
      if (!res.hitRateLimit) {
        tiSessionCache.set(cacheKey, { verdict: res.score, notes: res.notes });
      }
    }),
  ]);

  const results: TiRow[] = [];

  for (const item of hashPlans) {
    const vt = vtOutcomes.get(item.vtKey)!;
    results.push({
      Type: classifyHash(item.h),
      "Defanged IOC": item.defanged,
      Scope: "Public",
      VirusTotal: vt.verdict,
      AbuseIPDB: "N/A",
      Notes: vt.notes,
    });
  }

  for (const item of ipPlans) {
    const vt = vtOutcomes.get(item.vtKey)!;
    const abuse = abuseOutcomes.get(item.abuseKey)!;
    const combinedNotes = [vt.notes, abuse.notes].filter(Boolean).join(" | ");
    results.push({
      Type: "IPv4 (Public)",
      "Defanged IOC": item.defanged,
      Scope: "Public",
      VirusTotal: vt.verdict,
      AbuseIPDB: abuse.score,
      Notes: combinedNotes,
    });
  }

  for (const item of domainPlans) {
    const vt = vtOutcomes.get(item.vtKey)!;
    results.push({
      Type: "Domain",
      "Defanged IOC": item.defanged,
      Scope: "Public",
      VirusTotal: vt.verdict,
      AbuseIPDB: "N/A",
      Notes: vt.notes,
    });
  }

  for (const item of urlPlans) {
    const vt = vtOutcomes.get(item.vtKey)!;
    results.push({
      Type: "URL",
      "Defanged IOC": item.defanged,
      Scope: "Public",
      VirusTotal: vt.verdict,
      AbuseIPDB: "N/A",
      Notes: vt.notes,
    });
  }

  // Private / Internal IPs (never sent externally)
  for (let i = 0; i < rawIocs.private_ips.length; i += 1) {
    const privIp = rawIocs.private_ips[i];
    const defanged = defangedIocs.private_ips[i] || defangIocFallback(privIp);
    results.push({
      Type: "IPv4 (Private)",
      "Defanged IOC": defanged,
      Scope: "Internal Only",
      VirusTotal: "Internal Only",
      AbuseIPDB: "Internal Only",
      Notes: "Private/RFC1918/reserved IP excluded from external APIs",
    });
  }

  return {
    results,
    stats: {
      vt_requests_made: vtRequestsMade,
      vt_cache_hits: vtCacheHits,
      abuse_requests_made: abuseRequestsMade,
    },
  };
}

function buildGeminiPrompt(
  sanitizedDefangedLog: string,
  defangedIocs: ExtractedIocs,
  tiResults: TiRow[]
): string {
  return [
    "Analyze the following sanitized alert data and Threat Intelligence results.",
    "",
    "### Extracted Defanged IOCs",
    "```json",
    JSON.stringify(defangedIocs, null, 2),
    "```",
    "",
    "### Real Threat Intelligence Results",
    "```json",
    JSON.stringify(tiResults, null, 2),
    "```",
    "",
    "### Sanitized & Defanged Alert/Log Text",
    "```text",
    sanitizedDefangedLog.slice(0, 15000),
    "```",
  ].join("\n");
}

async function runGeminiTriageServer(
  sanitizedDefangedLog: string,
  defangedIocs: ExtractedIocs,
  tiResults: TiRow[]
): Promise<string> {
  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  if (!apiKey) {
    return (
      "### AI Triage Unavailable\n\n" +
      "`GEMINI_API_KEY` is not configured in the environment. " +
      "Deterministic IOC extraction, defanging, and Threat Intel enrichment still completed above."
    );
  }

  const prompt = buildGeminiPrompt(sanitizedDefangedLog, defangedIocs, tiResults);

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    });
    const response = await ai.models.generateContent({
      model: GEMINI_MODEL,
      contents: prompt,
      config: {
        systemInstruction: SYSTEM_INSTRUCTION,
        temperature: 0.2,
      },
    });
    const text = (response.text ?? "").trim();
    if (!text) {
      return "### AI Triage Notice\n\nGemini returned an empty response. Review the Threat Intel results above.";
    }
    return text;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return (
      "### AI Triage Error\n\n" +
      `Unable to generate Gemini triage report (${msg}). ` +
      "Verify `GEMINI_API_KEY` or enable Offline / Local-Only Mode."
    );
  }
}

async function streamGeminiTriageServer(
  sanitizedDefangedLog: string,
  defangedIocs: ExtractedIocs,
  tiResults: TiRow[],
  onChunk: (text: string) => void
): Promise<string> {
  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  if (!apiKey) {
    const msg =
      "### AI Triage Unavailable\n\n" +
      "`GEMINI_API_KEY` is not configured in the environment. " +
      "Deterministic IOC extraction, defanging, and Threat Intel enrichment still completed above.";
    onChunk(msg);
    return msg;
  }

  const prompt = buildGeminiPrompt(sanitizedDefangedLog, defangedIocs, tiResults);

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    });
    const stream = await ai.models.generateContentStream({
      model: GEMINI_MODEL,
      contents: prompt,
      config: {
        systemInstruction: SYSTEM_INSTRUCTION,
        temperature: 0.2,
      },
    });
    let fullText = "";
    for await (const chunk of stream) {
      const piece = chunk.text ?? "";
      if (piece) {
        fullText += piece;
        onChunk(piece);
      }
    }
    const trimmed = fullText.trim();
    if (!trimmed) {
      const fallback =
        "### AI Triage Notice\n\nGemini returned an empty response. Review the Threat Intel results above.";
      onChunk(fallback);
      return fallback;
    }
    return trimmed;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const errText =
      "### AI Triage Error\n\n" +
      `Unable to generate Gemini triage report (${msg}). ` +
      "Verify `GEMINI_API_KEY` or enable Offline / Local-Only Mode.";
    onChunk(errText);
    return errText;
  }
}

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: "2mb" }));

  app.get("/api/config", (_req: Request, res: Response) => {
    res.json({
      geminiConfigured: Boolean((process.env.GEMINI_API_KEY || "").trim()),
      vtConfigured: Boolean((process.env.VT_API_KEY || "").trim()),
      abuseIpDbConfigured: Boolean((process.env.ABUSEIPDB_API_KEY || "").trim()),
    });
  });

  app.post("/api/cache/clear", (_req: Request, res: Response) => {
    tiSessionCache.clear();
    res.json({ cleared: true });
  });

  app.get("/api/project-files", async (_req: Request, res: Response) => {
    const filenames = [
      "app.py",
      "ioc_engine.py",
      "sanitizer.py",
      "threat_intel.py",
      "ai_triage.py",
      "allowlist.json",
      "requirements.txt",
      ".env.example",
    ];
    try {
      const files = await Promise.all(
        filenames.map(async (name) => {
          const content = await fs.readFile(path.join(__dirname, name), "utf8");
          return { name, content };
        })
      );
      res.json({ files });
    } catch (err) {
      res.status(500).json({ error: String(err) });
    }
  });

  app.post("/api/triage/stream", async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      logText?: unknown;
      offlineMode?: unknown;
      redactEmails?: unknown;
      enableVtUrls?: unknown;
      maxVtLookups?: unknown;
    };

    const logText = typeof body.logText === "string" ? body.logText.trim() : "";
    if (!logText) {
      res.status(400).json({ error: "Please supply real log, alert, or email text." });
      return;
    }

    const offlineMode = Boolean(body.offlineMode);
    const redactEmails = body.redactEmails !== false;
    const enableVtUrls = Boolean(body.enableVtUrls);
    const parsedCap = Number(body.maxVtLookups);
    const maxVtLookups = Number.isFinite(parsedCap)
      ? Math.min(Math.max(Math.trunc(parsedCap), 1), 20)
      : 4;

    res.setHeader("Content-Type", "application/x-ndjson; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");

    let clientDisconnected = false;
    res.on("close", () => {
      clientDisconnected = true;
    });

    const writeEvent = (payload: Record<string, unknown>) => {
      if (!clientDisconnected && !res.writableEnded && !res.destroyed) {
        res.write(`${JSON.stringify(payload)}\n`);
      }
    };

    try {
      const timestampUtc = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
      const pipeline = await runDeterministicPipeline(
        logText,
        redactEmails,
        path.join(__dirname, "allowlist.json")
      );

      // Stage 1: Immediately emit extracted IOCs + sanitized text (<10ms)
      writeEvent({
        type: "deterministic",
        data: {
          timestampUtc,
          offlineMode,
          defangedIocs: pipeline.defanged_iocs,
          sanitizedDefangedText: pipeline.sanitized_defanged_text,
          redactionCounts: pipeline.redaction_counts,
          allowlistCounts: pipeline.allowlist_counts,
        },
      });

      if (clientDisconnected) return;

      // Stage 2: Parallel VirusTotal + AbuseIPDB enrichment
      const { results: tiResults, stats: tiStats } = await enrichIocsServer(
        pipeline.raw_iocs,
        pipeline.defanged_iocs,
        {
          offlineMode,
          enableVtUrls,
          maxVtLookups,
        }
      );

      writeEvent({
        type: "ti",
        data: {
          tiResults,
          tiStats,
        },
      });

      if (clientDisconnected) return;

      // Stage 3: Stream Gemini AI report chunks live
      let aiReport: string;
      if (offlineMode) {
        aiReport =
          "### Offline / Local-Only Mode Active\n\n" +
          "Gemini AI analysis was skipped because **Offline / Local-Only Mode** is enabled. " +
          "No alert text or IOCs were transmitted externally.";
        writeEvent({ type: "ai_chunk", text: aiReport });
      } else {
        aiReport = await streamGeminiTriageServer(
          pipeline.sanitized_defanged_text,
          pipeline.defanged_iocs,
          tiResults,
          (chunkText) => writeEvent({ type: "ai_chunk", text: chunkText })
        );
      }

      writeEvent({ type: "done", aiReport });
      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    } catch (err) {
      writeEvent({
        type: "error",
        error: err instanceof Error ? err.message : "Failed to run triage pipeline.",
      });
      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    }
  });

  app.post("/api/triage", async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      logText?: unknown;
      offlineMode?: unknown;
      redactEmails?: unknown;
      enableVtUrls?: unknown;
      maxVtLookups?: unknown;
    };

    const logText = typeof body.logText === "string" ? body.logText.trim() : "";
    if (!logText) {
      res.status(400).json({ error: "Please supply real log, alert, or email text." });
      return;
    }

    const offlineMode = Boolean(body.offlineMode);
    const redactEmails = body.redactEmails !== false;
    const enableVtUrls = Boolean(body.enableVtUrls);
    const parsedCap = Number(body.maxVtLookups);
    const maxVtLookups = Number.isFinite(parsedCap)
      ? Math.min(Math.max(Math.trunc(parsedCap), 1), 20)
      : 4;

    try {
      const pipeline = await runDeterministicPipeline(
        logText,
        redactEmails,
        path.join(__dirname, "allowlist.json")
      );
      const { results: tiResults, stats: tiStats } = await enrichIocsServer(
        pipeline.raw_iocs,
        pipeline.defanged_iocs,
        {
          offlineMode,
          enableVtUrls,
          maxVtLookups,
        }
      );

      let aiReport: string;
      if (offlineMode) {
        aiReport =
          "### Offline / Local-Only Mode Active\n\n" +
          "Gemini AI analysis was skipped because **Offline / Local-Only Mode** is enabled. " +
          "No alert text or IOCs were transmitted externally.";
      } else {
        aiReport = await runGeminiTriageServer(
          pipeline.sanitized_defanged_text,
          pipeline.defanged_iocs,
          tiResults
        );
      }

      res.json({
        timestampUtc: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
        offlineMode,
        defangedIocs: pipeline.defanged_iocs,
        sanitizedDefangedText: pipeline.sanitized_defanged_text,
        redactionCounts: pipeline.redaction_counts,
        allowlistCounts: pipeline.allowlist_counts,
        tiResults,
        tiStats,
        aiReport,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to run triage pipeline.",
      });
    }
  });

  if (process.env.NODE_ENV === "production") {
    const distDir = path.join(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  } else {
    const disableHmr = process.env.DISABLE_HMR === "true";
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ...(disableHmr ? { ws: false } : {}),
      },
      appType: "spa",
      plugins: disableHmr
        ? [
            {
              name: "disable-hmr-client-websocket",
              enforce: "post",
              transform(code, id) {
                const normalizedId = id.split("?")[0].replace(/\\/g, "/");
                if (normalizedId.endsWith("/vite/dist/client/client.mjs")) {
                  return {
                    code: code.replace(
                      "transport.connect(createHMRHandler(handleMessage));",
                      "/* HMR WebSocket disabled when DISABLE_HMR=true */"
                    ),
                    map: null,
                  };
                }
                return null;
              },
            },
          ]
        : [],
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Server startup failure:", err);
  process.exit(1);
});
