import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FileCode2,
  FileText,
  History,
  Lock,
  Search,
  Shield,
  Trash2,
  Upload,
  X,
} from 'lucide-react';

interface ExtractedIocs {
  public_ips: string[];
  private_ips: string[];
  domains: string[];
  urls: string[];
  hashes: string[];
}

interface TiRow {
  Type: string;
  'Defanged IOC': string;
  Scope: string;
  VirusTotal: string;
  AbuseIPDB: string;
  Notes: string;
}

interface TriageResult {
  timestampUtc: string;
  offlineMode: boolean;
  defangedIocs: ExtractedIocs;
  sanitizedDefangedText: string;
  redactionCounts: Record<string, number>;
  allowlistCounts: { domains: number; ips: number };
  tiResults: TiRow[];
  tiStats: {
    vt_requests_made: number;
    vt_cache_hits: number;
    abuse_requests_made: number;
  };
  aiReport: string;
}

interface ConfigStatus {
  geminiConfigured: boolean;
  vtConfigured: boolean;
  abuseIpDbConfigured: boolean;
}

interface ProjectFile {
  name: string;
  content: string;
}

interface HistoryEntry {
  id: string;
  label: string;
  snippet: string;
  sourceLabel: string;
  totalIocs: number;
  maliciousCount: number;
  rawLogText: string;
  result: TriageResult;
}

function formatDefangedIocBlock(iocs: ExtractedIocs): string {
  const sections: Array<[string, string[]]> = [
    ['Public IPs', iocs.public_ips],
    ['Private / Internal IPs (Internal Only)', iocs.private_ips],
    ['Domains', iocs.domains],
    ['URLs', iocs.urls],
    ['File Hashes (MD5 / SHA-1 / SHA-256)', iocs.hashes],
  ];
  const lines: string[] = [];
  for (const [title, items] of sections) {
    if (items.length > 0) {
      lines.push(`[${title}]`);
      lines.push(...items);
      lines.push('');
    }
  }
  return lines.join('\n').trim() || 'No IOCs detected in the provided input.';
}

function buildMarkdownTable(tiResults: TiRow[]): string {
  if (tiResults.length === 0) {
    return '_No IOCs available for enrichment._';
  }
  const headers: Array<keyof TiRow> = [
    'Type',
    'Defanged IOC',
    'Scope',
    'VirusTotal',
    'AbuseIPDB',
    'Notes',
  ];
  const lines = [
    '| ' + headers.join(' | ') + ' |',
    '| ' + headers.map(() => '---').join(' | ') + ' |',
  ];
  for (const row of tiResults) {
    const cells = headers.map((col) =>
      String(row[col] ?? '')
        .replace(/\|/g, '\\|')
        .replace(/\n/g, ' ')
    );
    lines.push('| ' + cells.join(' | ') + ' |');
  }
  return lines.join('\n');
}

function buildMarkdownExport(result: TriageResult): string {
  const { defangedIocs } = result;
  const totalIocs =
    defangedIocs.public_ips.length +
    defangedIocs.private_ips.length +
    defangedIocs.domains.length +
    defangedIocs.urls.length +
    defangedIocs.hashes.length;

  return [
    '# One-Click IOC Triage & Defanger Report',
    '',
    `- **Generated (UTC):** ${result.timestampUtc}`,
    `- **Execution Mode:** ${result.offlineMode ? 'Offline / Local-Only Mode' : 'Live Enrichment Mode'}`,
    `- **Total Unique IOCs:** ${totalIocs}`,
    '',
    '## Metrics Summary',
    `- Public IPs: ${defangedIocs.public_ips.length}`,
    `- Private / Internal IPs: ${defangedIocs.private_ips.length}`,
    `- Domains: ${defangedIocs.domains.length}`,
    `- URLs: ${defangedIocs.urls.length}`,
    `- Hashes: ${defangedIocs.hashes.length}`,
    '',
    '## Defanged IOCs',
    '```text',
    formatDefangedIocBlock(defangedIocs),
    '```',
    '',
    '## Threat Intelligence Enrichment',
    buildMarkdownTable(result.tiResults),
    '',
    '## AI Triage Report',
    result.aiReport,
    '',
  ].join('\n');
}

function renderFormattedReport(markdown: string): React.ReactNode {
  const lines = markdown.split('\n');
  const elements: React.ReactNode[] = [];
  let inCodeBlock = false;
  let codeLines: string[] = [];

  const flushCode = (keyIndex: number) => {
    if (codeLines.length > 0) {
      elements.push(
        <pre
          key={`code-${keyIndex}`}
          className="my-3 overflow-x-auto rounded-lg border border-slate-200 bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100"
        >
          <code>{codeLines.join('\n')}</code>
        </pre>
      );
      codeLines = [];
    }
  };

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (trimmed.startsWith('```')) {
      if (inCodeBlock) {
        flushCode(idx);
        inCodeBlock = false;
      } else {
        inCodeBlock = true;
      }
      return;
    }

    if (inCodeBlock) {
      codeLines.push(line);
      return;
    }

    if (trimmed.startsWith('## ')) {
      elements.push(
        <h3
          key={`h2-${idx}`}
          className="mt-5 mb-2 border-b border-slate-200 pb-1.5 text-base font-semibold text-slate-900 first:mt-0"
        >
          {trimmed.slice(3)}
        </h3>
      );
    } else if (trimmed.startsWith('### ')) {
      elements.push(
        <h4 key={`h3-${idx}`} className="mt-4 mb-1.5 text-sm font-semibold text-slate-900">
          {trimmed.slice(4)}
        </h4>
      );
    } else if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
      elements.push(
        <li key={`li-${idx}`} className="ml-5 list-disc text-sm leading-relaxed text-slate-700">
          {renderInlineFormatting(trimmed.slice(2))}
        </li>
      );
    } else if (/^\d+\.\s+/.test(trimmed)) {
      elements.push(
        <li key={`ol-${idx}`} className="ml-5 list-decimal text-sm leading-relaxed text-slate-700">
          {renderInlineFormatting(trimmed.replace(/^\d+\.\s+/, ''))}
        </li>
      );
    } else if (trimmed === '') {
      elements.push(<div key={`sp-${idx}`} className="h-2" />);
    } else {
      elements.push(
        <p key={`p-${idx}`} className="text-sm leading-relaxed text-slate-700">
          {renderInlineFormatting(trimmed)}
        </p>
      );
    }
  });

  if (inCodeBlock) {
    flushCode(lines.length);
  }
  return elements;
}

function renderInlineFormatting(text: string): React.ReactNode {
  const parts = text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
      return (
        <code
          key={idx}
          className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-800"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-slate-900">
          {part.slice(2, -2)}
        </strong>
      );
    }
    return part;
  });
}

function verdictTextStyle(verdict: string): string {
  const lower = verdict.toLowerCase();
  if (lower.startsWith('malicious')) return 'font-semibold text-red-700';
  if (lower.startsWith('suspicious') || lower.includes('rate limited')) {
    return 'font-medium text-amber-700';
  }
  if (lower.startsWith('clean')) return 'font-medium text-emerald-700';
  return 'text-slate-600';
}

async function copyTextSafely(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Clipboard API is often blocked inside sandboxed/cross-origin iframes; fall back below.
    }
  }

  if (typeof document === 'undefined') return false;
  let textarea: HTMLTextAreaElement | null = null;
  try {
    textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.top = '-9999px';
    textarea.style.left = '-9999px';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    if (textarea && textarea.parentNode) {
      textarea.parentNode.removeChild(textarea);
    }
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'workbench' | 'files'>('workbench');
  const [logText, setLogText] = useState('');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);

  const [offlineMode, setOfflineMode] = useState(false);
  const [redactEmails, setRedactEmails] = useState(true);
  const [enableVtUrls, setEnableVtUrls] = useState(false);
  const [maxVtLookups, setMaxVtLookups] = useState(4);

  const [isLoading, setIsLoading] = useState(false);
  const [tiLoading, setTiLoading] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<TriageResult | null>(null);
  const [configStatus, setConfigStatus] = useState<ConfigStatus | null>(null);

  const [tiFilter, setTiFilter] = useState('');
  const [scopeFilter, setScopeFilter] = useState<'all' | 'Public' | 'Internal Only'>('all');
  const [showSanitizedPreview, setShowSanitizedPreview] = useState(false);
  const [copiedIocs, setCopiedIocs] = useState(false);
  const [cacheMessage, setCacheMessage] = useState<string | null>(null);

  const [projectFiles, setProjectFiles] = useState<ProjectFile[]>([]);
  const [selectedFile, setSelectedFile] = useState<string>('app.py');
  const [copiedFile, setCopiedFile] = useState(false);

  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [activeHistoryId, setActiveHistoryId] = useState<string | null>(null);
  const [isHistoryDrawerOpen, setIsHistoryDrawerOpen] = useState(false);

  useEffect(() => {
    let cancelled = false;

    fetch('/api/config')
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((data: ConfigStatus) => {
        if (!cancelled) setConfigStatus(data);
      })
      .catch(() => {});

    fetch('/api/project-files')
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((data: { files?: ProjectFile[] }) => {
        if (!cancelled && Array.isArray(data.files)) {
          setProjectFiles(data.files);
        }
      })
      .catch(() => {});

    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!isHistoryDrawerOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsHistoryDrawerOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isHistoryDrawerOpen]);

  const handleFileUpload = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const input = event.target;
    const file = input.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setLogText(text);
      setUploadedFileName(file.name);
      setErrorMessage(null);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to read the uploaded file.');
    } finally {
      input.value = '';
    }
  };

  const handleRunTriage = async () => {
    if (!logText.trim()) {
      setErrorMessage('Paste real log/alert text or upload a .log, .txt, or .eml file first.');
      return;
    }

    setIsLoading(true);
    setTiLoading(true);
    setAiLoading(true);
    setErrorMessage(null);
    setCacheMessage(null);

    try {
      const response = await fetch('/api/triage/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          logText,
          offlineMode,
          redactEmails,
          enableVtUrls,
          maxVtLookups,
        }),
      });

      if (!response.ok || !response.body) {
        const errPayload = await response.json().catch(() => ({}));
        setErrorMessage((errPayload as { error?: string }).error || 'Triage failed.');
        return;
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      let latestResult: TriageResult | null = null;
      let streamedAiReport = '';

      const handleEvent = (line: string) => {
        if (!line.trim()) return;
        const evt = JSON.parse(line) as
          | {
              type: 'deterministic';
              data: {
                timestampUtc: string;
                offlineMode: boolean;
                defangedIocs: ExtractedIocs;
                sanitizedDefangedText: string;
                redactionCounts: Record<string, number>;
                allowlistCounts: { domains: number; ips: number };
              };
            }
          | {
              type: 'ti';
              data: {
                tiResults: TiRow[];
                tiStats: {
                  vt_requests_made: number;
                  vt_cache_hits: number;
                  abuse_requests_made: number;
                };
              };
            }
          | { type: 'ai_chunk'; text: string }
          | { type: 'done'; aiReport: string }
          | { type: 'error'; error: string };

        if (evt.type === 'deterministic') {
          latestResult = {
            ...evt.data,
            tiResults: [],
            tiStats: { vt_requests_made: 0, vt_cache_hits: 0, abuse_requests_made: 0 },
            aiReport: '',
          };
          setResult(latestResult);
        } else if (evt.type === 'ti') {
          setTiLoading(false);
          if (latestResult) {
            latestResult = {
              ...latestResult,
              tiResults: evt.data.tiResults,
              tiStats: evt.data.tiStats,
            };
            setResult(latestResult);
          }
        } else if (evt.type === 'ai_chunk') {
          streamedAiReport += evt.text ?? '';
          if (latestResult) {
            latestResult = { ...latestResult, aiReport: streamedAiReport };
            setResult(latestResult);
          }
        } else if (evt.type === 'done') {
          setAiLoading(false);
          if (latestResult) {
            const finalResult: TriageResult = {
              ...latestResult,
              aiReport: evt.aiReport || streamedAiReport,
            };
            setResult(finalResult);

            const entryTotalIocs =
              finalResult.defangedIocs.public_ips.length +
              finalResult.defangedIocs.private_ips.length +
              finalResult.defangedIocs.domains.length +
              finalResult.defangedIocs.urls.length +
              finalResult.defangedIocs.hashes.length;

            const maliciousCount = finalResult.tiResults.filter((row) =>
              row.VirusTotal.toLowerCase().startsWith('malicious')
            ).length;

            const sanitizedLines = finalResult.sanitizedDefangedText
              .split('\n')
              .map((l) => l.trim())
              .filter(Boolean);
            const firstLine = sanitizedLines[0] || 'Alert Investigation';
            const rawLabel = uploadedFileName || firstLine;
            const label = rawLabel.length > 42 ? `${rawLabel.slice(0, 39)}...` : rawLabel;
            const snippet = sanitizedLines.slice(0, 2).join(' ').slice(0, 140);
            const entryId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

            const newEntry: HistoryEntry = {
              id: entryId,
              label,
              snippet,
              sourceLabel: uploadedFileName ? 'Uploaded File' : 'Pasted Log',
              totalIocs: entryTotalIocs,
              maliciousCount,
              rawLogText: logText,
              result: finalResult,
            };

            setHistory((prev) => [newEntry, ...prev].slice(0, 5));
            setActiveHistoryId(entryId);
          }
        } else if (evt.type === 'error') {
          setErrorMessage(evt.error || 'Triage failed.');
        }
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';
        for (const line of lines) {
          handleEvent(line);
        }
      }
      if (buffer.trim()) {
        handleEvent(buffer);
      }
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Network error running triage.');
    } finally {
      setIsLoading(false);
      setTiLoading(false);
      setAiLoading(false);
    }
  };

  const handleClearCache = async () => {
    try {
      const resp = await fetch('/api/cache/clear', { method: 'POST' });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      setCacheMessage('Session Threat Intel cache cleared.');
    } catch {
      setCacheMessage('Unable to clear cache.');
    }
  };

  const handleCopyIocs = async () => {
    if (!result) return;
    const copied = await copyTextSafely(formatDefangedIocBlock(result.defangedIocs));
    if (copied) {
      setCopiedIocs(true);
      setTimeout(() => setCopiedIocs(false), 1800);
    } else {
      setErrorMessage('Clipboard access is blocked in this frame. Select the IOC block and copy manually.');
    }
  };

  const handleDownloadMarkdown = () => {
    if (!result) return;
    try {
      const md = buildMarkdownExport(result);
      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `ioc_triage_${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}.md`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      setErrorMessage('Unable to trigger file download in this browser context.');
    }
  };

  const filteredTiRows = useMemo(() => {
    if (!result) return [];
    return result.tiResults.filter((row) => {
      if (scopeFilter !== 'all' && row.Scope !== scopeFilter) return false;
      if (!tiFilter.trim()) return true;
      const needle = tiFilter.toLowerCase();
      return (
        row['Defanged IOC'].toLowerCase().includes(needle) ||
        row.Type.toLowerCase().includes(needle) ||
        row.VirusTotal.toLowerCase().includes(needle) ||
        row.Notes.toLowerCase().includes(needle)
      );
    });
  }, [result, scopeFilter, tiFilter]);

  const activeProjectFile = useMemo(
    () => projectFiles.find((f) => f.name === selectedFile) ?? projectFiles[0],
    [projectFiles, selectedFile]
  );

  const totalIocs = result
    ? result.defangedIocs.public_ips.length +
      result.defangedIocs.private_ips.length +
      result.defangedIocs.domains.length +
      result.defangedIocs.urls.length +
      result.defangedIocs.hashes.length
    : 0;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Top Bar */}
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-8 px-6 py-3.5">
          <span className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
            One-Click IOC Triage &amp; Defanger
          </span>

          <nav className="flex items-center gap-6 text-sm font-medium">
            <button
              type="button"
              onClick={() => setActiveTab('workbench')}
              className={`whitespace-nowrap shrink-0 border-b-2 py-1 transition-colors ${
                activeTab === 'workbench'
                  ? 'border-slate-900 text-slate-900'
                  : 'border-transparent text-slate-500 hover:text-slate-900'
              }`}
            >
              Triage Workbench
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('files')}
              className={`whitespace-nowrap shrink-0 border-b-2 py-1 transition-colors ${
                activeTab === 'files'
                  ? 'border-slate-900 text-slate-900'
                  : 'border-transparent text-slate-500 hover:text-slate-900'
              }`}
            >
              Python &amp; Streamlit Files
            </button>
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            {result ? (
              <button
                type="button"
                onClick={handleDownloadMarkdown}
                className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" />
                Download Report (.md)
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setLogText('');
                  setUploadedFileName(null);
                  setResult(null);
                  setErrorMessage(null);
                }}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-4 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Clear Input
              </button>
            )}
          </div>
        </div>
      </header>

      {activeTab === 'workbench' ? (
        <div className="mx-auto grid max-w-[1440px] grid-cols-1 gap-6 px-6 py-6 lg:grid-cols-[280px_1fr]">
          {/* Sidebar: OPSEC & Rate-Limit Controls */}
          <aside className="space-y-6">
            <section className="rounded-xl border border-slate-200 bg-white p-5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Lock className="h-4 w-4 text-slate-700" />
                <h2>OPSEC &amp; Privacy</h2>
              </div>

              <div className="mt-4 space-y-4">
                <label className="flex cursor-pointer items-start justify-between gap-3">
                  <div>
                    <div className="text-sm font-medium text-slate-800">
                      Offline / Local-Only Mode
                    </div>
                    <p className="mt-0.5 text-xs leading-relaxed text-slate-500">
                      Disables all VirusTotal, AbuseIPDB, and Gemini API calls for strictly
                      confidential alerts.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={offlineMode}
                    onChange={(e) => setOfflineMode(e.target.checked)}
                    className="mt-1 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                  />
                </label>

                <div className="border-t border-slate-100 pt-4">
                  <label className="flex cursor-pointer items-start justify-between gap-3">
                    <div>
                      <div className="text-sm font-medium text-slate-800">
                        Redact email addresses
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-500">
                        Replaces email addresses with [REDACTED_EMAIL] before sending text to AI.
                      </p>
                    </div>
                    <input
                      type="checkbox"
                      checked={redactEmails}
                      onChange={(e) => setRedactEmails(e.target.checked)}
                      className="mt-1 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                    />
                  </label>
                </div>
              </div>
            </section>

            <section className="rounded-xl border border-slate-200 bg-white p-5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Shield className="h-4 w-4 text-slate-700" />
                <h2>Threat Intel Controls</h2>
              </div>

              <div className="mt-4 space-y-4">
                <label
                  className={`flex items-start justify-between gap-3 ${
                    offlineMode ? 'opacity-50' : 'cursor-pointer'
                  }`}
                >
                  <div>
                    <div className="text-sm font-medium text-slate-800">
                      VirusTotal URL lookups (opt-in)
                    </div>
                    <p className="mt-0.5 text-xs leading-relaxed text-slate-500">
                      Disabled by default so URLs with query tokens are not checked externally by
                      accident.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={enableVtUrls}
                    disabled={offlineMode}
                    onChange={(e) => setEnableVtUrls(e.target.checked)}
                    className="mt-1 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                  />
                </label>

                <div className={`border-t border-slate-100 pt-4 ${offlineMode ? 'opacity-50' : ''}`}>
                  <div className="flex items-center justify-between text-sm">
                    <label htmlFor="vt-cap" className="font-medium text-slate-800">
                      Max VT lookups per run
                    </label>
                    <span className="font-mono text-xs font-semibold tabular-nums text-slate-900">
                      {maxVtLookups}
                    </span>
                  </div>
                  <input
                    id="vt-cap"
                    type="range"
                    min={1}
                    max={20}
                    value={maxVtLookups}
                    disabled={offlineMode}
                    onChange={(e) => setMaxVtLookups(Number(e.target.value))}
                    className="mt-2 w-full accent-slate-900"
                  />
                  <p className="mt-1 text-xs text-slate-500">
                    Priority: Hashes, Public IPs, Domains, then URLs.
                  </p>
                </div>

                <div className="border-t border-slate-100 pt-4">
                  <button
                    type="button"
                    onClick={handleClearCache}
                    className="w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100"
                  >
                    Clear Session TI Cache
                  </button>
                  {cacheMessage && (
                    <p className="mt-2 text-xs text-slate-600">{cacheMessage}</p>
                  )}
                </div>
              </div>
            </section>

            <section className="rounded-xl border border-slate-200 bg-white p-5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <History className="h-4 w-4 text-slate-700" />
                  <h2>Session History</h2>
                </div>
                <span className="font-mono text-xs tabular-nums text-slate-500">
                  {history.length}/5
                </span>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-500">
                Stores the last 5 triage runs in memory so you can switch between investigations.
              </p>
              <button
                type="button"
                onClick={() => setIsHistoryDrawerOpen(true)}
                className="mt-3 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100"
              >
                Open History Drawer
              </button>
            </section>

            <section className="rounded-xl border border-slate-200 bg-white p-5">
              <h2 className="text-sm font-semibold text-slate-900">Environment &amp; Licensing</h2>
              <dl className="mt-3 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <dt className="font-mono text-slate-600">GEMINI_API_KEY</dt>
                  <dd className="font-medium text-slate-900">
                    {configStatus?.geminiConfigured ? 'Configured' : 'Not Set'}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="font-mono text-slate-600">VT_API_KEY</dt>
                  <dd className="font-medium text-slate-900">
                    {configStatus?.vtConfigured ? 'Configured' : 'Not Set'}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="font-mono text-slate-600">ABUSEIPDB_API_KEY</dt>
                  <dd className="font-medium text-slate-900">
                    {configStatus?.abuseIpDbConfigured ? 'Configured' : 'Not Set'}
                  </dd>
                </div>
              </dl>
              <p className="mt-3 border-t border-slate-100 pt-3 text-xs leading-relaxed text-slate-500">
                VirusTotal&apos;s free Public API (4 req/min, 500/day) is for personal/non-commercial
                use. Workplace production workflows require an approved enterprise key.
              </p>
            </section>
          </aside>

          {/* Main Triage Column */}
          <main className="min-w-0 space-y-6">
            {/* Input Card */}
            <section className="rounded-xl border border-slate-200 bg-white p-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="text-lg font-semibold text-slate-900">
                    Real Log &amp; Alert Input
                  </h1>
                  <p className="mt-0.5 text-sm text-slate-600">
                    Paste real firewall logs, SIEM alerts, or phishing emails, or upload a local
                    file. Deterministic Python handles all extraction and defanging.
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setIsHistoryDrawerOpen(true)}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
                  >
                    <History className="h-3.5 w-3.5" />
                    <span className="tabular-nums">History ({history.length}/5)</span>
                  </button>

                  <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 whitespace-nowrap shrink-0">
                    <Upload className="h-3.5 w-3.5" />
                    <span>{uploadedFileName ? uploadedFileName : 'Upload .log / .txt / .eml'}</span>
                    <input
                      type="file"
                      accept=".log,.txt,.eml"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                  </label>
                </div>
              </div>

              <textarea
                value={logText}
                onChange={(e) => setLogText(e.target.value)}
                rows={8}
                placeholder="Paste real alert payload, email headers, proxy logs, or EDR telemetry here..."
                className="mt-4 w-full rounded-lg border border-slate-200 bg-slate-50 p-3.5 font-mono text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none"
              />

              {errorMessage && (
                <div className="mt-3 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs font-medium text-red-800">
                  {errorMessage}
                </div>
              )}

              <div className="mt-4 flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-2 text-xs text-slate-500">
                  <span>{offlineMode ? 'Offline Local-Only Mode' : 'Live Enrichment Mode'}</span>
                  <span aria-hidden="true">·</span>
                  <span>Email redaction {redactEmails ? 'enabled' : 'disabled'}</span>
                  <span aria-hidden="true">·</span>
                  <span>Passive VT GET only</span>
                </div>

                <button
                  type="button"
                  onClick={handleRunTriage}
                  disabled={isLoading}
                  className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60 whitespace-nowrap shrink-0"
                >
                  {isLoading ? 'Running Triage...' : 'One-Click Triage & Defang'}
                </button>
              </div>
            </section>

            {/* Results */}
            {result ? (
              <>
                {/* Metrics Row */}
                <section className="grid grid-cols-2 gap-4 sm:grid-cols-5">
                  <div className="rounded-xl border border-slate-200 bg-white p-4">
                    <div className="text-xs font-medium text-slate-500">Total IOCs</div>
                    <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                      {totalIocs}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-white p-4">
                    <div className="text-xs font-medium text-slate-500">Public IPs</div>
                    <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                      {result.defangedIocs.public_ips.length}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-white p-4">
                    <div className="text-xs font-medium text-slate-500">Private IPs</div>
                    <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                      {result.defangedIocs.private_ips.length}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-white p-4">
                    <div className="text-xs font-medium text-slate-500">Domains &amp; URLs</div>
                    <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                      {result.defangedIocs.domains.length + result.defangedIocs.urls.length}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-white p-4">
                    <div className="text-xs font-medium text-slate-500">File Hashes</div>
                    <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                      {result.defangedIocs.hashes.length}
                    </div>
                  </div>
                </section>

                {/* Copyable Defanged IOCs */}
                <section className="rounded-xl border border-slate-200 bg-white p-6">
                  <div className="flex items-center justify-between gap-4">
                    <h2 className="text-base font-semibold text-slate-900">
                      Defanged IOCs (Safe to Share)
                    </h2>
                    <button
                      type="button"
                      onClick={handleCopyIocs}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
                    >
                      {copiedIocs ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-700" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy IOC Block
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="mt-3 max-h-64 overflow-auto rounded-lg border border-slate-200 bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100">
                    {formatDefangedIocBlock(result.defangedIocs)}
                  </pre>
                </section>

                {/* Threat Intel Table */}
                <section className="rounded-xl border border-slate-200 bg-white p-6">
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <h2 className="text-base font-semibold text-slate-900">
                        Threat Intelligence Enrichment
                      </h2>
                      <p className="mt-0.5 text-xs text-slate-500 tabular-nums">
                        VT requests: {result.tiStats.vt_requests_made} · VT cache hits:{' '}
                        {result.tiStats.vt_cache_hits} · AbuseIPDB requests:{' '}
                        {result.tiStats.abuse_requests_made}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-3">
                      <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1">
                        {(['all', 'Public', 'Internal Only'] as const).map((scope) => (
                          <button
                            key={scope}
                            type="button"
                            onClick={() => setScopeFilter(scope)}
                            className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                              scopeFilter === scope
                                ? 'bg-white text-slate-900 shadow-sm'
                                : 'text-slate-600 hover:text-slate-900'
                            }`}
                          >
                            {scope === 'all' ? 'All Scopes' : scope}
                          </button>
                        ))}
                      </div>

                      <div className="relative">
                        <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-400" />
                        <input
                          type="text"
                          value={tiFilter}
                          onChange={(e) => setTiFilter(e.target.value)}
                          placeholder="Filter IOCs..."
                          className="rounded-lg border border-slate-200 bg-slate-50 py-1.5 pr-3 pl-8 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none"
                        />
                      </div>
                    </div>
                  </div>

                  {tiLoading ? (
                    <div className="mt-4 space-y-2">
                      <div className="h-8 animate-pulse rounded bg-slate-100" />
                      <div className="h-8 animate-pulse rounded bg-slate-100" />
                    </div>
                  ) : filteredTiRows.length > 0 ? (
                    <div className="mt-4 overflow-x-auto">
                      <table className="w-full border-collapse text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 text-slate-500">
                            <th className="py-2.5 pr-4 font-medium">Type</th>
                            <th className="py-2.5 pr-4 font-medium">Defanged IOC</th>
                            <th className="py-2.5 pr-4 font-medium">Scope</th>
                            <th className="py-2.5 pr-4 font-medium">VirusTotal</th>
                            <th className="py-2.5 pr-4 font-medium">AbuseIPDB</th>
                            <th className="py-2.5 font-medium">Notes</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {filteredTiRows.map((row, idx) => (
                            <tr key={`${row['Defanged IOC']}-${idx}`} className="hover:bg-slate-50">
                              <td className="py-2.5 pr-4 font-medium text-slate-700 whitespace-nowrap">
                                {row.Type}
                              </td>
                              <td className="py-2.5 pr-4 font-mono text-slate-900">
                                {row['Defanged IOC']}
                              </td>
                              <td className="py-2.5 pr-4 text-slate-600 whitespace-nowrap">
                                {row.Scope}
                              </td>
                              <td
                                className={`py-2.5 pr-4 whitespace-nowrap ${verdictTextStyle(
                                  row.VirusTotal
                                )}`}
                              >
                                {row.VirusTotal}
                              </td>
                              <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-700 whitespace-nowrap">
                                {row.AbuseIPDB}
                              </td>
                              <td className="py-2.5 text-slate-600">{row.Notes || '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="mt-4 text-sm text-slate-500">
                      No matching IOCs found for the current filter.
                    </p>
                  )}
                </section>

                {/* Expandable OPSEC Sanitized Text Preview */}
                <section className="rounded-xl border border-slate-200 bg-white">
                  <button
                    type="button"
                    onClick={() => setShowSanitizedPreview((prev) => !prev)}
                    className="flex w-full items-center justify-between px-6 py-4 text-left"
                  >
                    <div>
                      <div className="text-sm font-semibold text-slate-900">
                        Preview Exact Sanitized Text Sent to AI
                      </div>
                      <div className="mt-0.5 text-xs text-slate-500">
                        {Object.entries(result.redactionCounts)
                          .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${v}`)
                          .join(' · ')}
                      </div>
                    </div>
                    {showSanitizedPreview ? (
                      <ChevronDown className="h-4 w-4 text-slate-500" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-slate-500" />
                    )}
                  </button>

                  {showSanitizedPreview && (
                    <div className="border-t border-slate-200 px-6 py-4">
                      <pre className="max-h-72 overflow-auto rounded-lg border border-slate-200 bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100">
                        {result.sanitizedDefangedText}
                      </pre>
                    </div>
                  )}
                </section>

                {/* AI SOC Triage Report */}
                <section className="rounded-xl border border-slate-200 bg-white p-6">
                  <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
                    <div>
                      <h2 className="text-base font-semibold text-slate-900">
                        AI SOC Triage Report
                      </h2>
                      <p className="mt-0.5 text-xs text-slate-500">
                        Generated {result.timestampUtc} · Grounded strictly in sanitized logs and
                        real Threat Intel
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={handleDownloadMarkdown}
                      className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download .md Report
                    </button>
                  </div>

                  <div className="mt-4">
                    {result.aiReport ? (
                      renderFormattedReport(result.aiReport)
                    ) : aiLoading ? (
                      <div className="space-y-2.5">
                        <div className="h-4 w-1/3 animate-pulse rounded bg-slate-100" />
                        <div className="h-4 w-5/6 animate-pulse rounded bg-slate-100" />
                        <div className="h-4 w-2/3 animate-pulse rounded bg-slate-100" />
                      </div>
                    ) : null}
                  </div>
                </section>
              </>
            ) : (
              <section className="rounded-xl border border-slate-200 bg-white p-8 text-center">
                <FileText className="mx-auto h-8 w-8 text-slate-400" />
                <h2 className="mt-3 text-sm font-semibold text-slate-900">
                  Ready for Real Alert Data
                </h2>
                <p className="mx-auto mt-1 max-w-lg text-xs leading-relaxed text-slate-500">
                  No mock or sample alerts are included. Paste a real SIEM alert, firewall log, or
                  phishing email above and select One-Click Triage &amp; Defang to extract IOCs,
                  redact secrets, and generate a grounded SOC triage note.
                </p>
              </section>
            )}
          </main>
        </div>
      ) : (
        /* Python & Streamlit Project Files Tab */
        <div className="mx-auto max-w-[1440px] space-y-6 px-6 py-6">
          <section className="rounded-xl border border-slate-200 bg-white p-6">
            <h1 className="text-lg font-semibold text-slate-900">
              Local Python &amp; Streamlit Setup
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              All Python modules are saved in the workspace root and ready to run locally with
              Streamlit.
            </p>
            <pre className="mt-4 overflow-x-auto rounded-lg border border-slate-200 bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100">
{`python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
cp .env.example .env       # Add GEMINI_API_KEY, VT_API_KEY, ABUSEIPDB_API_KEY
streamlit run app.py`}
            </pre>
          </section>

          <section className="grid grid-cols-1 gap-6 lg:grid-cols-[260px_1fr]">
            <div className="rounded-xl border border-slate-200 bg-white p-3">
              <div className="px-3 py-2 text-xs font-semibold text-slate-500">Project Files</div>
              <div className="space-y-1">
                {projectFiles.map((file) => (
                  <button
                    key={file.name}
                    type="button"
                    onClick={() => setSelectedFile(file.name)}
                    className={`flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left font-mono text-xs transition-colors ${
                      selectedFile === file.name
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    <FileCode2 className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate">{file.name}</span>
                  </button>
                ))}
              </div>
            </div>

            <div className="min-w-0 rounded-xl border border-slate-200 bg-white p-6">
              {activeProjectFile && (
                <>
                  <div className="flex items-center justify-between gap-4 border-b border-slate-200 pb-3">
                    <span className="font-mono text-sm font-semibold text-slate-900">
                      {activeProjectFile.name}
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        const copied = await copyTextSafely(activeProjectFile.content);
                        if (copied) {
                          setCopiedFile(true);
                          setTimeout(() => setCopiedFile(false), 1800);
                        } else {
                          setErrorMessage(
                            'Clipboard access is blocked in this frame. Select the file text and copy manually.'
                          );
                        }
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50"
                    >
                      {copiedFile ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-700" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy File
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="mt-4 max-h-[600px] overflow-auto rounded-lg border border-slate-200 bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100">
                    {activeProjectFile.content}
                  </pre>
                </>
              )}
            </div>
          </section>
        </div>
      )}

      {/* In-Memory Triage History Side-Drawer */}
      {isHistoryDrawerOpen && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label="Session Triage History"
        >
          <div
            className="fixed inset-0 bg-slate-900/25 transition-opacity"
            onClick={() => setIsHistoryDrawerOpen(false)}
          />

          <aside className="relative z-10 flex h-full w-full max-w-md flex-col border-l border-slate-200 bg-white shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Session Triage History
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 tabular-nums">
                  {history.length}/5 recent investigations stored in memory
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIsHistoryDrawerOpen(false)}
                aria-label="Close triage history drawer"
                className="rounded-lg p-1.5 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-3 overflow-y-auto p-5">
              {history.length === 0 ? (
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-6 text-center">
                  <History className="mx-auto h-7 w-7 text-slate-400" />
                  <h3 className="mt-3 text-sm font-semibold text-slate-900">
                    No triage runs in this session
                  </h3>
                  <p className="mt-1 text-xs leading-relaxed text-slate-500">
                    Run a triage on any real alert or log file. Up to the last 5 investigations
                    stay available here in memory so you can compare findings quickly.
                  </p>
                </div>
              ) : (
                history.map((entry) => {
                  const isActive = entry.id === activeHistoryId;
                  return (
                    <div
                      key={entry.id}
                      className={`rounded-xl border p-4 text-left transition-colors ${
                        isActive
                          ? 'border-slate-900 bg-slate-50'
                          : 'border-slate-200 bg-white hover:bg-slate-50'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => {
                          setResult(entry.result);
                          setActiveHistoryId(entry.id);
                          setIsHistoryDrawerOpen(false);
                        }}
                        className="block w-full cursor-pointer text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="truncate text-sm font-semibold text-slate-900">
                              {entry.label}
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-slate-500 tabular-nums">
                              <span>{entry.result.timestampUtc}</span>
                              <span aria-hidden="true">·</span>
                              <span>{entry.result.offlineMode ? 'Offline' : 'Live'}</span>
                              <span aria-hidden="true">·</span>
                              <span>{entry.totalIocs} IOCs</span>
                              {entry.maliciousCount > 0 && (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span className="font-semibold text-red-700">
                                    {entry.maliciousCount} malicious
                                  </span>
                                </>
                              )}
                            </div>
                          </div>
                          {isActive && (
                            <span className="text-xs font-semibold text-slate-900 whitespace-nowrap shrink-0">
                              Viewing
                            </span>
                          )}
                        </div>

                        {entry.snippet && (
                          <p className="mt-2.5 line-clamp-2 rounded-lg bg-slate-100 px-2.5 py-2 font-mono text-[11px] leading-relaxed text-slate-700">
                            {entry.snippet}
                          </p>
                        )}
                      </button>

                      <div className="mt-3 flex items-center justify-between gap-2 text-xs">
                        <span className="text-slate-500">{entry.sourceLabel}</span>
                        <button
                          type="button"
                          onClick={() => {
                            setLogText(entry.rawLogText);
                            setUploadedFileName(
                              entry.sourceLabel === 'Uploaded File' ? entry.label : null
                            );
                            setResult(entry.result);
                            setActiveHistoryId(entry.id);
                            setIsHistoryDrawerOpen(false);
                          }}
                          className="font-medium text-slate-700 underline-offset-2 hover:text-slate-900 hover:underline whitespace-nowrap shrink-0"
                        >
                          Restore into editor
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            <div className="flex items-center justify-between gap-4 border-t border-slate-200 px-6 py-4">
              <span className="text-xs text-slate-500">
                In-memory only · cleared on page reload
              </span>
              {history.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setHistory([]);
                    setActiveHistoryId(null);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Clear History
                </button>
              )}
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
