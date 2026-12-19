import { useState, type ReactNode } from "react";
import { Check, Copy, Download } from "lucide-react";

export function BrandMark({ className = "h-7 w-7" }: { className?: string }) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none" className={className} aria-hidden="true">
      <rect width="64" height="64" rx="14" fill="#0B1F3A" />
      <path d="M32 10L50 18V33C50 43.8 42.3 51.6 32 55C21.7 51.6 14 43.8 14 33V18L32 10Z" stroke="#60A5FA" strokeWidth="3.2" fill="#102B52" />
      <path d="M24 32.5L29.5 38L41 25.5" stroke="#34D399" strokeWidth="3.8" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="32" cy="14" r="2" fill="#FBBF24" />
      <circle cx="43" cy="20" r="1.6" fill="#FBBF24" />
      <circle cx="21" cy="20" r="1.6" fill="#FBBF24" />
    </svg>
  );
}

export type BadgeTone = "navy" | "blue" | "emerald" | "amber" | "red" | "slate";

const TONE_CLASSES: Record<BadgeTone, string> = {
  navy: "bg-[#0B1F3A] text-white border-[#0B1F3A]",
  blue: "bg-blue-50 text-blue-800 border-blue-200",
  emerald: "bg-emerald-50 text-emerald-800 border-emerald-200",
  amber: "bg-amber-50 text-amber-800 border-amber-200",
  red: "bg-red-50 text-red-800 border-red-200",
  slate: "bg-slate-100 text-slate-700 border-slate-200",
};

export function Badge({ children, tone = "slate", className = "" }: { children: ReactNode; tone?: BadgeTone; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`}>
      {children}
    </span>
  );
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div className={`rounded-xl border border-slate-200 bg-white shadow-[0_1px_2px_rgba(11,31,58,0.04)] ${className}`}>
      {children}
    </div>
  );
}

export function SectionHeader({
  eyebrow,
  title,
  subtitle,
  right,
}: {
  eyebrow?: string;
  title: string;
  subtitle?: string;
  right?: ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="max-w-3xl">
        {eyebrow && (
          <div className="mb-1.5 text-[11px] font-bold uppercase tracking-[0.14em] text-[#1D4ED8]">{eyebrow}</div>
        )}
        <h2 className="text-2xl font-bold tracking-tight text-[#0B1F3A] sm:text-3xl">{title}</h2>
        {subtitle && <p className="mt-1.5 text-sm leading-relaxed text-slate-600">{subtitle}</p>}
      </div>
      {right && <div className="shrink-0">{right}</div>}
    </div>
  );
}

export function MetricTile({
  label,
  value,
  sub,
  tone = "navy",
}: {
  label: string;
  value: string;
  sub?: string;
  tone?: "navy" | "emerald" | "amber" | "red" | "blue";
}) {
  const accent = {
    navy: "text-[#0B1F3A]",
    emerald: "text-emerald-700",
    amber: "text-amber-700",
    red: "text-red-700",
    blue: "text-[#1D4ED8]",
  }[tone];
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4">
      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{label}</div>
      <div className={`mt-1 text-2xl font-bold tracking-tight font-mono ${accent}`}>{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-500">{sub}</div>}
    </div>
  );
}

export function downloadTextFile(filename: string, content: string, mime = "application/json;charset=utf-8"): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function CopyButton({ text, label = "Copy", className = "" }: { text: string; label?: string; className?: string }) {
  const [copied, setCopied] = useState(false);
  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };
  return (
    <button
      type="button"
      onClick={onCopy}
      className={`inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50 hover:text-[#0B1F3A] cursor-pointer ${className}`}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
      {copied ? "Copied" : label}
    </button>
  );
}

export function DownloadButton({
  filename,
  content,
  label = "Download",
  mime = "application/json;charset=utf-8",
  className = "",
}: {
  filename: string;
  content: string;
  label?: string;
  mime?: string;
  className?: string;
}) {
  return (
    <button
      type="button"
      onClick={() => downloadTextFile(filename, content, mime)}
      className={`inline-flex items-center gap-1.5 rounded-lg border border-[#0B1F3A] bg-[#0B1F3A] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#16345E] cursor-pointer ${className}`}
    >
      <Download className="h-3.5 w-3.5" />
      {label}
    </button>
  );
}

export function CodePreview({
  title,
  content,
  filename,
  mime = "application/json;charset=utf-8",
  maxHeightClass = "max-h-96",
}: {
  title: string;
  content: string;
  filename?: string;
  mime?: string;
  maxHeightClass?: string;
}) {
  return (
    <div className="overflow-hidden rounded-xl border border-slate-200 bg-[#0B1F3A]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-700/80 bg-[#0E2646] px-4 py-2.5">
        <span className="font-mono text-xs font-medium text-slate-200">{title}</span>
        <div className="flex items-center gap-2">
          <CopyButton
            text={content}
            className="!border-slate-600 !bg-slate-800/80 !text-slate-100 hover:!bg-slate-700"
          />
          {filename && (
            <DownloadButton
              filename={filename}
              content={content}
              mime={mime}
              label="Export"
              className="!border-blue-500 !bg-[#1D4ED8] hover:!bg-blue-600"
            />
          )}
        </div>
      </div>
      <pre className={`overflow-auto p-4 text-[12px] leading-relaxed text-blue-50 ${maxHeightClass}`}>
        <code>{content}</code>
      </pre>
    </div>
  );
}

export function gradeTone(grade: string): BadgeTone {
  if (grade === "A") return "emerald";
  if (grade === "B") return "blue";
  if (grade === "C") return "amber";
  return "red";
}
