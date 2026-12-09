import { z } from "zod";

export const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"] as const;
export const CONFIDENCES = ["High", "Medium", "Low"] as const;
/**
 * How strongly a finding is established. Krypty never calls an unverified suspicion "Confirmed".
 * - Confirmed: directly observed fact (e.g. header absent, secret pattern present in served asset).
 * - Likely: strong evidence, exploitability depends on context we cannot observe.
 * - Heuristic: code-pattern observation; requires manual review.
 * - Observation: informational signal, not a weakness by itself.
 */
export const CLASSIFICATIONS = ["Confirmed", "Likely", "Heuristic", "Observation"] as const;

export const CHECKS = [
  { id: "secrets", name: "Exposed secrets", category: "Exposed Secrets" },
  { id: "headers", name: "Security headers", category: "Security Headers" },
  { id: "transport", name: "HTTPS & mixed content", category: "Transport Security" },
  { id: "redirects", name: "Unsafe redirects", category: "Redirects" },
  { id: "wallet", name: "Wallet integration", category: "Wallet Integration" },
  { id: "auth", name: "Authentication", category: "Authentication" },
] as const;
export type CheckId = (typeof CHECKS)[number]["id"];

export const evidenceSchema = z.object({
  label: z.string(),
  value: z.string().max(2000),
  location: z.string().optional(),
});

export const findingSchema = z.object({
  id: z.string(),
  checkId: z.enum(["secrets", "headers", "transport", "redirects", "wallet", "auth"]),
  ruleId: z.string(),
  title: z.string(),
  severity: z.enum(SEVERITIES),
  category: z.string(),
  confidence: z.enum(CONFIDENCES),
  classification: z.enum(CLASSIFICATIONS),
  evidence: z.array(evidenceSchema).min(1),
  explanation: z.string(),
  impact: z.string(),
  remediation: z.string(),
  affected: z.string(),
  references: z.array(z.string()).default([]),
});

export type Severity = (typeof SEVERITIES)[number];
export type Confidence = (typeof CONFIDENCES)[number];
export type Classification = (typeof CLASSIFICATIONS)[number];
export type Evidence = z.infer<typeof evidenceSchema>;
export type Finding = z.infer<typeof findingSchema>;
/** What a check returns before normalisation assigns ids / category. */
export type RawFinding = Omit<Finding, "id" | "category" | "checkId" | "references"> & { references?: string[] };

export type Asset = {
  url: string;
  kind: "document" | "script" | "inline-script";
  body: string;
  bytes: number;
  truncated: boolean;
};

export type ObservedRequest = {
  url: string;
  method: string;
  resourceType: string;
  status: number | null;
  outcome: "fulfilled" | "blocked" | "failed";
  reason?: string;
};

export type WalletCall = { method: string; atMs: number; userGesture: boolean };

export type ScanContext = {
  target: URL;
  finalUrl: URL;
  http: {
    status: number;
    headers: Record<string, string>;
    setCookies: string[];
    redirects: { url: string; status: number; location: string }[];
    remoteAddress: string | null;
    /** Result of requesting the http:// variant of an https target. */
    httpVariant?: { status: number | null; location?: string; error?: string };
  };
  documentHtml: string;
  renderedHtml?: string;
  assets: Asset[];
  requests: ObservedRequest[];
  wallet: { probeInstalled: boolean; calls: WalletCall[] };
  browserUsed: boolean;
};

export type StageStatus = "pending" | "running" | "done" | "skipped" | "failed";
export type Stage = { id: string; label: string; status: StageStatus; detail?: string; startedAt?: number; endedAt?: number };

export type ScanStatus = "queued" | "running" | "completed" | "failed";

export type ScanMetadata = {
  targetHost: string;
  finalUrl?: string;
  remoteAddress?: string | null;
  httpStatus?: number;
  assetsAnalysed: number;
  assetBytes: number;
  requestsObserved: number;
  requestsBlocked: number;
  browserUsed: boolean;
  redirectChain: { url: string; status: number; location: string }[];
  limitations: string[];
};

export type Scan = {
  id: string;
  target: string;
  status: ScanStatus;
  createdAt: number;
  startedAt?: number;
  finishedAt?: number;
  stages: Stage[];
  checksCompleted: CheckId[];
  findings: Finding[];
  risk?: RiskSummary;
  metadata?: ScanMetadata;
  error?: string;
};

export type RiskSummary = {
  score: number;
  rating: "Critical" | "High" | "Elevated" | "Low" | "Minimal";
  counts: Record<Severity, number>;
};

export type ScanSummary = Pick<Scan, "id" | "target" | "status" | "createdAt" | "finishedAt" | "error"> & {
  risk?: RiskSummary;
  findingCount: number;
};
