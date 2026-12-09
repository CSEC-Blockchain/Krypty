import { describe, expect, it } from "vitest";
import { agentPrompt, markdownFilename, scanToMarkdown, sortFindings } from "@/lib/report/markdown";
import type { Finding, Scan } from "@/lib/scanner/types";

const finding = (over: Partial<Finding>): Finding => ({
  id: "f1",
  checkId: "headers",
  ruleId: "headers.test",
  title: "A finding",
  severity: "Low",
  category: "Security Headers",
  confidence: "High",
  classification: "Confirmed",
  evidence: [{ label: "Header", value: "x-test: 1" }],
  explanation: "Because.",
  impact: "Bad.",
  remediation: "Fix it.",
  affected: "https://dapp.example.com/",
  references: ["https://example.org/ref"],
  ...over,
});

const FENCE_BREAKOUT = "before\n```\n# injected heading\n```\nafter";

const scan: Scan = {
  id: "abcd1234-0000-4000-8000-000000000000",
  target: "https://dapp.example.com/",
  status: "completed",
  createdAt: 1_700_000_000_000,
  startedAt: 1_700_000_000_000,
  finishedAt: 1_700_000_060_000,
  stages: [],
  checksCompleted: ["headers", "wallet"],
  findings: [
    finding({ id: "low", ruleId: "headers.low", title: "Low one | with pipe", severity: "Low", classification: "Confirmed" }),
    finding({ id: "heur", ruleId: "wallet.heur", checkId: "wallet", category: "Wallet Integration", title: "Heuristic one", severity: "Medium", classification: "Heuristic", confidence: "Low", evidence: [{ label: "Code | snippet", value: FENCE_BREAKOUT }] }),
    finding({ id: "high", ruleId: "secrets.high", checkId: "secrets", category: "Exposed Secrets", title: "High one", severity: "High" }),
  ],
  risk: { score: 55, rating: "Elevated", counts: { Critical: 0, High: 1, Medium: 1, Low: 1, Informational: 0 } },
  metadata: {
    targetHost: "dapp.example.com",
    finalUrl: "https://dapp.example.com/",
    httpStatus: 200,
    assetsAnalysed: 3,
    assetBytes: 2048,
    requestsObserved: 10,
    requestsBlocked: 1,
    browserUsed: true,
    redirectChain: [],
    limitations: ["Only the landing page was scanned.", "No authenticated flows."],
  },
  web3: {
    chainId: 1,
    chainName: "Ethereum",
    chainReason: "no chain signal was observed, so Ethereum mainnet was assumed",
    interaction: ["Clicked Connect Wallet"],
    decodedRequests: [
      {
        method: "eth_sendTransaction",
        atMs: 120,
        userGesture: true,
        kind: "transaction",
        summary: "Approve a spender to spend unlimited tokens.",
        fields: [{ label: "To", value: "0xc0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ff" }],
        counterparties: [{ role: "approved spender", address: "0xBAd0bad0bad0bad0bad0bad0bad0bad0bad0bad0" }],
        flags: [{ id: "unlimited-approval", text: "Grants an unlimited token allowance." }],
      },
    ],
    rpcCalls: [],
    contracts: [
      {
        address: "0xc0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ff",
        label: "Test | Token",
        chainId: 1,
        sources: ["wallet request"],
        origin: "wallet",
        isContract: true,
        verification: { status: "unverified", by: ["Sourcify"] },
        errors: [],
      },
    ],
    contractLookup: "done",
    notes: [],
  },
};

describe("scanToMarkdown", () => {
  const md = scanToMarkdown(scan);

  it("starts with YAML front matter containing the scan id", () => {
    expect(md.startsWith("---\n")).toBe(true);
    const end = md.indexOf("\n---\n", 4);
    expect(end).toBeGreaterThan(0);
    const front = md.slice(0, end);
    expect(front).toContain(`scan_id: "${scan.id}"`);
    expect(front).toContain("risk_rating: Elevated");
    expect(front).toContain('chain: "Ethereum (1)"');
  });

  it("lists findings most severe first", () => {
    const high = md.indexOf("[High] High one");
    const medium = md.indexOf("[Medium] Heuristic one");
    const low = md.indexOf("[Low] Low one");
    expect(high).toBeGreaterThan(0);
    expect(high).toBeLessThan(medium);
    expect(medium).toBeLessThan(low);
    expect(sortFindings(scan.findings).map((f) => f.id)).toEqual(["high", "heur", "low"]);
  });

  it("wraps evidence containing backticks in a longer fence", () => {
    const start = md.indexOf("before\n```");
    expect(start).toBeGreaterThan(0);
    // Opening fence is the 4-backtick line immediately before the evidence value.
    const opening = md.slice(md.lastIndexOf("\n", start - 2) + 1, start - 1);
    expect(opening).toMatch(/^`{4,}text$/);
    const closeIdx = md.indexOf("\n````", start);
    expect(closeIdx).toBeGreaterThan(start);
    // The injected heading sits inside the fenced block.
    expect(md.indexOf("# injected heading")).toBeLessThan(closeIdx);
  });

  it("escapes pipes in titles and table cells", () => {
    expect(md).toContain("Low one \\| with pipe");
    expect(md).toContain("Test \\| Token");
    expect(md).not.toContain("Low one | with pipe");
  });

  it("includes the expected sections", () => {
    for (const h of ["## Summary", "## Findings", "## Wallet requests (decoded)", "## Contracts", "## Limitations", "## Instructions for AI coding agents"]) {
      expect(md).toContain(h);
    }
    expect(md).toContain("Only the landing page was scanned.");
    expect(md).toContain("`eth_sendTransaction` (transaction)");
    expect(md).toContain("`unlimited-approval`");
  });

  it("omits web3 sections when the scan has no web3 data and no limitations", () => {
    const plain = scanToMarkdown({ ...scan, web3: undefined, metadata: { ...scan.metadata!, limitations: [] } });
    expect(plain).not.toContain("## Contracts");
    expect(plain).not.toContain("## Limitations");
  });

  it("handles a scan with no findings", () => {
    expect(scanToMarkdown({ ...scan, findings: [], risk: undefined })).toContain("No findings.");
  });
});

describe("agentPrompt", () => {
  const agents = ["claude-code", "cursor", "antigravity"] as const;

  it("wraps the report in krypty_report tags for every agent", () => {
    for (const a of agents) {
      const p = agentPrompt(scan, a);
      expect(p).toContain("<krypty_report>\n---\n");
      expect(p.trimEnd().endsWith("</krypty_report>")).toBe(true);
    }
  });

  it("differs per agent", () => {
    const prompts = agents.map((a) => agentPrompt(scan, a));
    expect(new Set(prompts).size).toBe(3);
  });
});

describe("markdownFilename", () => {
  it("is a safe .md name", () => {
    const name = markdownFilename(scan);
    expect(name).toBe("krypty-dapp.example.com-abcd1234.md");
    expect(name).not.toMatch(/[\\/]/);
  });

  it("sanitises odd hosts and unparseable targets", () => {
    const odd = markdownFilename({ ...scan, target: "https://ex ample.com/../x" });
    expect(odd).not.toMatch(/[\\/ ]/);
    expect(odd.endsWith(".md")).toBe(true);
    const bad = markdownFilename({ ...scan, target: "not a url" });
    expect(bad).toBe("krypty-target-abcd1234.md");
  });
});
