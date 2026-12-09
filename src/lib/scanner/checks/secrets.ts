import type { RawFinding, Severity, Confidence, Classification } from "../types";
import { excerpt, redactSecret } from "../redact";
import { findAll, shannonEntropy, type CheckFn } from "./util";

type Rule = {
  id: string;
  title: string;
  re: RegExp;
  /** Capture group holding the secret value (0 = whole match). */
  group?: number;
  severity: Severity;
  confidence: Confidence;
  classification: Classification;
  keepPrefix: number;
  explanation: string;
  remediation: string;
  /** Extra validation of the captured value. */
  validate?: (value: string, body: string, index: number) => boolean;
};

const PLACEHOLDER = /(x{6,}|your[_-]?(api|secret|key)|example|placeholder|changeme|dummy|<[^>]+>|\$\{|0{20,}|1234567890abcdef)/i;

const ROTATE = "Treat the credential as compromised: revoke/rotate it immediately, remove it from client-side code and build output, and move the operation that needs it behind a server-side endpoint. Audit provider logs for misuse.";

const RULES: Rule[] = [
  {
    id: "secret.pem-private-key",
    title: "Private key (PEM) exposed in public asset",
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    severity: "Critical",
    confidence: "High",
    classification: "Confirmed",
    keepPrefix: 10,
    explanation: "A PEM-encoded private key is served to every visitor of the site.",
    remediation: ROTATE,
  },
  {
    id: "secret.eth-private-key",
    title: "Ethereum private key exposed in frontend code",
    // 32-byte hex value assigned to an identifier that names it as a key / signer / mnemonic.
    re: /\b[\w$]*(?:priv(?:ate)?[_-]?key|privkey|secret[_-]?key|signer[_-]?key|deployer[_-]?(?:private[_-]?)?key|wallet[_-]?key)[\w$]*["']?\s*[:=]\s*["'`]?((?:0x)?[a-fA-F0-9]{64})\b/i,
    group: 1,
    severity: "Critical",
    confidence: "High",
    classification: "Confirmed",
    keepPrefix: 4,
    explanation:
      "A 32-byte hexadecimal value assigned to a variable named like a private key is present in publicly served JavaScript. Anyone can copy it and take full control of the corresponding account and its funds.",
    remediation: `${ROTATE} For EOAs, move all funds and permissions (contract ownership, roles) to a fresh key immediately — on-chain keys cannot be 'revoked'.`,
    validate: (v) => new Set(v.replace(/^0x/, "")).size > 8,
  },
  {
    id: "secret.mnemonic",
    title: "Wallet seed phrase (mnemonic) exposed",
    re: /(?:mnemonic|seed[_ -]?phrase|recovery[_ -]?phrase)["']?\s*[:=]\s*["'`]((?:[a-z]{3,8} ){11,23}[a-z]{3,8})["'`]/i,
    group: 1,
    severity: "Critical",
    confidence: "Medium",
    classification: "Likely",
    keepPrefix: 0,
    explanation: "A 12–24 word phrase assigned to a mnemonic/seed variable is present in public code. A valid BIP-39 mnemonic gives full control of every derived account.",
    remediation: `${ROTATE} Generate a new seed and migrate all assets and permissions.`,
  },
  {
    id: "secret.aws-access-key",
    title: "AWS access key ID exposed",
    re: /\b((?:AKIA|ASIA)[A-Z0-9]{16})\b/,
    group: 1,
    severity: "High",
    confidence: "High",
    classification: "Confirmed",
    keepPrefix: 4,
    explanation: "An AWS access key ID is present in a public asset. Key IDs are commonly shipped alongside their secret key; if paired, they grant API access to the AWS account.",
    remediation: `${ROTATE} Use short-lived credentials (Cognito / STS) or a backend proxy instead of static IAM keys in the browser.`,
  },
  {
    id: "secret.aws-secret-key",
    title: "AWS secret access key exposed",
    re: /aws[_-]?secret[_-]?(?:access[_-]?)?key["']?\s*[:=]\s*["'`]([A-Za-z0-9/+]{40})["'`]/i,
    group: 1,
    severity: "Critical",
    confidence: "High",
    classification: "Confirmed",
    keepPrefix: 2,
    explanation: "A 40-character AWS secret access key is present in a public asset. Combined with an access key ID it grants programmatic access to AWS.",
    remediation: ROTATE,
  },
  {
    id: "secret.stripe-live",
    title: "Stripe live secret key exposed",
    re: /\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b/,
    group: 1,
    severity: "Critical",
    confidence: "High",
    classification: "Confirmed",
    keepPrefix: 8,
    explanation: "A Stripe live secret/restricted key is served to clients. It allows creating charges, refunds and reading customer data.",
    remediation: ROTATE,
  },
  {
    id: "secret.github-token",
    title: "GitHub token exposed",
    re: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/,
    group: 1,
    severity: "High",
    confidence: "High",
    classification: "Confirmed",
    keepPrefix: 4,
    explanation: "A GitHub token is present in public code and may grant repository or organisation access.",
    remediation: ROTATE,
  },
  {
    id: "secret.slack-token",
    title: "Slack token exposed",
    re: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/,
    group: 1,
    severity: "High",
    confidence: "High",
    classification: "Confirmed",
    keepPrefix: 5,
    explanation: "A Slack API token is present in public code.",
    remediation: ROTATE,
  },
  {
    id: "secret.openai-key",
    title: "AI provider API key exposed",
    re: /\b(sk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9_-]{32,})\b/,
    group: 1,
    severity: "High",
    confidence: "Medium",
    classification: "Likely",
    keepPrefix: 6,
    explanation: "A string matching the format of an LLM provider secret key is served to clients, enabling anyone to spend against the account.",
    remediation: ROTATE,
  },
  {
    id: "secret.rpc-provider-key",
    title: "RPC provider API key embedded in frontend",
    re: /https:\/\/[a-z0-9.-]*(?:alchemy\.com\/v2|infura\.io\/v3|quiknode\.pro|alchemyapi\.io\/v2)\/([A-Za-z0-9_-]{16,})/,
    group: 1,
    severity: "Medium",
    confidence: "Medium",
    classification: "Likely",
    keepPrefix: 4,
    explanation:
      "An RPC provider key is embedded in client code. This is common for DApps, but unless the key is restricted (allowed origins, contract/method allowlists, rate limits) anyone can reuse it and exhaust or bill your quota.",
    remediation:
      "Restrict the key in the provider dashboard (allowed origins/domains, method allowlist, per-IP rate limits), or proxy RPC traffic through your backend. Rotate it if it has been abused.",
  },
  {
    id: "secret.jwt-literal",
    title: "Hardcoded JSON Web Token in frontend code",
    re: /["'`](eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})["'`]/,
    group: 1,
    severity: "Medium",
    confidence: "Medium",
    classification: "Likely",
    keepPrefix: 6,
    explanation:
      "A complete JWT is hardcoded in public code. Depending on the issuer this may be a long-lived bearer credential or service token usable by anyone. (Supabase/Firebase anon tokens are designed to be public — verify which this is.)",
    remediation: "Remove hardcoded tokens from client code. Issue short-lived tokens per session from the backend and revoke any long-lived token that was exposed.",
  },
  {
    id: "secret.generic-assignment",
    title: "Possible hardcoded secret in frontend code",
    re: /\b[\w$]*(?:client[_-]?secret|api[_-]?secret|secret[_-]?token|auth[_-]?secret|signing[_-]?secret|webhook[_-]?secret)[\w$]*["']?\s*[:=]\s*["'`]([A-Za-z0-9_\-+/=.]{16,})["'`]/i,
    group: 1,
    severity: "Medium",
    confidence: "Low",
    classification: "Heuristic",
    keepPrefix: 3,
    explanation: "A high-entropy string is assigned to a variable whose name suggests a server-side secret. This needs manual review — it may be a real credential or a harmless value.",
    remediation: "Confirm whether the value is a credential. If so, rotate it and move its use to the server.",
    validate: (v) => shannonEntropy(v) >= 3.5,
  },
];

type Hit = { rule: Rule; value: string; valueIndex: number; asset: import("../types").Asset; location: string };

export const checkSecrets: CheckFn = (ctx) => {
  // Pass 1: collect every secret value per asset so excerpts can redact all of them.
  const hits: Hit[] = [];
  const claimed = new Set<string>();
  const perAsset = new Map<string, Set<string>>();
  for (const rule of RULES) {
    for (const m of findAll(ctx.assets, rule.re)) {
      const value = m.match[rule.group ?? 0] ?? m.match[0];
      if (PLACEHOLDER.test(value)) continue;
      if (rule.validate && !rule.validate(value, m.asset.body, m.index)) continue;
      const claimKey = `${value}|${m.asset.url}`;
      if (claimed.has(claimKey)) continue; // a more specific rule already reported this value
      claimed.add(claimKey);
      if (!perAsset.has(m.asset.url)) perAsset.set(m.asset.url, new Set());
      perAsset.get(m.asset.url)!.add(value);
      hits.push({ rule, value, valueIndex: m.index + m.match[0].indexOf(value), asset: m.asset, location: m.location });
    }
  }
  // Pass 2: build findings; every excerpt redacts ALL secrets found in that asset.
  return hits.map(({ rule, value, valueIndex, asset, location }): RawFinding => ({
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    confidence: rule.confidence,
    classification: rule.classification,
    affected: asset.url.split("#")[0]!,
    evidence: [
      { label: "Redacted value", value: redactSecret(value, rule.keepPrefix), location },
      { label: "Code context (redacted)", value: excerpt(asset.body, valueIndex, value.length, [...perAsset.get(asset.url)!], rule.keepPrefix) },
    ],
    explanation: rule.explanation,
    impact: "Publicly served assets are cached by CDNs, browsers, archives and scrapers; a leaked credential should be assumed to be in attacker hands.",
    remediation: rule.remediation,
    references: ["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/", "https://cwe.mitre.org/data/definitions/798.html"],
  }));
};
