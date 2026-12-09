import type { DecodedRequest, RawFinding, ScanContext, Severity } from "../types";

/**
 * Findings built from wallet requests the page actually made to Krypty's probe during the scan.
 * Each request was rejected by the probe, so nothing was signed or sent; the evidence is the decoded
 * request itself, which is why these are "Confirmed" (observed behaviour) rather than code heuristics.
 */
type Rule = { ruleId: string; title: string; severity: Severity; explanation: string; impact: string; remediation: string; references?: string[] };

const RULES: Record<string, Rule> = {
  "unlimited-approval": {
    ruleId: "wallet.decoded-unlimited-approval",
    title: "Wallet request asks for an unlimited token approval",
    severity: "Medium",
    explanation: "During the scan the page asked the wallet to approve a spender for an effectively unlimited token amount. If that spender is ever compromised or malicious, it can move all of the user's tokens at any time.",
    impact: "Full token balance exposed to the spender for as long as the approval stands.",
    remediation: "Approve only the amount needed for the current action, or use Permit2 with a short expiry. Show the spender and amount clearly before asking.",
    references: ["https://revoke.cash/learn/approvals/what-are-token-approvals"],
  },
  "approval-for-all": {
    ruleId: "wallet.decoded-approval-for-all",
    title: "Wallet request asks for setApprovalForAll",
    severity: "Medium",
    explanation: "During the scan the page asked the wallet to grant an operator control over every NFT in a collection. This is the most common permission abused by NFT drainers.",
    impact: "Every token in the collection can be transferred by the operator.",
    remediation: "Avoid collection-wide approvals where a per-token approval works. Name the operator and explain the scope before asking.",
  },
  "offchain-approval": {
    ruleId: "wallet.decoded-offchain-approval",
    title: "Off-chain permit signature grants a broad token approval",
    severity: "Medium",
    explanation: "During the scan the page asked for an EIP-2612 or Permit2 signature that grants an unlimited or long-lived allowance. Off-chain permits cost no gas, so users often sign them without the scrutiny they give transactions, and anyone holding the signature can submit it.",
    impact: "Token balance exposed to the permit spender without any on-chain transaction from the user.",
    remediation: "Request the exact amount needed with a short deadline (minutes, not years), and show the spender and amount before asking.",
  },
  "opaque-message": {
    ruleId: "wallet.decoded-blind-signing",
    title: "Page asks the wallet to sign an opaque hash",
    severity: "High",
    explanation: "During the scan the page called personal_sign with data the user cannot read (a 32-byte hash or non-text bytes). Users cannot tell what such a signature authorises, and blind-hash signing is a classic drainer technique.",
    impact: "Users may sign something that authorises actions they did not intend.",
    remediation: "Sign human-readable messages (EIP-4361 / SIWE) or structured EIP-712 typed data so the wallet can show what is being approved.",
  },
  "eth-sign": {
    ruleId: "wallet.decoded-eth-sign",
    title: "Page calls eth_sign at runtime",
    severity: "High",
    explanation: "During the scan the page called eth_sign, which signs a raw hash. That hash can be a valid transaction. Most wallets disable or loudly warn on eth_sign.",
    impact: "Users may sign a transaction or permit without knowing it.",
    remediation: "Replace eth_sign with EIP-712 typed data or SIWE messages.",
    references: ["https://support.metamask.io/privacy-and-security/what-is-eth_sign-and-why-is-it-a-risk/"],
  },
  "siwe-domain-mismatch": {
    ruleId: "wallet.decoded-siwe-domain-mismatch",
    title: "Sign-In with Ethereum message names a different domain",
    severity: "High",
    explanation: "During the scan the page asked the user to sign a SIWE (EIP-4361) message whose domain does not match the site. Wallets use the domain to warn about phishing; a mismatch either defeats that protection or means the login can be replayed on another site.",
    impact: "Phishing protection bypassed; signed login may be valid on another domain.",
    remediation: "Generate the SIWE message on the server with the exact domain the user is on, and verify the domain when checking the signature.",
    references: ["https://eips.ethereum.org/EIPS/eip-4361"],
  },
  "siwe-no-nonce": {
    ruleId: "wallet.decoded-siwe-no-nonce",
    title: "Sign-In with Ethereum message has no nonce",
    severity: "Medium",
    explanation: "During the scan the page asked the user to sign a SIWE message without a nonce. Without a server-issued, single-use nonce a captured signature can be replayed to log in as the user.",
    impact: "Replay of a captured login signature.",
    remediation: "Issue a random nonce from the server per login attempt, include it in the message, and reject reused nonces.",
    references: ["https://eips.ethereum.org/EIPS/eip-4361"],
  },
  "siwe-no-expiry": {
    ruleId: "wallet.decoded-siwe-no-expiry",
    title: "Sign-In with Ethereum message has no expiry",
    severity: "Low",
    explanation: "During the scan the page asked the user to sign a SIWE message with no Expiration Time. A leaked signature stays valid until the server rejects its nonce.",
    impact: "Longer window for replay of a leaked login signature.",
    remediation: "Add an Expiration Time a few minutes ahead and enforce it on the server.",
  },
  "chain-mismatch": {
    ruleId: "wallet.decoded-chain-mismatch",
    title: "Signature request targets a different chain than the wallet",
    severity: "Medium",
    explanation: "During the scan the page asked for a signature whose chain ID differs from the chain the wallet reported. Users are signing for a network they are not looking at.",
    impact: "Signatures valid on an unexpected network.",
    remediation: "Read eth_chainId right before signing and refuse, or switch chains, when it does not match the intended network.",
  },
  "no-chain-id": {
    ruleId: "wallet.decoded-typed-data-no-chainid",
    title: "Typed-data signature request has no chainId",
    severity: "Low",
    explanation: "During the scan the page asked for an EIP-712 signature whose domain has no chainId, so the same signature may be valid on every chain where the contract exists.",
    impact: "Cross-chain replay of signatures.",
    remediation: "Include chainId (and verifyingContract) in the EIP-712 domain.",
    references: ["https://eips.ethereum.org/EIPS/eip-712"],
  },
};

function evidenceFor(d: DecodedRequest, flagText: string) {
  const parts = [`${d.method} at +${d.atMs}ms${d.userGesture ? " (after a user action)" : " (no user action)"}`, d.summary, flagText];
  const fields = d.fields.slice(0, 6).map((f) => `${f.label}: ${f.value}`);
  return { label: "Decoded wallet request (rejected by probe)", value: [...parts, ...fields].join("\n") };
}

export function decodedWalletFindings(ctx: ScanContext): RawFinding[] {
  const out: RawFinding[] = [];
  const byFlag = new Map<string, { d: DecodedRequest; text: string }[]>();
  for (const d of ctx.web3.decodedRequests) {
    for (const fl of d.flags) {
      if (!RULES[fl.id]) continue;
      const list = byFlag.get(fl.id) ?? [];
      list.push({ d, text: fl.text });
      byFlag.set(fl.id, list);
    }
  }
  for (const [flag, hits] of byFlag) {
    const r = RULES[flag]!;
    out.push({
      ruleId: r.ruleId,
      title: r.title,
      severity: r.severity,
      confidence: "High",
      classification: "Confirmed",
      affected: ctx.finalUrl.href,
      evidence: hits.slice(0, 5).map((h) => evidenceFor(h.d, h.text)),
      explanation: `${r.explanation} Krypty's probe rejected the request, so nothing was signed or sent.`,
      impact: r.impact,
      remediation: r.remediation,
      references: r.references,
    });
  }
  return out;
}
