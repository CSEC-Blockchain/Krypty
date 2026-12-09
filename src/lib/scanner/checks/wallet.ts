import type { RawFinding, ScanContext } from "../types";
import { anyAssetMatches, findAll, snippet, type CheckFn } from "./util";
import { decodedWalletFindings } from "./wallet-decoded";

const SIGNING = new Set(["eth_sign", "personal_sign", "eth_signTypedData", "eth_signTypedData_v3", "eth_signTypedData_v4", "eth_sendTransaction", "wallet_sendCalls"]);
const CONNECT = new Set(["eth_requestAccounts", "wallet_requestPermissions", "enable"]);
const HEURISTIC_NOTE = "This is a static code-pattern observation, not proof of exploitability — the pattern may sit in an unused code path or a bundled library.";

export const checkWallet: CheckFn = (ctx: ScanContext) => {
  const f: RawFinding[] = [];
  const page = ctx.finalUrl.href;
  const assets = ctx.assets;

  // --- Runtime observations from the passive wallet probe (confirmed behaviour).
  const signNoGesture = ctx.wallet.calls.filter((c) => SIGNING.has(c.method) && !c.userGesture);
  if (signNoGesture.length) {
    f.push({
      ruleId: "wallet.runtime-sign-on-load",
      title: "Page requests a signature or transaction without user interaction",
      severity: "High",
      confidence: "High",
      classification: "Confirmed",
      affected: page,
      evidence: signNoGesture.slice(0, 10).map((c) => ({ label: "Observed provider call (no user gesture)", value: `${c.method} at +${c.atMs}ms` })),
      explanation: "While loading, the page asked the injected wallet provider to sign or send a transaction before the user clicked anything. Krypty's probe rejected the request. Unprompted signing requests train users to approve blindly and are a hallmark of drainer kits.",
      impact: "Users may approve unexpected signatures/transactions.",
      remediation: "Only request signatures/transactions in direct response to an explicit user action, with clear context about what is being signed.",
    });
  }
  const connectNoGesture = ctx.wallet.calls.filter((c) => CONNECT.has(c.method) && !c.userGesture);
  if (connectNoGesture.length) {
    f.push({
      ruleId: "wallet.runtime-connect-on-load",
      title: "Wallet connection requested on page load",
      severity: "Low",
      confidence: "High",
      classification: "Confirmed",
      affected: page,
      evidence: connectNoGesture.slice(0, 5).map((c) => ({ label: "Observed provider call (no user gesture)", value: `${c.method} at +${c.atMs}ms` })),
      explanation: "The page calls eth_requestAccounts (or equivalent) automatically, before the user chooses to connect. This is a UX/privacy anti-pattern and conditions users to accept wallet prompts reflexively.",
      impact: "Account exposure and prompt fatigue.",
      remediation: "Trigger wallet connection only from an explicit 'Connect wallet' action; use eth_accounts to silently check existing authorisation.",
    });
  }

  // --- Decoded runtime wallet requests (approvals, permits, blind signing, SIWE).
  f.push(...decodedWalletFindings(ctx));

  // --- eth_sign (blind signing of arbitrary hashes).
  const ethSign = findAll(assets, /method\s*:\s*["'`]eth_sign["'`]/);
  if (ethSign.length) {
    f.push({
      ruleId: "wallet.eth-sign",
      title: "Uses eth_sign (blind signing of arbitrary data)",
      severity: "High",
      confidence: "Medium",
      classification: "Heuristic",
      affected: ethSign[0]!.asset.url.split("#")[0]!,
      evidence: ethSign.slice(0, 5).map((m) => ({ label: "Code", value: snippet(m.asset.body, m.index, m.match[0].length), location: m.location })),
      explanation: `eth_sign signs a raw 32-byte hash that the user cannot interpret; a signed hash can be a valid transaction or permit. Most wallets disable or warn on it. ${HEURISTIC_NOTE}`,
      impact: "Users can be tricked into signing transactions or permits that drain funds.",
      remediation: "Replace eth_sign with EIP-712 typed data (eth_signTypedData_v4) or EIP-4361 (SIWE) messages via personal_sign.",
      references: ["https://support.metamask.io/privacy-and-security/what-is-eth_sign-and-why-is-it-a-risk/"],
    });
  }

  // --- personal_sign built from dynamic input.
  const ps = findAll(assets, /method\s*:\s*["'`]personal_sign["'`]\s*,\s*params\s*:\s*\[\s*([A-Za-z_$][\w$.]*)/);
  const psDynamic = ps.filter((m) => /input|user|param|query|msg|data|text|payload|body/i.test(m.match[1] ?? ""));
  if (psDynamic.length) {
    f.push({
      ruleId: "wallet.personal-sign-dynamic",
      title: "Signing request built from dynamic input",
      severity: "Medium",
      confidence: "Low",
      classification: "Heuristic",
      affected: psDynamic[0]!.asset.url.split("#")[0]!,
      evidence: psDynamic.slice(0, 5).map((m) => ({ label: "Code", value: snippet(m.asset.body, m.index, m.match[0].length), location: m.location })),
      explanation: `personal_sign is called with a message taken from a variable that appears to carry external input. If that input can be influenced (URL, API response, postMessage), users can be asked to sign attacker-chosen content. ${HEURISTIC_NOTE}`,
      impact: "Phishing signatures under the DApp's trusted UI.",
      remediation: "Construct sign-in/consent messages server-side or from a fixed template (EIP-4361), and never sign raw strings supplied by URL parameters or third parties.",
    });
  }

  // --- Typed data without chainId in domain.
  for (const m of findAll(assets, /eth_signTypedData(?:_v[34])?/).slice(0, 10)) {
    const win = m.asset.body.slice(Math.max(0, m.index - 1500), m.index + 1500);
    const domain = /domain\s*[:=]\s*\{([^{}]{0,600})\}/.exec(win);
    if (domain && !/chainId/.test(domain[1] ?? "")) {
      f.push({
        ruleId: "wallet.typed-data-no-chainid",
        title: "EIP-712 domain without chainId (cross-chain replay risk)",
        severity: "Medium",
        confidence: "Medium",
        classification: "Heuristic",
        affected: m.asset.url.split("#")[0]!,
        evidence: [{ label: "EIP-712 domain", value: `{${(domain[1] ?? "").replace(/\s+/g, " ").trim()}}`, location: m.location }],
        explanation: `Typed-data signatures whose domain omits chainId can be replayed on another chain where the same contract is deployed. ${HEURISTIC_NOTE}`,
        impact: "Signature replay across networks.",
        remediation: "Include chainId (and verifyingContract) in every EIP-712 domain, and verify them on-chain.",
        references: ["https://eips.ethereum.org/EIPS/eip-712"],
      });
      break;
    }
  }

  // --- Unlimited token approvals.
  const maxApprove = findAll(assets, /MaxUint256|MAX_UINT256|maxUint256|2\s*\*\*\s*256\s*-\s*1|0x[fF]{64}|type\(uint256\)\.max|constants\.MaxUint256/).filter((m) =>
    /\bapprove\b|increaseAllowance|setApprovalForAll/.test(m.asset.body.slice(Math.max(0, m.index - 500), m.index + 500)),
  );
  if (maxApprove.length) {
    f.push({
      ruleId: "wallet.unlimited-approval",
      title: "Unlimited token approval pattern",
      severity: "Medium",
      confidence: "Medium",
      classification: "Heuristic",
      affected: maxApprove[0]!.asset.url.split("#")[0]!,
      evidence: maxApprove.slice(0, 5).map((m) => ({ label: "Code", value: snippet(m.asset.body, m.index, m.match[0].length), location: m.location })),
      explanation: `The frontend appears to request max-uint256 allowances. If the spender contract is later compromised or upgraded maliciously, every user's full balance is at risk. ${HEURISTIC_NOTE}`,
      impact: "Unbounded loss on spender compromise.",
      remediation: "Request exact-amount approvals by default (optionally let users opt into larger limits), or use Permit2 with expiring, amount-bounded permits.",
    });
  }

  // --- Provider handling.
  const usesWindowEthereum = findAll(assets, /window\.ethereum\b/);
  if (usesWindowEthereum.length && !anyAssetMatches(assets, /eip6963|EIP6963|announceProvider/)) {
    f.push({
      ruleId: "wallet.legacy-provider",
      title: "Relies on window.ethereum without EIP-6963 provider discovery",
      severity: "Low",
      confidence: "Medium",
      classification: "Heuristic",
      affected: usesWindowEthereum[0]!.asset.url.split("#")[0]!,
      evidence: usesWindowEthereum.slice(0, 3).map((m) => ({ label: "Code", value: snippet(m.asset.body, m.index, m.match[0].length), location: m.location })),
      explanation: `With several wallet extensions installed, whichever injects last owns window.ethereum. A malicious or compromised extension can hijack the provider and present its own signing prompts. ${HEURISTIC_NOTE}`,
      impact: "Provider hijacking / wrong-wallet signing.",
      remediation: "Discover wallets via EIP-6963 (eip6963:requestProvider / announceProvider) and let the user choose the provider explicitly.",
      references: ["https://eips.ethereum.org/EIPS/eip-6963"],
    });
  }

  // --- Chain / account change handling.
  const walletCode = findAll(assets, /wallet_switchEthereumChain|eth_sendTransaction|eth_signTypedData|chainId\s*(?:===?|!==?)\s*(?:0x[0-9a-f]+|\d+)|EXPECTED_CHAIN_ID|CHAIN_ID\s*=\s*\d+/i);
  const handlesChain = anyAssetMatches(assets, /chainChanged/);
  const handlesAccounts = anyAssetMatches(assets, /accountsChanged/);
  if (walletCode.length && (!handlesChain || !handlesAccounts)) {
    const missing = [!handlesChain && "chainChanged", !handlesAccounts && "accountsChanged"].filter(Boolean).join(" and ");
    f.push({
      ruleId: "wallet.unguarded-chain",
      title: `Chain assumptions without ${missing} handling`,
      severity: "Medium",
      confidence: "Low",
      classification: "Heuristic",
      affected: walletCode[0]!.asset.url.split("#")[0]!,
      evidence: [
        ...walletCode.slice(0, 3).map((m) => ({ label: "Chain-dependent code", value: snippet(m.asset.body, m.index, m.match[0].length), location: m.location })),
        { label: "Missing listener(s)", value: `No '${missing}' handler found in ${assets.length} analysed assets` },
      ],
      explanation: `The code makes chain- or account-dependent decisions but never listens for the wallet changing network or account. Users who switch networks mid-session may sign transactions for the wrong chain or the wrong account. ${HEURISTIC_NOTE}`,
      impact: "Transactions/signatures on unintended networks or accounts.",
      remediation: "Subscribe to chainChanged and accountsChanged, re-validate eth_chainId immediately before every signature/transaction, and block actions on unsupported chains.",
    });
  }
  return f;
};
