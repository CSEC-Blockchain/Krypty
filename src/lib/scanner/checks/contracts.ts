import type { ContractFact, Controller, RawFinding, ScanContext } from "../types";
import { shortAddress } from "../web3/abi";
import type { CheckFn } from "./util";

/**
 * Findings over read-only facts about contracts the DApp talks to. Facts come from public RPC reads
 * (eth_getCode, EIP-1967 storage slots, owner()) and Sourcify / Etherscan verification lookups.
 * Nothing here simulates or sends a transaction.
 */

const name = (c: ContractFact) => (c.label ? `${c.label} (${c.address})` : c.address);
const ctrl = (k?: Controller) =>
  !k ? "unknown" : k.type === "eoa" ? "a single key (EOA)" : k.type === "safe" ? `a Safe multisig (${k.threshold}-of-${k.owners})` : k.type === "contract" ? "another contract" : "unknown";

function factEvidence(c: ContractFact) {
  const lines = [
    `Chain: ${c.chainId}`,
    `Seen in: ${c.sources.slice(0, 4).join("; ")}`,
    `Has code: ${c.isContract === null ? "unknown" : c.isContract ? "yes" : "no"}`,
    `Verified source: ${c.verification.status}${c.verification.by.length ? ` (checked: ${c.verification.by.join(", ")})` : ""}${c.verification.name ? ` · ${c.verification.name}` : ""}`,
  ];
  if (c.proxy) lines.push(`Proxy: ${c.proxy.standard}${c.proxy.implementation ? ` → ${c.proxy.implementation}` : ""}${c.proxy.admin ? ` · admin ${c.proxy.admin} (${ctrl(c.proxy.adminController)})` : ""}`);
  if (c.owner) lines.push(`owner(): ${c.owner} (${ctrl(c.ownerController)})`);
  return { label: `On-chain facts for ${shortAddress(c.address)}`, value: lines.join("\n") };
}

export const checkContracts: CheckFn = (ctx: ScanContext) => {
  const f: RawFinding[] = [];
  const w = ctx.web3;
  const explicitChain = /switch|add/i.test(w.chainReason);
  const byAddr = new Map(w.contracts.map((c) => [c.address.toLowerCase(), c]));
  const etherscanChecked = (c: ContractFact) => c.verification.by.some((b) => /etherscan/i.test(b));

  // 1. A wallet request grants rights to an address that has no code (an EOA).
  const reported = new Set<string>();
  for (const d of w.decodedRequests) {
    for (const cp of d.counterparties) {
      if (!/spender|operator/i.test(cp.role)) continue;
      const fact = byAddr.get(cp.address.toLowerCase());
      if (!fact || fact.isContract !== false || reported.has(fact.address)) continue;
      reported.add(fact.address);
      f.push({
        ruleId: "contracts.spender-not-contract",
        title: `${cp.role.charAt(0).toUpperCase()}${cp.role.slice(1)} in a wallet request is not a contract on ${w.chainName}`,
        severity: "High",
        confidence: explicitChain ? "High" : "Medium",
        classification: "Likely",
        affected: fact.address,
        evidence: [
          { label: "Wallet request", value: `${d.method}: ${d.summary}` },
          factEvidence(fact),
          { label: "Chain used for lookup", value: `${w.chainName} (${w.chainId}) — ${w.chainReason}` },
        ],
        explanation: `The page asked the wallet to give ${cp.role} rights to ${fact.address}, but that address has no contract code on ${w.chainName}. Legitimate DApps approve routers or vaults, which are contracts; approving a plain wallet means one private key can move the user's tokens. This is how most approval drainers work.${explicitChain ? "" : " The chain was inferred, not stated by the page; if the DApp runs on another network the result may differ."}`,
        impact: "Whoever holds that key can transfer the approved tokens at any time.",
        remediation: "Approve only audited, verified contracts. If this is intentional (for example an OTC desk), explain it to users and limit the amount.",
      });
    }
  }

  for (const c of w.contracts) {
    if (c.isContract !== true) continue;

    // 2. Unverified source code.
    if (c.verification.status === "unverified") {
      const both = etherscanChecked(c);
      f.push({
        ruleId: "contracts.unverified",
        title: `Contract ${c.label ?? shortAddress(c.address)} has no verified source`,
        severity: c.origin === "wallet" ? "Medium" : "Low",
        confidence: both ? "High" : "Low",
        classification: both ? "Likely" : "Observation",
        affected: c.address,
        evidence: [factEvidence(c)],
        explanation: `No verified source code was found for ${name(c)} on ${both ? "Sourcify or Etherscan" : "Sourcify (Etherscan was not checked)"}. Users and auditors cannot read what the contract does.${both ? "" : " It may be verified on Etherscan only; treat this as an observation until confirmed."}`,
        impact: "Users interact with code nobody can review.",
        remediation: "Verify the contract on Sourcify and the chain's block explorer.",
      });
    }

    // 3. Upgradeable proxy controlled by a single key.
    if (c.proxy?.admin && c.proxy.adminController?.type === "eoa") {
      f.push({
        ruleId: "contracts.upgradeable-eoa-admin",
        title: `Upgradeable contract ${c.label ?? shortAddress(c.address)} is controlled by a single key`,
        severity: "Medium",
        confidence: "High",
        classification: "Likely",
        affected: c.address,
        evidence: [factEvidence(c)],
        explanation: `${name(c)} is an ${c.proxy.standard} proxy whose upgrade rights belong to ${c.proxy.admin}, an address with no code. One compromised key could replace the contract logic with anything, including code that drains approvals given to it.`,
        impact: "Single point of failure for every user who approved or deposited into this contract.",
        remediation: "Move upgrade rights to a multisig (for example a Safe) behind a timelock, and publish the setup.",
      });
    } else if (c.proxy?.admin && c.proxy.adminController?.type === "safe") {
      f.push({
        ruleId: "contracts.upgradeable-safe",
        title: `Upgradeable contract ${c.label ?? shortAddress(c.address)} is controlled by a ${c.proxy.adminController.threshold}-of-${c.proxy.adminController.owners} Safe`,
        severity: "Informational",
        confidence: "High",
        classification: "Observation",
        affected: c.address,
        evidence: [factEvidence(c)],
        explanation: `${name(c)} can be upgraded by a Safe multisig that needs ${c.proxy.adminController.threshold} of ${c.proxy.adminController.owners} signers. This is a reasonable setup; it is listed so users know the contract can change.`,
        impact: "Contract logic can change if the signers agree.",
        remediation: "Consider adding a timelock so users can react before upgrades take effect.",
      });
    }

    // 4. Privileged owner is a single key (only for contracts the DApp actually uses).
    if (c.owner && c.ownerController?.type === "eoa" && c.origin !== "bundle" && !(c.proxy?.admin && c.proxy.admin.toLowerCase() === c.owner.toLowerCase())) {
      f.push({
        ruleId: "contracts.owner-eoa",
        title: `Contract ${c.label ?? shortAddress(c.address)} is owned by a single key`,
        severity: "Low",
        confidence: "Medium",
        classification: "Observation",
        affected: c.address,
        evidence: [factEvidence(c)],
        explanation: `owner() on ${name(c)} returns ${c.owner}, which has no code. What the owner can do depends on the contract (pausing, fees, minting, withdrawals); Krypty did not analyse the owner's powers.`,
        impact: "Owner-only functions depend on one private key.",
        remediation: "Transfer ownership to a multisig, or renounce it if no admin functions are needed.",
      });
    }
  }
  return f;
};
