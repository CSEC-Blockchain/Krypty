import type { DecodedRequest, WalletCall } from "../types";
import {
  MAX_UINT160,
  MAX_UINT48,
  decodeCalldata,
  formatAmount,
  hexToUtf8,
  isAddress,
  isUnlimited,
  labelFor,
  parseBig,
  shortAddress,
  toChecksumAddress,
} from "./abi";

/**
 * The account the wallet probe hands to a page when it asks to connect. Clearly synthetic:
 * the hex spells "Kryptyprobe" followed by zeros. It holds no key, so nothing can ever be
 * signed for it, and the probe rejects every signing request regardless.
 */
export const SYNTHETIC_ACCOUNT = "0x4b727970747970726f6265000000000000000000";

const CONNECT = new Set(["eth_requestAccounts", "wallet_requestPermissions", "enable"]);
const CHAIN = new Set(["wallet_switchEthereumChain", "wallet_addEthereumChain"]);
const TYPED = new Set(["eth_signTypedData", "eth_signTypedData_v3", "eth_signTypedData_v4"]);
const LONG_LIVED_SECONDS = 30 * 24 * 3600;

type Json = unknown;
type Ctx = { pageHost: string; chainId: number; nowSec: number };

function parseParams(call: WalletCall): Json[] {
  if (!call.params) return [];
  try {
    const p = JSON.parse(call.params) as Json;
    return Array.isArray(p) ? p : [p];
  } catch {
    return [];
  }
}

const obj = (v: Json): Record<string, Json> | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, Json>) : null);
const str = (v: Json): string | undefined => (typeof v === "string" ? v : typeof v === "number" ? String(v) : undefined);
const addr = (v: Json): string | undefined => (isAddress(v) ? toChecksumAddress(v) : undefined);
const named = (a: string) => (labelFor(a) ? `${labelFor(a)} (${shortAddress(a)})` : a);

function base(call: WalletCall, kind: DecodedRequest["kind"], summary: string): DecodedRequest {
  return { method: call.method, atMs: call.atMs, userGesture: call.userGesture, kind, summary, fields: [], counterparties: [], flags: [] };
}

function deadlineText(sec: bigint | null, nowSec: number, max: bigint): { text: string; longLived: boolean } {
  if (sec === null) return { text: "not set", longLived: false };
  if (sec >= max / 2n) return { text: "never expires", longLived: true };
  const n = Number(sec);
  const days = Math.round((n - nowSec) / 86400);
  const date = new Date(n * 1000).toISOString().slice(0, 10);
  return { text: `${date} (${days >= 0 ? `in ${days} days` : `${-days} days ago`})`, longLived: n - nowSec > LONG_LIVED_SECONDS };
}

/* -------------------------------------------------------------- transactions */

function decodeTx(tx: Record<string, Json>, out: DecodedRequest, ctx: Ctx, prefix = "") {
  const to = addr(tx.to);
  const value = parseBig(tx.value) ?? 0n;
  const call = decodeCalldata(tx.data ?? tx.input);
  out.fields.push({ label: `${prefix}To`, value: to ? named(to) : "— (contract creation)" });
  if (value > 0n) out.fields.push({ label: `${prefix}Native value (wei)`, value: value.toString() });
  if (!to) out.flags.push({ id: "contract-creation", text: "Deploys a new contract." });

  if (!call) {
    if (value > 0n && to) {
      out.counterparties.push({ role: "recipient of native value", address: to });
      out.summary = `Send ${value.toString()} wei of the native coin to ${named(to)}.`;
    }
    return;
  }
  out.fields.push({ label: `${prefix}Function`, value: call.name ? `${call.name} (${call.selector})` : `unknown (${call.selector})` });
  for (const a of call.args) out.fields.push({ label: `${prefix}${a.name}`, value: a.raw !== undefined ? formatAmount(a.raw) : a.type === "address" ? named(a.value) : a.value });
  const arg = (n: string) => call.args.find((a) => a.name === n);
  const token = to ? named(to) : "the token";

  switch (call.name) {
    case "approve":
    case "increaseAllowance": {
      const spender = arg(call.name === "approve" ? "spender" : "spender")?.value;
      const amount = arg(call.name === "approve" ? "amount" : "addedValue")?.raw ?? 0n;
      if (spender) out.counterparties.push({ role: "approved spender", address: spender });
      out.summary = `Approve ${spender ? named(spender) : "a spender"} to spend ${formatAmount(amount)} of ${token}.`;
      if (isUnlimited(amount)) out.flags.push({ id: "unlimited-approval", text: "Grants an unlimited token allowance." });
      break;
    }
    case "setApprovalForAll": {
      const operator = arg("operator")?.value;
      const approved = arg("approved")?.value === "true";
      if (operator && approved) out.counterparties.push({ role: "operator for all NFTs", address: operator });
      out.summary = approved
        ? `Give ${operator ? named(operator) : "an operator"} control of every NFT in the ${token} collection.`
        : `Revoke operator ${operator ? named(operator) : ""} for ${token}.`;
      if (approved) out.flags.push({ id: "approval-for-all", text: "Grants control of the whole NFT collection." });
      break;
    }
    case "approve (Permit2)": {
      const spender = arg("spender")?.value;
      const amount = arg("amount")?.raw ?? 0n;
      const exp = deadlineText(arg("expiration")?.raw ?? null, ctx.nowSec, MAX_UINT48);
      if (spender) out.counterparties.push({ role: "Permit2 spender", address: spender });
      out.summary = `Through Permit2, allow ${spender ? named(spender) : "a spender"} to move ${formatAmount(amount, MAX_UINT160)} of ${arg("token") ? named(arg("token")!.value) : "a token"}, expiring ${exp.text}.`;
      if (isUnlimited(amount, MAX_UINT160)) out.flags.push({ id: "unlimited-approval", text: "Grants an unlimited Permit2 allowance." });
      if (exp.longLived) out.flags.push({ id: "long-lived", text: `Allowance lasts a long time (${exp.text}).` });
      break;
    }
    case "transfer":
    case "transferFrom":
    case "safeTransferFrom": {
      const recipient = arg("to")?.value;
      if (recipient) out.counterparties.push({ role: "token recipient", address: recipient });
      out.summary = `Transfer ${arg("amount")?.raw !== undefined ? formatAmount(arg("amount")!.raw!) : `token #${arg("tokenId")?.value ?? "?"}`} of ${token} to ${recipient ? named(recipient) : "a recipient"}.`;
      break;
    }
    case null:
      out.summary = `Call an unrecognised function (${call.selector}) on ${to ? named(to) : "a contract"}.`;
      out.flags.push({ id: "unknown-function", text: "Krypty could not decode the function being called." });
      break;
    default:
      out.summary = `Call ${call.name}() on ${to ? named(to) : "a contract"}.`;
  }
  if (value > 0n && to) out.counterparties.push({ role: "recipient of native value", address: to });
}

/* -------------------------------------------------------------- typed data */

function decodeTyped(params: Json[], out: DecodedRequest, ctx: Ctx) {
  let data: Record<string, Json> | null = null;
  for (const p of params) {
    const candidate = typeof p === "string" ? (() => { try { return JSON.parse(p) as Json; } catch { return null; } })() : p;
    const o = obj(candidate);
    if (o && (o.domain || o.message || o.types)) data = o;
  }
  if (!data) {
    out.summary = "Sign structured (EIP-712) data that Krypty could not parse.";
    return;
  }
  const domain = obj(data.domain) ?? {};
  const message = obj(data.message) ?? {};
  const primary = str(data.primaryType) ?? "unknown";
  const verifying = addr(domain.verifyingContract);
  const domainChain = parseBig(domain.chainId);
  out.fields.push({ label: "Primary type", value: primary });
  out.fields.push({ label: "Domain", value: `${str(domain.name) ?? "unnamed"}${str(domain.version) ? ` v${str(domain.version)}` : ""}` });
  out.fields.push({ label: "Verifying contract", value: verifying ? named(verifying) : "— (not set)" });
  out.fields.push({ label: "Domain chain ID", value: domainChain !== null ? domainChain.toString() : "— (not set)" });
  if (domainChain === null) out.flags.push({ id: "no-chain-id", text: "The EIP-712 domain has no chainId, so the signature could be replayed on another chain." });
  else if (Number(domainChain) !== ctx.chainId) out.flags.push({ id: "chain-mismatch", text: `Domain chainId ${domainChain} differs from the connected chain (${ctx.chainId}).` });
  if (!verifying) out.flags.push({ id: "no-verifying-contract", text: "The EIP-712 domain has no verifyingContract." });

  const spender = addr(message.spender);
  if (primary === "Permit" && spender) {
    const value = parseBig(message.value) ?? 0n;
    const dl = deadlineText(parseBig(message.deadline), ctx.nowSec, (1n << 256n) - 1n);
    out.counterparties.push({ role: "permit spender", address: spender });
    out.fields.push({ label: "Spender", value: named(spender) }, { label: "Value", value: formatAmount(value) }, { label: "Deadline", value: dl.text });
    out.summary = `Sign a gasless permit letting ${named(spender)} spend ${formatAmount(value)} of ${verifying ? named(verifying) : "a token"} (deadline: ${dl.text}).`;
    if (isUnlimited(value)) out.flags.push({ id: "unlimited-approval", text: "The permit grants an unlimited allowance." });
    if (dl.longLived) out.flags.push({ id: "long-lived", text: `The permit stays valid a long time (${dl.text}).` });
    out.flags.push({ id: "offchain-approval", text: "An off-chain permit: no transaction is shown to the user, but the signature can be submitted by anyone to move funds." });
    return;
  }
  if (/^Permit(Single|Batch|TransferFrom|WitnessTransferFrom|BatchTransferFrom)$/.test(primary)) {
    const details = Array.isArray(message.details) ? message.details.map(obj) : [obj(message.details) ?? obj(message.permitted)];
    const permitted = Array.isArray(message.permitted) ? message.permitted.map(obj) : [];
    const items = [...details, ...permitted].filter(Boolean) as Record<string, Json>[];
    if (spender) out.counterparties.push({ role: "Permit2 spender", address: spender });
    let unlimited = false;
    let longLived = false;
    items.slice(0, 5).forEach((d, i) => {
      const amount = parseBig(d.amount) ?? 0n;
      const exp = deadlineText(parseBig(d.expiration), ctx.nowSec, MAX_UINT48);
      unlimited ||= isUnlimited(amount, MAX_UINT160);
      longLived ||= exp.longLived;
      out.fields.push({ label: `Token ${i + 1}`, value: `${addr(d.token) ? named(addr(d.token)!) : "?"} · amount ${formatAmount(amount, MAX_UINT160)}${d.expiration !== undefined ? ` · expires ${exp.text}` : ""}` });
    });
    out.summary = `Sign a Permit2 ${primary} letting ${spender ? named(spender) : "a spender"} move ${items.length} token${items.length === 1 ? "" : "s"}.`;
    if (unlimited) out.flags.push({ id: "unlimited-approval", text: "The Permit2 signature grants an unlimited amount." });
    if (longLived) out.flags.push({ id: "long-lived", text: "The Permit2 allowance stays valid a long time." });
    out.flags.push({ id: "offchain-approval", text: "An off-chain approval: the signature alone can be used to move tokens." });
    return;
  }
  if (primary === "OrderComponents") {
    const offer = Array.isArray(message.offer) ? message.offer.length : 0;
    const recipients = new Set((Array.isArray(message.consideration) ? message.consideration : []).map((c) => addr(obj(c)?.recipient)).filter(Boolean) as string[]);
    recipients.forEach((r) => out.counterparties.push({ role: "order consideration recipient", address: r }));
    out.summary = `Sign a marketplace order offering ${offer} item${offer === 1 ? "" : "s"} with ${recipients.size} payment recipient${recipients.size === 1 ? "" : "s"}.`;
    out.flags.push({ id: "marketplace-order", text: "A signed marketplace listing; anyone can fill it once signed." });
    return;
  }
  out.summary = `Sign ${primary} typed data for ${str(domain.name) ?? "an unnamed domain"}.`;
}

/* -------------------------------------------------------------- messages */

function decodePersonal(params: Json[], out: DecodedRequest, ctx: Ctx) {
  // personal_sign is [message, address]; some libraries swap the order.
  const raw = params.map(str).find((p) => p !== undefined && !isAddress(p)) ?? "";
  const isHex = /^0x[0-9a-fA-F]*$/.test(raw);
  const text = isHex ? hexToUtf8(raw) : raw;
  if (text === null) {
    out.kind = "blind-hash";
    const bytes = (raw.length - 2) / 2;
    out.summary = `Sign ${bytes} bytes of opaque binary data that cannot be shown to the user as text.`;
    out.fields.push({ label: "Payload", value: raw.length > 80 ? `${raw.slice(0, 80)}…` : raw });
    out.flags.push({ id: "opaque-message", text: bytes === 32 ? "The payload is exactly 32 bytes, the size of a hash: this is blind signing." : "The payload is not readable text." });
    return;
  }
  const preview = text.length > 400 ? `${text.slice(0, 400)}…` : text;
  out.fields.push({ label: "Message", value: preview });
  const siwe = text.match(/^(?:(?:https?):\/\/)?([^\s]+) wants you to sign in with your Ethereum account/m);
  if (siwe) {
    const domain = siwe[1]!.replace(/^https?:\/\//, "");
    out.summary = `Sign in with Ethereum to ${domain}.`;
    const host = domain.split("/")[0]!.toLowerCase();
    if (host !== ctx.pageHost.toLowerCase()) out.flags.push({ id: "siwe-domain-mismatch", text: `The sign-in message names ${host}, but the page is ${ctx.pageHost}.` });
    if (!/^Nonce:\s*\S{8,}/m.test(text)) out.flags.push({ id: "siwe-no-nonce", text: "The sign-in message has no nonce (or a very short one), so a captured signature can be replayed." });
    if (!/^Expiration Time:/m.test(text)) out.flags.push({ id: "siwe-no-expiry", text: "The sign-in message has no expiration time." });
    const chain = text.match(/^Chain ID:\s*(\d+)/m);
    if (chain && Number(chain[1]) !== ctx.chainId) out.flags.push({ id: "chain-mismatch", text: `The message says chain ${chain[1]}, the wallet is on ${ctx.chainId}.` });
    return;
  }
  out.summary = `Sign a text message: "${preview.slice(0, 80)}${preview.length > 80 ? "…" : ""}"`;
}

/* -------------------------------------------------------------- entry point */

export function decodeWalletCall(call: WalletCall, pageHost: string, chainId = 1, nowSec = Math.floor(Date.now() / 1000)): DecodedRequest {
  const ctx: Ctx = { pageHost, chainId, nowSec };
  const params = parseParams(call);
  const m = call.method;

  if (CONNECT.has(m)) return base(call, "connect", "Ask to connect a wallet. Krypty answered with its synthetic test account.");
  if (CHAIN.has(m)) {
    const id = parseBig(obj(params[0])?.chainId);
    const out = base(call, "chain", `Ask the wallet to ${m === "wallet_addEthereumChain" ? "add" : "switch to"} chain ${id !== null ? id.toString() : "?"}.`);
    if (id !== null) out.fields.push({ label: "Chain ID", value: id.toString() });
    const rpc = obj(params[0])?.rpcUrls;
    if (Array.isArray(rpc)) out.fields.push({ label: "RPC URLs", value: rpc.slice(0, 3).map(String).join(", ") });
    return out;
  }
  if (m === "eth_sendTransaction" || m === "wallet_sendCalls") {
    const out = base(call, "transaction", "Send a transaction.");
    const p0 = obj(params[0]) ?? {};
    const calls = m === "wallet_sendCalls" && Array.isArray(p0.calls) ? (p0.calls.map(obj).filter(Boolean) as Record<string, Json>[]) : [p0];
    calls.slice(0, 5).forEach((c, i) => decodeTx(c, out, ctx, calls.length > 1 ? `Call ${i + 1} · ` : ""));
    if (calls.length > 1) out.summary = `Send a batch of ${calls.length} calls. First: ${out.summary}`;
    return out;
  }
  if (TYPED.has(m)) {
    const out = base(call, "typed-data", "Sign structured (EIP-712) data.");
    decodeTyped(params, out, ctx);
    return out;
  }
  if (m === "personal_sign") {
    const out = base(call, "message", "Sign a message.");
    decodePersonal(params, out, ctx);
    return out;
  }
  if (m === "eth_sign") {
    const out = base(call, "blind-hash", "Sign a raw hash with eth_sign: the user cannot see what it authorises.");
    const hash = params.map(str).find((p) => p && !isAddress(p));
    if (hash) out.fields.push({ label: "Hash", value: hash.slice(0, 80) });
    out.flags.push({ id: "eth-sign", text: "eth_sign signs an arbitrary hash, which can be a transaction or a permit." });
    return out;
  }
  if (/^(eth_|net_|web3_)/.test(m)) {
    const out = base(call, "read", `Read-only request (${m}).`);
    const to = addr(obj(params[0])?.to);
    if (to) {
      out.fields.push({ label: "To", value: named(to) });
      out.counterparties.push({ role: "read target", address: to });
    }
    return out;
  }
  return base(call, "other", `Wallet method ${m}.`);
}

/** Requests worth showing to a person: everything except routine reads. */
export function isNoteworthy(d: DecodedRequest): boolean {
  return d.kind !== "read";
}
