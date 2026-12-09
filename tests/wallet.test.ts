import { describe, expect, it } from "vitest";
import { checkWallet } from "@/lib/scanner/checks/wallet";
import { ctxWithScript, makeCtx } from "./helpers";

const ids = (c: ReturnType<typeof makeCtx>) => checkWallet(c).map((f) => f.ruleId);

describe("checkWallet static patterns", () => {
  it("flags eth_sign", () => {
    expect(ids(ctxWithScript(`provider.request({ method: "eth_sign", params: [addr, hash] })`))).toContain("wallet.eth-sign");
  });

  it("flags unlimited approval near approve", () => {
    expect(ids(ctxWithScript(`await token.approve(spender, ethers.MaxUint256);`))).toContain("wallet.unlimited-approval");
  });

  it("does not flag MaxUint256 far from approve", () => {
    const body = `const M = ethers.MaxUint256;` + " ".repeat(1500) + `token.approve(spender, amount);`;
    expect(ids(ctxWithScript(body))).not.toContain("wallet.unlimited-approval");
  });

  it("flags typed data domain without chainId, not with it", () => {
    const bad = `const domain = { name: "App", version: "1", verifyingContract: "0x1" };\nprovider.request({ method: "eth_signTypedData_v4", params: [a, d] });`;
    const good = `const domain = { name: "App", version: "1", chainId: 1, verifyingContract: "0x1" };\nprovider.request({ method: "eth_signTypedData_v4", params: [a, d] });`;
    expect(ids(ctxWithScript(bad))).toContain("wallet.typed-data-no-chainid");
    expect(ids(ctxWithScript(good))).not.toContain("wallet.typed-data-no-chainid");
  });

  it("flags window.ethereum without EIP-6963, not with it", () => {
    expect(ids(ctxWithScript(`const p = window.ethereum;`))).toContain("wallet.legacy-provider");
    const withDiscovery = `const p = window.ethereum; window.addEventListener("eip6963:announceProvider", () => {});`;
    expect(ids(ctxWithScript(withDiscovery))).not.toContain("wallet.legacy-provider");
  });

  it("flags missing chainChanged handling, not when both listeners exist", () => {
    const bad = `provider.request({ method: "eth_sendTransaction", params: [tx] }); provider.on("accountsChanged", f);`;
    const good = `${bad} provider.on("chainChanged", g);`;
    const f = checkWallet(ctxWithScript(bad)).find((x) => x.ruleId === "wallet.unguarded-chain");
    expect(f?.title).toContain("chainChanged");
    expect(ids(ctxWithScript(good))).not.toContain("wallet.unguarded-chain");
  });

  it("classifies every static-pattern finding as Heuristic", () => {
    const body = [
      `provider.request({ method: "eth_sign", params: [a, h] });`,
      `provider.request({ method: "personal_sign", params: [userInput, addr] });`,
      `const domain = { name: "A", version: "1" }; provider.request({ method: "eth_signTypedData_v4", params: [a, d] });`,
      `token.approve(spender, ethers.MaxUint256);`,
      `const p = window.ethereum;`,
    ].join("\n");
    const found = checkWallet(ctxWithScript(body));
    const rules = found.map((f) => f.ruleId);
    expect(rules).toEqual(
      expect.arrayContaining([
        "wallet.eth-sign",
        "wallet.personal-sign-dynamic",
        "wallet.typed-data-no-chainid",
        "wallet.unlimited-approval",
        "wallet.legacy-provider",
        "wallet.unguarded-chain",
      ]),
    );
    for (const f of found) expect(f.classification, f.ruleId).toBe("Heuristic");
  });
});

describe("checkWallet runtime observations", () => {
  it("flags eth_requestAccounts without gesture", () => {
    const c = makeCtx({ wallet: { calls: [{ method: "eth_requestAccounts", atMs: 120, userGesture: false }] } });
    const f = checkWallet(c).find((x) => x.ruleId === "wallet.runtime-connect-on-load");
    expect(f).toBeDefined();
    expect(f!.classification).toBe("Confirmed");
  });

  it("flags personal_sign without gesture as High", () => {
    const c = makeCtx({ wallet: { calls: [{ method: "personal_sign", atMs: 300, userGesture: false }] } });
    const f = checkWallet(c).find((x) => x.ruleId === "wallet.runtime-sign-on-load");
    expect(f?.severity).toBe("High");
  });

  it("does not flag calls made with a user gesture", () => {
    const c = makeCtx({
      wallet: { calls: [{ method: "eth_requestAccounts", atMs: 1, userGesture: true }, { method: "personal_sign", atMs: 2, userGesture: true }] },
    });
    expect(checkWallet(c)).toEqual([]);
  });
});
