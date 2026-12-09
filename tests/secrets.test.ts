import { describe, expect, it } from "vitest";
import { checkSecrets } from "@/lib/scanner/checks/secrets";
import { normalizeFindings } from "@/lib/scanner/findings";
import { ctxWithScript } from "./helpers";

// Every fake secret is assembled at runtime so no contiguous secret literal exists in this file.
const AWS_ID = "AKIA" + "TESTTESTTESTTEST";
const AWS_SECRET = "aB3dE5gH7j" + "K9mN1pQ3sT" + "5vW7yZ9bC1" + "dE3fG5hJ7k";
const ETH_HEX = "4c0883a69102937d" + "6231471b5dbb6204" + "fe512961708279f0" + "a1b2c3d4e5f60789";
const PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "BKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj" + "MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3S";
const PEM = "-----BEGIN PRIVATE " + "KEY-----\n" + PEM_BODY + "\n-----END PRIVATE " + "KEY-----";
const STRIPE = "sk_live_" + "51Hx7Kq2Lp9Zt4Vb8Nc3Wd6Y";
const GH = "ghp_" + "aB3dE5gH7j" + "K9mN1pQ3sT" + "5vW7yZ9bC1" + "dE3fG5";
const RPC_KEY = "q8Zk3Vn5Rt7Yp2Lm" + "9Xc4Hd6Bw1Sj0Fa";
const RPC_URL = "https://eth-mainnet.g.alchemy.com/v2/" + RPC_KEY;
const JWT = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcDEF123_-xyzXYZ456";

function scan(body: string) {
  const raw = checkSecrets(ctxWithScript(body));
  return normalizeFindings("secrets", raw);
}

/** Asserts exactly-the-expected rule fired and no raw secret leaks anywhere in the serialized finding. */
function expectDetected(body: string, ruleId: string, ...rawSecrets: string[]) {
  const findings = scan(body);
  const hit = findings.filter((f) => f.ruleId === ruleId);
  expect(hit.length).toBeGreaterThanOrEqual(1);
  for (const f of findings) {
    const json = JSON.stringify(f);
    for (const s of rawSecrets) expect(json, `${f.ruleId} leaked raw secret`).not.toContain(s);
  }
  return hit[0]!;
}

describe("checkSecrets positives", () => {
  it("detects AWS access key id", () => {
    const f = expectDetected(`const k = "${AWS_ID}";`, "secret.aws-access-key", AWS_ID);
    expect(f.severity).toBe("High");
    expect(f.classification).toBe("Confirmed");
  });

  it("detects AWS secret access key", () => {
    const f = expectDetected(`const cfg = { aws_secret_access_key: "${AWS_SECRET}" };`, "secret.aws-secret-key", AWS_SECRET);
    expect(f.severity).toBe("Critical");
  });

  it("detects Ethereum private key assigned to DEPLOYER_PRIVATE_KEY", () => {
    const f = expectDetected(`const DEPLOYER_PRIVATE_KEY = "0x${ETH_HEX}";`, "secret.eth-private-key", ETH_HEX);
    expect(f.severity).toBe("Critical");
  });

  it("detects Ethereum private key in privateKey: property", () => {
    expectDetected(`const w = new Wallet({ privateKey: "0x${ETH_HEX}" });`, "secret.eth-private-key", ETH_HEX);
  });

  it("detects PEM private key", () => {
    const f = expectDetected(`const pem = \`${PEM}\`;`, "secret.pem-private-key", PEM_BODY, PEM_BODY.slice(0, 32));
    expect(f.severity).toBe("Critical");
  });

  it("detects Stripe live key", () => {
    const f = expectDetected(`stripe("${STRIPE}")`, "secret.stripe-live", STRIPE, STRIPE.slice(8));
    expect(f.severity).toBe("Critical");
  });

  it("detects GitHub token", () => {
    expectDetected(`headers: { Authorization: "token ${GH}" }`, "secret.github-token", GH);
  });

  it("detects RPC alchemy URL key", () => {
    const f = expectDetected(`const rpc = "${RPC_URL}";`, "secret.rpc-provider-key", RPC_KEY);
    expect(f.severity).toBe("Medium");
  });

  it("detects JWT literal", () => {
    expectDetected(`const t = "${JWT}";`, "secret.jwt-literal", JWT, "eyJzdWIiOiIxMjM0NTY3ODkwIn0");
  });

  // Regression: excerpts must redact ALL secrets in the asset, not only the finding's own value —
  // neighbouring secrets in minified bundles previously leaked through the context window.
  it("redacts every secret even when several are present in one asset", () => {
    const body = [`k="${AWS_ID}"`, `DEPLOYER_PRIVATE_KEY="0x${ETH_HEX}"`, `s="${STRIPE}"`, `g="${GH}"`, `j="${JWT}"`].join(";\n");
    const findings = scan(body);
    expect(findings.length).toBeGreaterThanOrEqual(5);
    const json = JSON.stringify(findings);
    for (const s of [AWS_ID, ETH_HEX, STRIPE, GH, JWT]) expect(json).not.toContain(s);
  });
});

describe("checkSecrets negatives", () => {
  const none = (body: string) => expect(scan(body)).toEqual([]);

  it("ignores placeholder values", () => {
    none(`const apiKey = "your_api_key"; const client_secret = "your_api_key_goes_here";`);
    none(`const aws_secret_access_key = "${"x".repeat(40)}";`);
    none(`const PRIVATE_KEY = "0x${"0".repeat(64)}";`);
  });

  it("ignores a bare 64-hex tx hash not assigned to a key-like name", () => {
    none(`const txHash = "0x${ETH_HEX}"; waitForTransaction("${ETH_HEX}");`);
  });

  it("ignores WalletConnect projectId (32 hex)", () => {
    none(`createWeb3Modal({ projectId: "${ETH_HEX.slice(0, 32)}" });`);
  });

  it("ignores contract addresses", () => {
    none(`const TOKEN = "0x${ETH_HEX.slice(0, 40)}";`);
  });

  it("ignores low-entropy 0x + 'f'*64", () => {
    const ff = "0x" + "f".repeat(64);
    none(`const MAX = "${ff}";`);
    none(`const privateKey = "${ff}";`);
  });
});
