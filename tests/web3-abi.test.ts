import { describe, expect, it } from "vitest";
import {
  MAX_UINT256,
  decodeCalldata,
  formatAmount,
  hasValidChecksum,
  hexToUtf8,
  isAddress,
  isUnlimited,
  parseBig,
  toChecksumAddress,
} from "@/lib/scanner/web3/abi";

// EIP-55 reference vector.
const REF = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const word = (hex: string) => hex.replace(/^0x/, "").padStart(64, "0");

describe("address helpers", () => {
  it("checksums the EIP-55 reference vector", () => {
    expect(toChecksumAddress(REF.toLowerCase())).toBe(REF);
    expect(toChecksumAddress(REF.toUpperCase().replace("0X", "0x"))).toBe(REF);
  });

  it("isAddress accepts 40-hex addresses only", () => {
    expect(isAddress(REF)).toBe(true);
    expect(isAddress(REF.toLowerCase())).toBe(true);
    expect(isAddress("0x1234")).toBe(false);
    expect(isAddress(`${REF}00`)).toBe(false);
    expect(isAddress("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")).toBe(false);
    expect(isAddress(`0x${"g".repeat(40)}`)).toBe(false);
    expect(isAddress(42)).toBe(false);
    expect(isAddress(null)).toBe(false);
  });

  it("hasValidChecksum is true only for a correct mixed-case address", () => {
    expect(hasValidChecksum(REF)).toBe(true);
    // One letter flipped in case.
    expect(hasValidChecksum(REF.replace("aAeb", "AAeb"))).toBe(false);
    // All-lowercase / all-uppercase carry no checksum.
    expect(hasValidChecksum(REF.toLowerCase())).toBe(false);
    expect(hasValidChecksum(`0x${REF.slice(2).toUpperCase()}`)).toBe(false);
  });
});

describe("decodeCalldata", () => {
  const spender = "0xbad0bad0bad0bad0bad0bad0bad0bad0bad0bad0";

  it("decodes approve(spender, max)", () => {
    const data = `0x095ea7b3${word(spender)}${"f".repeat(64)}`;
    const d = decodeCalldata(data)!;
    expect(d.name).toBe("approve");
    expect(d.selector).toBe("0x095ea7b3");
    expect(d.args[0]).toMatchObject({ name: "spender", value: toChecksumAddress(spender) });
    expect(d.args[1]!.raw).toBe(MAX_UINT256);
  });

  it("decodes setApprovalForAll bool", () => {
    const yes = decodeCalldata(`0xa22cb465${word(spender)}${word("1")}`)!;
    const no = decodeCalldata(`0xa22cb465${word(spender)}${word("0")}`)!;
    expect(yes.args[1]!.value).toBe("true");
    expect(no.args[1]!.value).toBe("false");
  });

  it("reports unknown selectors without guessing", () => {
    expect(decodeCalldata("0xdeadbeef")).toEqual({ selector: "0xdeadbeef", name: null, args: [] });
  });

  it("returns null for non-calldata", () => {
    expect(decodeCalldata(undefined)).toBeNull();
    expect(decodeCalldata("0x")).toBeNull();
    expect(decodeCalldata("0x12")).toBeNull();
    expect(decodeCalldata("not hex")).toBeNull();
  });

  it("skips truncated arguments instead of throwing", () => {
    const d = decodeCalldata(`0x095ea7b3${word(spender)}`)!;
    expect(d.args).toHaveLength(1);
  });
});

describe("amounts", () => {
  it("isUnlimited uses half of the max as threshold", () => {
    expect(isUnlimited(MAX_UINT256)).toBe(true);
    expect(isUnlimited(MAX_UINT256 / 2n)).toBe(true);
    expect(isUnlimited(MAX_UINT256 / 2n - 1n)).toBe(false);
    expect(isUnlimited(1000n)).toBe(false);
  });

  it("formatAmount prints unlimited or the decimal value", () => {
    expect(formatAmount(MAX_UINT256)).toBe("unlimited");
    expect(formatAmount(123456n)).toBe("123456");
  });

  it("parseBig handles hex, decimal and junk", () => {
    expect(parseBig("0x10")).toBe(16n);
    expect(parseBig("42")).toBe(42n);
    expect(parseBig(7)).toBe(7n);
    expect(parseBig(5n)).toBe(5n);
    expect(parseBig("abc")).toBeNull();
    expect(parseBig(Number.NaN)).toBeNull();
    expect(parseBig({})).toBeNull();
  });
});

describe("hexToUtf8", () => {
  it("decodes readable text", () => {
    const hex = `0x${Buffer.from("Sign in to Example", "utf8").toString("hex")}`;
    expect(hexToUtf8(hex)).toBe("Sign in to Example");
  });

  it("returns null for binary data", () => {
    expect(hexToUtf8(`0x${"ab".repeat(32)}`)).toBeNull();
    expect(hexToUtf8("0x0001020304")).toBeNull();
  });

  it("returns null for malformed hex", () => {
    expect(hexToUtf8("0xabc")).toBeNull();
    expect(hexToUtf8("hello")).toBeNull();
  });
});
