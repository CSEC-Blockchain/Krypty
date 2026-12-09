import type { ContractFact, Controller, DecodedRequest, Web3Report } from "@/lib/scanner/types";
import { CHAINS } from "@/lib/scanner/web3/chains";
import { Tag } from "./ui";


function Addr({ a, chainId }: { a: string; chainId: number }) {
  const base = CHAINS[chainId]?.explorer;
  const short = `${a.slice(0, 6)}…${a.slice(-4)}`;
  return base ? (
    <a href={`${base}/address/${a}`} target="_blank" rel="noopener noreferrer" title={a} className="font-mono text-fg underline decoration-line-strong underline-offset-2 hover:decoration-lime">
      {short}
    </a>
  ) : (
    <span title={a} className="font-mono text-fg">{short}</span>
  );
}

const KIND_LABEL: Record<DecodedRequest["kind"], string> = {
  connect: "connect",
  transaction: "transaction",
  "typed-data": "typed data",
  message: "message",
  "blind-hash": "blind hash",
  chain: "chain",
  read: "read",
  other: "other",
};

export function WalletRequestsSection({ w }: { w: Web3Report }) {
  const shown = w.decodedRequests.filter((d) => d.kind !== "read" || d.flags.length);
  const reads = w.decodedRequests.length - shown.length;
  return (
    <section className="mt-14">
      <div className="flex items-baseline justify-between border-b border-line-strong pb-2">
        <h2 className="text-[18px] font-medium tracking-tight">Wallet requests (decoded)</h2>
        <span className="font-mono text-[12px] text-mute">{w.decodedRequests.length}</span>
      </div>
      <p className="mt-3 text-[13px] leading-relaxed text-mute">
        What the page asked the wallet to do, decoded into plain language. Krypty answered with a synthetic account and rejected every signature and transaction.
        Chain: {w.chainName} ({w.chainReason}).
      </p>
      {w.interaction.length > 0 && (
        <ul className="mt-3 space-y-1 font-mono text-[12px] text-dim">
          {w.interaction.map((x) => (
            <li key={x}>↳ {x}</li>
          ))}
        </ul>
      )}
      {shown.length === 0 ? (
        <p className="py-4 text-[13px] text-mute">{reads ? `Only ${reads} read-only call(s); nothing to approve or sign.` : "The page made no wallet requests during the scan."}</p>
      ) : (
        <ul className="mt-4 divide-y divide-line border-y border-line">
          {shown.map((d, i) => (
            <li key={i} className="grid gap-3 py-4 md:grid-cols-[13rem_minmax(0,1fr)]">
              <div className="space-y-1.5">
                <div className="font-mono text-[13px] text-fg">{d.method}</div>
                <div className="flex flex-wrap items-center gap-2">
                  <Tag tone={d.flags.length ? "warn" : "default"}>{KIND_LABEL[d.kind]}</Tag>
                  <span className="font-mono text-[11px] text-mute">+{d.atMs}ms · {d.userGesture ? "after click" : "no click"}</span>
                </div>
              </div>
              <div className="min-w-0">
                <p className="text-[14px] text-fg">{d.summary}</p>
                {d.fields.length > 0 && (
                  <dl className="mt-2 grid gap-x-4 gap-y-1 text-[12.5px] sm:grid-cols-[10rem_minmax(0,1fr)]">
                    {d.fields.map((f, j) => (
                      <div key={j} className="contents">
                        <dt className="text-mute">{f.label}</dt>
                        <dd className="font-mono break-all text-dim">{f.value}</dd>
                      </div>
                    ))}
                  </dl>
                )}
                {d.counterparties.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[12.5px]">
                    {d.counterparties.map((c, j) => (
                      <span key={j}>
                        <span className="text-mute">{c.role}: </span>
                        <Addr a={c.address} chainId={w.chainId} />
                      </span>
                    ))}
                  </div>
                )}
                {d.flags.length > 0 && (
                  <ul className="mt-2 space-y-1">
                    {d.flags.map((f) => (
                      <li key={f.id} className="flex gap-2 text-[12.5px] text-sev-medium">
                        <span>!</span>
                        <span>{f.text}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

const ctrl = (k?: Controller) => (!k ? "unknown" : k.type === "eoa" ? "single key" : k.type === "safe" ? `Safe ${k.threshold}/${k.owners}` : k.type);

function verifiedTone(s: ContractFact["verification"]["status"]) {
  return s === "verified" ? "lime" : s === "unverified" ? "warn" : "default";
}

export function ContractsSection({ w }: { w: Web3Report }) {
  return (
    <section className="mt-14">
      <div className="flex items-baseline justify-between border-b border-line-strong pb-2">
        <h2 className="text-[18px] font-medium tracking-tight">Contracts</h2>
        <span className="font-mono text-[12px] text-mute">{w.contracts.length}</span>
      </div>
      <p className="mt-3 text-[13px] leading-relaxed text-mute">
        Addresses from wallet requests, RPC calls and bundles, read on {w.chainName} with public RPC and Sourcify{w.contracts.some((c) => c.verification.by.some((b) => /etherscan/i.test(b))) ? " and Etherscan" : ""}. Read-only queries: no transaction was sent.
      </p>
      {w.contracts.length === 0 ? (
        <p className="py-4 text-[13px] text-mute">{w.notes[0] ?? "No contracts were looked up."}</p>
      ) : (
        <div className="mt-4 overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-[12.5px]">
            <thead className="font-mono text-[11px] uppercase tracking-wider text-mute">
              <tr className="border-b border-line">
                <th className="py-2 pr-4 font-normal">Address</th>
                <th className="py-2 pr-4 font-normal">Seen in</th>
                <th className="py-2 pr-4 font-normal">Code</th>
                <th className="py-2 pr-4 font-normal">Source</th>
                <th className="py-2 pr-4 font-normal">Upgradeable</th>
                <th className="py-2 font-normal">Owner</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {w.contracts.map((c) => (
                <tr key={c.address} className="align-top">
                  <td className="py-2.5 pr-4">
                    <Addr a={c.address} chainId={c.chainId} />
                    {(c.label || c.verification.name) && <div className="mt-0.5 text-[11.5px] text-mute">{c.label ?? c.verification.name}</div>}
                  </td>
                  <td className="py-2.5 pr-4 text-dim" title={c.sources.join("\n")}>{c.origin}</td>
                  <td className="py-2.5 pr-4 text-dim">{c.isContract === null ? "unknown" : c.isContract ? "contract" : <span className="text-sev-high">no code</span>}</td>
                  <td className="py-2.5 pr-4">{c.isContract ? <Tag tone={verifiedTone(c.verification.status)}>{c.verification.status}</Tag> : <span className="text-mute">—</span>}</td>
                  <td className="py-2.5 pr-4 text-dim">
                    {c.proxy ? (
                      <>
                        {c.proxy.standard}
                        {c.proxy.admin && (
                          <div className="text-[11.5px] text-mute">
                            admin: <Addr a={c.proxy.admin} chainId={c.chainId} /> ({ctrl(c.proxy.adminController)})
                          </div>
                        )}
                      </>
                    ) : (
                      "no"
                    )}
                  </td>
                  <td className="py-2.5 text-dim">{c.owner ? <><Addr a={c.owner} chainId={c.chainId} /> <span className="text-mute">({ctrl(c.ownerController)})</span></> : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

