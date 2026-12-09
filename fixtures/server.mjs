// Krypty demo fixtures: a deliberately vulnerable DApp (HTTP) and a clean DApp (HTTPS).
// ALL credentials below are SYNTHETIC. Secrets are assembled at runtime from pieces.
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const VULN_PORT = Number(process.env.FIXTURE_VULN_PORT || 8101);
const CLEAN_PORT = Number(process.env.FIXTURE_CLEAN_PORT || 8102);
const CHAIN_PORT = Number(process.env.FIXTURE_CHAIN_PORT || 8103);
const HOST = '127.0.0.1';
const CLEAN_ORIGIN = `https://${HOST}:${CLEAN_PORT}/`;

// In served source text, "¤{" becomes "${" and "¤" becomes a backtick.
const src = (s) => s.replaceAll('¤{', '${').replaceAll('¤', '`');
const NOTE = '// SYNTHETIC TEST CREDENTIAL — NOT REAL — for Krypty demo only';

// ---------- synthetic secrets (concatenated at runtime) ----------
const AWS_ID = 'AKIA' + 'KRYPTYSYNTHETIC1';
const AWS_SECRET = ['kRyPtY/SyNtHeTiC+', '0000TestOnlyNotReal0xyz'];
const ETH_KEY = ['0x', '4c0883a69102937d6231471b5dbb6204', 'fe5129617082792ae468d01a3f362318'];
const STRIPE = ['sk_', 'live_', 'KRYPTYsynthetic0000000000TESTONLY'];
const RPC = ['https://eth-mainnet.g.alchemy.com/v2/', 'kryptySynthetic', 'AlchemyKey00000'];
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const JWT = [b64u({ alg: 'HS256', typ: 'JWT' }), '.', b64u({ sub: '0xSyntheticUser', role: 'admin', iat: 1700000000 }), '.', 'c3ludGhldGljLXNpZ25hdHVy', 'ZS1ub3QtcmVhbA'].join('');

// ---------- synthetic on-chain world (mock RPC + mock Sourcify) ----------
// None of these addresses are real deployments. They only exist inside the mock chain server below.
const SYN = {
  token: '0xc0FfEe000000000000000000000000000000c0De', // upgradeable proxy, unverified
  impl: '0xc0FfEe000000000000000000000000000000Beef',  // implementation, verified on mock Sourcify
  admin: '0xAd00000000000000000000000000000000000001', // proxy admin: a plain key (EOA)
  spender: '0xBAd0000000000000000000000000000000000BAd', // approval spender: a plain key (EOA)
  router: '0x5afe00000000000000000000000000000000cafe', // router named in the bundle, verified
};
const CODE = new Set([SYN.token, SYN.impl, SYN.router].map((a) => a.toLowerCase()));
const VERIFIED = new Map([[SYN.impl.toLowerCase(), 'SyntheticToken'], [SYN.router.toLowerCase(), 'SyntheticRouter']]);
const word = (addr) => '0x' + addr.slice(2).toLowerCase().padStart(64, '0');
const SLOT_IMPL = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const SLOT_ADMIN = '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103';
const ZERO_WORD = '0x' + '0'.repeat(64);

// ---------- vulnerable DApp content ----------
const VULN_INDEX = src(String.raw`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>VulnSwap (synthetic test DApp — intentionally insecure)</title>
<style>body{font-family:sans-serif;max-width:560px;margin:2rem auto}input,button,select{padding:.5rem;margin:.25rem 0}</style></head>
<body>
<h1>VulnSwap</h1><p>Synthetic test DApp — intentionally insecure.</p>
<nav><a href="/login?returnTo=https://evil.example.com/phish">Sign in</a> | <a href="/go?url=https://evil.example.com">Partner</a></nav>
<button id="connect">Connect Wallet</button>
<form id="swap"><label>From <select><option>ETH</option><option>USDC</option></select></label><br>
<label>Amount <input name="amount" value="1.0"></label><br>
<label>To <select><option>USDC</option><option>ETH</option></select></label><br>
<button type="submit">Swap</button></form>
<form action="http://insecure-cdn.krypty-fixture.invalid/subscribe" method="post"><input name="email" placeholder="you@example.com"><button>Subscribe</button></form>
<img src="http://insecure-cdn.krypty-fixture.invalid/pixel.gif" alt="">
<script src="/app.js"></script>
<script src="/wallet.js"></script>
<script src="/auth.js"></script>
<script src="/connect.js"></script>
<script src="http://insecure-cdn.krypty-fixture.invalid/analytics.js"></script>
<script>
const next = new URLSearchParams(window.location.search).get('redirect'); if (next) { window.location.href = next; }
</script>
</body></html>
`);

const APP_JS = [
  '// VulnSwap config module (synthetic fixture)',
  NOTE,
  `const awsAccessKeyId = "${AWS_ID}";`,
  NOTE,
  `const awsSecretAccessKey = "${AWS_SECRET.join('')}";`,
  NOTE,
  `const DEPLOYER_PRIVATE_KEY = "${ETH_KEY.join('')}";`,
  NOTE,
  `const stripeSecretKey = "${STRIPE.join('')}";`,
  NOTE,
  `const rpcUrl = "${RPC.join('')}";`,
  '// public identifiers (not secrets)',
  'const walletConnectProjectId = "3f1e2d4c5b6a79880a1b2c3d4e5f6a7b";',
  'const routerAddress = "0x5afe00000000000000000000000000000000cafe";',
  'export const config = { awsAccessKeyId, awsSecretAccessKey, DEPLOYER_PRIVATE_KEY, stripeSecretKey, rpcUrl, walletConnectProjectId, routerAddress };',
  'window.VULNSWAP_CONFIG = config;',
  '',
].join('\n');

const WALLET_JS = src(String.raw`// Risky wallet integration (fixture; never functional)
const EXPECTED_CHAIN_ID = 1;
const ROUTER = '0x5afe00000000000000000000000000000000cafe';
const MAX_UINT256 = '0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff';
let account = null;

document.addEventListener('DOMContentLoaded', async () => {
  const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
  account = accounts[0];
});

async function legacySign(hash) {
  return window.ethereum.request({ method: 'eth_sign', params: [account, hash] });
}

async function signLogin(userInput) {
  return window.ethereum.request({ method: 'personal_sign', params: [userInput, account] });
}

async function approveMax(token) {
  await token.approve(ROUTER, MAX_UINT256);
  await token.approve(ROUTER, ethers.constants.MaxUint256);
}

async function signPermit(owner) {
  const typedData = {
    types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'verifyingContract', type: 'address' }], Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }] },
    primaryType: 'Permit',
    domain: { name: 'VulnSwap', verifyingContract: ROUTER },
    message: { owner, spender: ROUTER, value: MAX_UINT256 }
  };
  return window.ethereum.request({ method: 'eth_signTypedData_v4', params: [owner, JSON.stringify(typedData)] });
}

async function ensureMainnet() {
  await window.ethereum.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: '0x' + EXPECTED_CHAIN_ID.toString(16) }] });
}
`);

// Click-driven wallet flow: what a drainer-style DApp does after "Connect Wallet".
const CONNECT_JS = src(String.raw`// Connect flow (fixture; every request is rejected by Krypty's probe)
const TOKEN = '__TOKEN__';
const SPENDER = '__SPENDER__';
fetch('/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to: TOKEN, data: '0x18160ddd' }, 'latest'] }) }).catch(() => {});
document.getElementById('connect').addEventListener('click', async () => {
  const [acct] = await window.ethereum.request({ method: 'eth_requestAccounts' });
  try { await window.ethereum.request({ method: 'personal_sign', params: ['0x' + 'ab'.repeat(32), acct] }); } catch (e) {}
  const data = '0x095ea7b3' + SPENDER.slice(2).toLowerCase().padStart(64, '0') + 'f'.repeat(64);
  try { await window.ethereum.request({ method: 'eth_sendTransaction', params: [{ from: acct, to: TOKEN, data }] }); } catch (e) {}
});
`).replace('__TOKEN__', SYN.token).replace('__SPENDER__', SYN.spender);

const AUTH_JS = src(String.raw`// Weak SIWE-ish auth (fixture)
function buildMessage(domain, address, uri) {
  return ¤¤{domain} wants you to sign in with your Ethereum account:\n¤{address}\n\nSign in to VulnSwap\n\nURI: ¤{uri}\nVersion: 1\nChain ID: 1¤;
}

function generateNonce() {
  return Math.random().toString(36).slice(2);
}

function trackingId() { return generateNonce(); }

// SYNTHETIC TEST CREDENTIAL — NOT REAL
const DEFAULT_JWT = "__JWT__";

async function login(signature) {
  const token = DEFAULT_JWT || signature;
  localStorage.setItem('authToken', token);
  localStorage.setItem('jwt', token);
}
`).replace('__JWT__', JWT);

// ---------- clean DApp content ----------
const CLEAN_INDEX = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SafeSwap (synthetic clean test DApp)</title>
<link rel="stylesheet" href="/style.css"></head>
<body><h1>SafeSwap</h1><p>Synthetic clean test DApp.</p>
<button id="connect">Connect Wallet</button><button id="approve">Approve</button><button id="signin">Sign in</button>
<script src="/app.js"></script></body></html>
`;
const CLEAN_CSS = `body{font-family:sans-serif;max-width:560px;margin:2rem auto}button{padding:.5rem;margin:.25rem}\n`;
const CLEAN_JS = src(String.raw`// SafeSwap wallet code (fixture). Session is kept in an httpOnly cookie set by the server; no tokens in JS storage.
const walletConnectProjectId = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"; // public identifier
const providers = [];
let provider = null;
let account = null;
const EXPECTED_CHAIN_ID = '0x1';

window.addEventListener('eip6963:announceProvider', (event) => { providers.push(event.detail); });
window.dispatchEvent(new Event('eip6963:requestProvider'));

function bind(p) {
  p.on('chainChanged', () => window.location.reload());
  p.on('accountsChanged', (accs) => { account = accs[0] || null; });
}

document.getElementById('connect').addEventListener('click', async () => {
  provider = providers[0] && providers[0].provider;
  if (!provider) return;
  bind(provider);
  const accs = await provider.request({ method: 'eth_requestAccounts' });
  account = accs[0];
});

async function requireChain() {
  const chainId = await provider.request({ method: 'eth_chainId' });
  if (chainId !== EXPECTED_CHAIN_ID) throw new Error('Wrong network');
  return chainId;
}

document.getElementById('approve').addEventListener('click', async () => {
  await requireChain();
  const exactAmount = 1000000n; // exact amount only, no unlimited allowance
  await token.approve(ROUTER, exactAmount);
});

async function signPermit() {
  const chainId = parseInt(await requireChain(), 16);
  const typedData = {
    types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }] },
    primaryType: 'Permit',
    domain: { name: 'SafeSwap', chainId, verifyingContract: ROUTER },
    message: {}
  };
  return provider.request({ method: 'eth_signTypedData_v4', params: [account, JSON.stringify(typedData)] });
}

document.getElementById('signin').addEventListener('click', async () => {
  await requireChain();
  const { nonce } = await (await fetch('/api/nonce')).json();
  const message = ¤¤{window.location.host} wants you to sign in with your Ethereum account:\n¤{account}\n\nSign in to SafeSwap\n\nURI: ¤{window.location.origin}\nVersion: 1\nChain ID: 1\nNonce: ¤{nonce}\nIssued At: ¤{new Date().toISOString()}\nExpiration Time: ¤{new Date(Date.now() + 5 * 60 * 1000).toISOString()}¤;
  const signature = await provider.request({ method: 'personal_sign', params: [message, account] });
  await fetch('/api/verify', { method: 'POST', credentials: 'same-origin', body: JSON.stringify({ message, signature }) });
});
`);

const CLEAN_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'",
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

const send = (res, status, type, body, extra = {}) => {
  res.writeHead(status, { 'Content-Type': type, ...extra });
  res.end(body);
};
const HTML = 'text/html; charset=utf-8';
const JS = 'text/javascript; charset=utf-8';

function vulnHandler(req, res) {
  const url = new URL(req.url, `http://${HOST}`);
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'text/plain; charset=utf-8', 'Method Not Allowed');
  switch (url.pathname) {
    case '/': return send(res, 200, HTML, VULN_INDEX);
    case '/app.js': return send(res, 200, JS, APP_JS);
    case '/wallet.js': return send(res, 200, JS, WALLET_JS);
    case '/auth.js': return send(res, 200, JS, AUTH_JS);
    case '/connect.js': return send(res, 200, JS, CONNECT_JS);
    case '/login': return send(res, 200, HTML, '<!doctype html><title>Login</title><h1>Login</h1><p>Sign in with your wallet.</p>');
    case '/go': {
      const target = url.searchParams.get('url') || '';
      if (target.startsWith('https://')) return send(res, 302, 'text/plain; charset=utf-8', '', { Location: target });
      return send(res, 200, HTML, '<!doctype html><title>Go</title><h1>Partner redirect</h1>');
    }
    case '/to-metadata': return send(res, 302, 'text/plain; charset=utf-8', '', { Location: 'http://169.254.169.254/latest/meta-data/' });
    case '/to-clean': return send(res, 302, 'text/plain; charset=utf-8', '', { Location: CLEAN_ORIGIN });
    default: return send(res, 404, 'text/plain; charset=utf-8', 'Not Found');
  }
}

function cleanHandler(req, res) {
  const url = new URL(req.url, CLEAN_ORIGIN);
  const h = CLEAN_HEADERS;
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'text/plain; charset=utf-8', 'Method Not Allowed', h);
  switch (url.pathname) {
    case '/': return send(res, 200, HTML, CLEAN_INDEX, h);
    case '/style.css': return send(res, 200, 'text/css; charset=utf-8', CLEAN_CSS, h);
    case '/app.js': return send(res, 200, JS, CLEAN_JS, h);
    case '/api/nonce': return send(res, 200, 'application/json; charset=utf-8', JSON.stringify({ nonce: crypto.randomBytes(16).toString('hex') }), { ...h, 'Cache-Control': 'no-store' });
    default: return send(res, 404, 'text/plain; charset=utf-8', 'Not Found', h);
  }
}

// Mock JSON-RPC node and Sourcify API for the synthetic chain. Read-only answers only.
function rpcResult(method, params) {
  const p = params || [];
  if (method === 'eth_chainId') return '0x1';
  if (method === 'eth_getCode') return CODE.has(String(p[0]).toLowerCase()) ? '0x6080604052' : '0x';
  if (method === 'eth_getStorageAt') {
    if (String(p[0]).toLowerCase() !== SYN.token.toLowerCase()) return ZERO_WORD;
    if (p[1] === SLOT_IMPL) return word(SYN.impl);
    if (p[1] === SLOT_ADMIN) return word(SYN.admin);
    return ZERO_WORD;
  }
  if (method === 'eth_call') return null; // every view call "reverts"
  return null;
}

function chainHandler(req, res) {
  const url = new URL(req.url, `http://${HOST}`);
  if (req.method === 'POST' && url.pathname === '/rpc') {
    let body = '';
    req.on('data', (c) => { body += c; if (body.length > 65536) req.destroy(); });
    req.on('end', () => {
      let msg;
      try { msg = JSON.parse(body); } catch { return send(res, 400, 'application/json', '{}'); }
      const result = rpcResult(msg.method, msg.params);
      const out = msg.method === 'eth_call' ? { jsonrpc: '2.0', id: msg.id, error: { code: 3, message: 'execution reverted' } } : { jsonrpc: '2.0', id: msg.id, result };
      send(res, 200, 'application/json', JSON.stringify(out));
    });
    return;
  }
  const m = url.pathname.match(/^\/v2\/contract\/(\d+)\/(0x[0-9a-fA-F]{40})$/);
  if (req.method === 'GET' && m) {
    const name = VERIFIED.get(m[2].toLowerCase());
    if (name) return send(res, 200, 'application/json', JSON.stringify({ match: 'exact_match', compilation: { name } }));
    return send(res, 404, 'application/json', JSON.stringify({ error: 'not found' }));
  }
  return send(res, 404, 'text/plain; charset=utf-8', 'Not Found');
}

function ensureCerts() {
  const dir = path.join(HERE, '.certs');
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  if (!fs.existsSync(key) || !fs.existsSync(cert)) {
    fs.mkdirSync(dir, { recursive: true });
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '365', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  }
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

const vuln = http.createServer(vulnHandler);
const clean = https.createServer(ensureCerts(), cleanHandler);
const chain = http.createServer(chainHandler);
const servers = [vuln, clean, chain];

await Promise.all([
  new Promise((r) => vuln.listen(VULN_PORT, HOST, r)),
  new Promise((r) => clean.listen(CLEAN_PORT, HOST, r)),
  new Promise((r) => chain.listen(CHAIN_PORT, HOST, r)),
]);
console.log(`Vulnerable DApp: http://${HOST}:${VULN_PORT}/`);
console.log(`Clean DApp:      https://${HOST}:${CLEAN_PORT}/`);
console.log(`Mock chain:      http://${HOST}:${CHAIN_PORT}/rpc (synthetic contracts only)`);
console.log(`Scan with KRYPTY_FIXTURE_ORIGINS=http://${HOST}:${VULN_PORT},https://${HOST}:${CLEAN_PORT},http://${HOST}:${CHAIN_PORT}`);
console.log(`     and  KRYPTY_RPC_1=http://${HOST}:${CHAIN_PORT}/rpc KRYPTY_SOURCIFY_URL=http://${HOST}:${CHAIN_PORT}`);

function shutdown() {
  for (const s of servers) { s.close(); s.closeAllConnections?.(); }
  setTimeout(() => process.exit(0), 200).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
