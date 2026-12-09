import type { CheckId } from "../types";
import type { CheckFn } from "./util";
import { checkSecrets } from "./secrets";
import { checkHeaders } from "./headers";
import { checkTransport } from "./transport";
import { checkRedirects } from "./redirects";
import { checkWallet } from "./wallet";
import { checkAuth } from "./auth";
import { checkContracts } from "./contracts";

export const CHECK_FNS: Record<CheckId, CheckFn> = {
  secrets: checkSecrets,
  headers: checkHeaders,
  transport: checkTransport,
  redirects: checkRedirects,
  wallet: checkWallet,
  auth: checkAuth,
  contracts: checkContracts,
};
