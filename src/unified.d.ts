import type * as http from "node:http";
import type { NormalizedProxySnareMode, ProxySnareBootChallenge, ProxySnareEngine } from "./detector.js";
import type { TrialRateLimiter } from "./rate-limit.js";
import type {
  ProxySnareAtomicStore,
  ProxySnareMiddleware,
  ProxySnareMiddlewareBaseOptions,
  ProxySnareRequest,
  ProxySnareServerExtraOptions,
  ProxySnareStoreBase,
  ProxySnareStoreInput,
} from "./middleware.js";

/**
 * Ticket-consumption capability required by sibling VeilBreak middleware when
 * `enableVeilBreakTickets: true` is combined with an external `store`.
 */
export type VeilBreakTicketStoreCapability =
  | { take: NonNullable<ProxySnareStoreBase["take"]> }
  | { delete: NonNullable<ProxySnareStoreBase["delete"]> }
  | { del: NonNullable<ProxySnareStoreBase["del"]> };

export type UnifiedTicketAtomicStore = ProxySnareAtomicStore & VeilBreakTicketStoreCapability;
export type UnifiedTicketSingleWorkerStore = ProxySnareStoreInput & VeilBreakTicketStoreCapability;

export interface UnifiedShieldBaseOptions extends Omit<ProxySnareMiddlewareBaseOptions, "verifyBrowserIntegrity" | "requireVeilBreak">, ProxySnareServerExtraOptions {
  veilbreak?: unknown;
  veilbreakBasePath?: string;
  veilbreakOptions?: Record<string, unknown>;
  attestSecret?: Buffer | string;
  antiCdp?: boolean;
  allowDevTools?: boolean;
  blockSoftwareWebgl?: boolean;
  autoBlockPage?: boolean;
  enablePlayground?: boolean;
  onVeilBreakDetect?: (event: unknown) => void;
}

/**
 * Extendable unified shield options interface (`extends UnifiedShieldOptions`),
 * directly assignable to `createUnifiedShield`.
 */
export interface UnifiedShieldOptions extends UnifiedShieldBaseOptions {
  enableVeilBreakTickets?: false;
  store?: ProxySnareAtomicStore;
  singleWorkerStore?: boolean;
}

export interface UnifiedShieldSingleWorkerOptions extends UnifiedShieldBaseOptions {
  enableVeilBreakTickets?: false;
  store?: ProxySnareStoreInput;
  singleWorkerStore: true;
}

export interface UnifiedShieldTicketOptions extends UnifiedShieldBaseOptions {
  enableVeilBreakTickets?: boolean;
  store?: UnifiedTicketAtomicStore;
  singleWorkerStore?: boolean;
}

export interface UnifiedShieldSingleWorkerTicketOptions extends UnifiedShieldBaseOptions {
  enableVeilBreakTickets?: boolean;
  store?: UnifiedTicketSingleWorkerStore;
  singleWorkerStore: true;
}

/**
 * Extendable unified middleware options interface (`extends UnifiedMiddlewareOptions`),
 * directly assignable to `createUnifiedMiddleware`.
 */
export interface UnifiedMiddlewareOptions extends Omit<UnifiedShieldOptions, "target" | "injectGuard" | "sriOnPublicCache" | "maxHtmlBytes" | "upstreamTimeoutMs"> {}
export interface UnifiedMiddlewareSingleWorkerOptions extends Omit<UnifiedShieldSingleWorkerOptions, "target" | "injectGuard" | "sriOnPublicCache" | "maxHtmlBytes" | "upstreamTimeoutMs"> {}
export interface UnifiedMiddlewareTicketOptions extends Omit<UnifiedShieldTicketOptions, "target" | "injectGuard" | "sriOnPublicCache" | "maxHtmlBytes" | "upstreamTimeoutMs"> {}
export interface UnifiedMiddlewareSingleWorkerTicketOptions extends Omit<UnifiedShieldSingleWorkerTicketOptions, "target" | "injectGuard" | "sriOnPublicCache" | "maxHtmlBytes" | "upstreamTimeoutMs"> {}

export type UnifiedShieldFactoryOptions =
  | UnifiedShieldOptions
  | UnifiedShieldSingleWorkerOptions
  | UnifiedShieldTicketOptions
  | UnifiedShieldSingleWorkerTicketOptions;

export type UnifiedMiddlewareFactoryOptions =
  | UnifiedMiddlewareOptions
  | UnifiedMiddlewareSingleWorkerOptions
  | UnifiedMiddlewareTicketOptions
  | UnifiedMiddlewareSingleWorkerTicketOptions;

export interface UnifiedMiddleware {
  (req: ProxySnareRequest, res: http.ServerResponse, next?: (err?: unknown) => void): Promise<boolean>;
  engine: ProxySnareEngine;
  rateLimiter: TrialRateLimiter | null;
  proxysnare: ProxySnareMiddleware;
  veilbreak: unknown;
  mode: NormalizedProxySnareMode;
  guardSri: string;
  guardVersion: string;
  guardHash: string;
  gateSri: string;
  gateVersion: string;
  captureRawBody(req: ProxySnareRequest, res: http.ServerResponse, buf: Buffer): void;
  headTags(boot?: ProxySnareBootChallenge | null): string;
}

export interface UnifiedShieldServer {
  server: http.Server;
  engine: ProxySnareEngine;
  rateLimiter: TrialRateLimiter | null;
  middleware: ProxySnareMiddleware;
  veilbreak: unknown;
  mode: NormalizedProxySnareMode;
  guardSri: string;
  guardVersion: string;
  guardHash: string;
  gateSri: string;
  gateVersion: string;
  listen(port?: number, host?: string): Promise<string>;
  close(): Promise<void>;
}

export function createUnifiedMiddleware(options?: UnifiedMiddlewareFactoryOptions): UnifiedMiddleware;
export function createUnifiedShield(options?: UnifiedShieldFactoryOptions): UnifiedShieldServer;
