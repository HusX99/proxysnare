import type * as http from "node:http";
import type { NormalizedProxySnareMode, ProxySnareBootChallenge, ProxySnareEngine, ProxySnareEngineOptions, ProxySnareSessionSnapshot, ProxySnareVerdict } from "./detector.js";

export interface ProxySnareRequest extends http.IncomingMessage {
  rawBody?: Buffer;
  body?: unknown;
  _body?: boolean;
  originalUrl?: string;
  proxySnareBody?: Buffer;
  proxySnare?: ProxySnareVerdict;
}

export interface BrowserIntegrityContext {
  req: ProxySnareRequest;
  ip: string;
  userAgent: string;
  headers: http.IncomingHttpHeaders;
  challenge: string;
  bootToken: string;
  browserProof: unknown;
  cdpActive?: boolean;
  mode: NormalizedProxySnareMode;
}

export interface BrowserIntegrityVerdict {
  ok?: boolean;
  blocked?: boolean;
  score?: number;
  reasons?: string[];
  cdpActive?: boolean;
}

export interface ProxySnareSessionPredecessor {
  lastSeq: number;
  canary: string;
  journalSteps?: number;
}

export type ProxySnareSetIfNewerResult = boolean | ProxySnareSessionSnapshot;

export interface ProxySnareStoreOpOptions {
  signal?: AbortSignal;
}

/**
 * Distributed session and single-use nonce store adapter.
 *
 * Stalled-operation recovery contract (REQUIRED):
 * Every adapter MUST provide at least one recovery path so stalled operations
 * cannot permanently exhaust `maxPendingSharedNonces`, `maxPendingSharedReads`,
 * `maxPendingSharedWrites`, or `maxPendingHeadRepairs`:
 * 1. Implement `reset()`, which tears down/replaces the underlying transport so
 *    in-flight operations can no longer write and resolves (`true` or `void`) ONLY
 *    once retirement is confirmed (returning `false` or rejecting keeps slots reserved); OR
 * 2. Set `supportsAbortSignal: true` and honor `opts.signal` in every slot-reserving
 *    operation (`get`, `set` in all modes, `setIfNotExists`, `setIfNewer`,
 *    `compareAndSet`, and optional `delete`/`del`) by cancelling and settling stalled
 *    operations so they cannot complete or write after cancellation.
 *
 * Middleware keeps each concurrency slot reserved after timeout/abort until the
 * underlying operation settles or `reset()` confirms the stalled operation can no longer write.
 */
export interface ProxySnareStoreBase {
  get(key: string, opts?: ProxySnareStoreOpOptions): unknown | Promise<unknown>;
  set(key: string, value: unknown, ttlMs?: number, opts?: ProxySnareStoreOpOptions): unknown | Promise<unknown>;
  setIfNotExists?(key: string, value: unknown, ttlMs?: number, opts?: ProxySnareStoreOpOptions): boolean | Promise<boolean>;
  /**
   * Atomically verifies that the currently stored session matches `expectedPrev`
   * (same `lastSeq` and `canary`) before writing `value`.
   * Must return an explicit success (`true` or the written `ProxySnareSessionSnapshot`
   * matching `value.lastSeq` and `value.canary`) or conflict (`false` or the newer
   * existing `ProxySnareSessionSnapshot`). Any other return value is treated as a conflict.
   */
  setIfNewer?(
    key: string,
    value: ProxySnareSessionSnapshot,
    ttlMs?: number,
    expectedPrev?: ProxySnareSessionPredecessor | null,
    opts?: ProxySnareStoreOpOptions
  ): ProxySnareSetIfNewerResult | Promise<ProxySnareSetIfNewerResult>;
  /**
   * Atomically writes `value` if and only if the currently stored value matches `expectedPrev`.
   * Missing-key contract: `expectedPrev === null` always represents a missing/absent key
   * across boot-token, nonce, and session CAS inserts; store adapters whose backing store
   * returns `undefined` for missing keys MUST treat `expectedPrev === null` as matching an
   * absent key (`current === undefined || current === null`).
   */
  compareAndSet?(
    key: string,
    expectedPrev: unknown | null,
    value: unknown,
    ttlMs?: number,
    opts?: ProxySnareStoreOpOptions
  ): boolean | Promise<boolean>;
  take?(key: string): unknown | Promise<unknown>;
  delete?(key: string, opts?: ProxySnareStoreOpOptions): unknown | Promise<unknown>;
  del?(key: string, opts?: ProxySnareStoreOpOptions): unknown | Promise<unknown>;
}

/**
 * Extendable shared store interface (`implements ProxySnareStore`).
 * Note: At factory boundaries (`createProxySnareMiddleware`, `createProxySnareServer`, `createUnifiedMiddleware`,
 * `createUnifiedShield`), `ProxySnareStoreInput` enforces that adapters provide at least one bounded recovery
 * mechanism for stalled operations: either `supportsAbortSignal: true` or `reset()`.
 */
export interface ProxySnareStore extends ProxySnareStoreBase {
  /**
   * Set to `true` when the adapter honors `opts.signal` on every slot-reserving store operation
   * (`get`, `set`, `setIfNotExists`, `setIfNewer`, `compareAndSet`, and optional `delete`/`del`)
   * by cancelling and settling stalled operations when aborted so they can no longer complete or write.
   * Allows omitting `reset()`.
   */
  supportsAbortSignal?: boolean;
  /**
   * Bounded transport/adapter reset invoked when in-flight store operations stall past
   * `storeTimeoutMs`. Resolve (`true` or `void`) ONLY after confirming stalled operations are
   * retired and can no longer write; return `false` or reject to keep concurrency slots reserved.
   * Required when `supportsAbortSignal` is not `true`.
   */
  reset?(): boolean | void | Promise<boolean | void>;
}

/**
 * Strict shared store input type enforced at factory boundaries: requires either
 * `supportsAbortSignal: true` or `reset()`.
 */
export type ProxySnareStoreInput = ProxySnareStoreBase & (
  | {
      supportsAbortSignal: true;
      reset?(): boolean | void | Promise<boolean | void>;
    }
  | {
      supportsAbortSignal?: boolean;
      reset(): boolean | void | Promise<boolean | void>;
    }
);

/**
 * Multi-worker shared store adapter with at least one atomic conditional claim primitive
 * (`compareAndSet` or `setIfNotExists`, optionally paired with `setIfNewer` for session commits).
 */
export type ProxySnareAtomicStore = ProxySnareStoreInput & (
  | {
      compareAndSet: NonNullable<ProxySnareStoreBase["compareAndSet"]>;
    }
  | {
      setIfNotExists: NonNullable<ProxySnareStoreBase["setIfNotExists"]>;
    }
);

export type ProxySnareStoreOptions =
  | {
      /**
       * Multi-worker shared store adapter. Must implement `compareAndSet` or `setIfNotExists`
       * unless `singleWorkerStore: true` is explicitly set.
       */
      store?: ProxySnareAtomicStore;
      /**
       * Explicitly permits a `get`/`set`-only `store` without atomic conditional commit primitives
       * in single-worker deployments only. In multi-worker mode, `setIfNewer` can support atomic
       * session commits, but adapters must still provide `compareAndSet` or `setIfNotExists` for
       * atomic nonce claims.
       */
      singleWorkerStore?: boolean;
    }
  | {
      /**
       * Single-worker external store adapter (`get`/`set`-only permitted when `singleWorkerStore: true`).
       */
      store?: ProxySnareStoreInput;
      /**
       * Explicitly permits a `get`/`set`-only `store` without atomic conditional commit primitives
       * in single-worker deployments only. In multi-worker mode, `setIfNewer` can support atomic
       * session commits, but adapters must still provide `compareAndSet` or `setIfNotExists` for
       * atomic nonce claims.
       */
      singleWorkerStore: true;
    };

export interface ProxySnareMiddlewareBaseOptions extends ProxySnareEngineOptions {
  basePath?: string;
  exposeDebugHeaders?: boolean;
  silentReject?: boolean;
  maxBodyBytes?: number;
  bodyReadTimeoutMs?: number;
  parseReqBody?: boolean;
  requireVeilBreak?: boolean;
  disableBootEndpoint?: boolean;
  disallowIframeBoot?: boolean;
  enforceScriptFetchDest?: boolean;
  requireScriptReferer?: boolean;
  requireScriptSecChUa?: boolean;
  scriptPaths?: string[];
  honeytrapPrefixes?: string[];
  collectConsoleEvalTelemetry?: boolean;
  embeddedVeilBreakScript?: string;
  /**
   * Maximum milliseconds to wait for an external store operation in the per-session commit queue
   * before timing out and surfacing a retryable 503 error (default: 5000, minimum: 10).
   */
  storeTimeoutMs?: number;
  /**
   * Maximum concurrent in-flight ordinary shared-store nonce claims before saturating
   * (default: max(4096, maxSessions * 4)). Durable nonce burns and repairs may use an additional
   * bounded reserve above this limit, so operators should size external store connection/concurrency
   * capacity with headroom beyond `maxPendingSharedNonces`.
   */
  maxPendingSharedNonces?: number;
  /**
   * Maximum concurrent in-flight shared-store session reads before saturating with a retryable 503
   * (independent of `maxPendingSharedNonces`; default: max(4096, maxSessions * 4)).
   */
  maxPendingSharedReads?: number;
  /**
   * Maximum concurrent in-flight shared-store boot/session writes before saturating with a retryable 503
   * (independent of `maxPendingSharedReads` and `maxPendingSharedNonces`; default: max(4096, maxSessions * 4)).
   */
  maxPendingSharedWrites?: number;
  /**
   * Maximum concurrent in-flight background head-repair checkpoint writes (default: max(1024, maxSessions)).
   */
  maxPendingHeadRepairs?: number;
  verifyBrowserIntegrity?: (ctx: BrowserIntegrityContext) => BrowserIntegrityVerdict | Promise<BrowserIntegrityVerdict>;
}

/**
 * Extendable multi-worker middleware options interface (`extends ProxySnareMiddlewareOptions`),
 * directly assignable to `createProxySnareMiddleware`.
 * Enforces an atomic shared store (`compareAndSet` or `setIfNotExists` plus `supportsAbortSignal: true` or `reset()`);
 * for a single-worker `get`/`set`-only store, extend or pass `ProxySnareSingleWorkerMiddlewareOptions` (`singleWorkerStore: true`).
 */
export interface ProxySnareMiddlewareOptions extends ProxySnareMiddlewareBaseOptions {
  store?: ProxySnareAtomicStore;
  singleWorkerStore?: boolean;
}

/**
 * Extendable single-worker middleware options interface permitting a `get`/`set`-only external store
 * when `singleWorkerStore: true` is explicitly set.
 */
export interface ProxySnareSingleWorkerMiddlewareOptions extends ProxySnareMiddlewareBaseOptions {
  store?: ProxySnareStoreInput;
  singleWorkerStore: true;
}

export type ProxySnareMiddlewareFactoryOptions =
  | ProxySnareMiddlewareOptions
  | ProxySnareSingleWorkerMiddlewareOptions;

export interface ProxySnareServerExtraOptions {
  target?: string;
  injectGuard?: boolean;
  sriOnPublicCache?: boolean;
  maxHtmlBytes?: number;
  upstreamTimeoutMs?: number;
}

/**
 * Extendable multi-worker server options interface (`extends ProxySnareServerOptions`),
 * directly assignable to `createProxySnareServer`.
 */
export interface ProxySnareServerOptions extends ProxySnareMiddlewareOptions, ProxySnareServerExtraOptions {}

/**
 * Extendable single-worker server options interface permitting a `get`/`set`-only external store
 * when `singleWorkerStore: true` is explicitly set.
 */
export interface ProxySnareSingleWorkerServerOptions extends ProxySnareSingleWorkerMiddlewareOptions, ProxySnareServerExtraOptions {}

export type ProxySnareServerFactoryOptions =
  | ProxySnareServerOptions
  | ProxySnareSingleWorkerServerOptions;

export interface ProxySnareMiddleware {
  (req: ProxySnareRequest, res: http.ServerResponse, next?: (err?: unknown) => void): Promise<boolean>;
  engine: ProxySnareEngine;
  basePath: string;
  guardSri: string;
  guardVersion: string;
  guardHash: string;
  captureRawBody(req: ProxySnareRequest, res: http.ServerResponse, buf: Buffer): void;
}

export interface ProxySnareServer {
  server: http.Server;
  engine: ProxySnareEngine;
  middleware: ProxySnareMiddleware;
  guardSri: string;
  guardVersion: string;
  guardHash: string;
  listen(port?: number, host?: string): Promise<string>;
  close(): Promise<void>;
}

export function createProxySnareMiddleware(options?: ProxySnareMiddlewareFactoryOptions): ProxySnareMiddleware;
export function createProxySnareServer(options?: ProxySnareServerFactoryOptions): ProxySnareServer;
export function injectGuardIntoHtml(
  html: string,
  basePath: string,
  opts?: {
    sri?: string;
    version?: string;
    boot?: ProxySnareBootChallenge | null;
    requireVeilBreak?: boolean;
    unifiedBundle?: boolean;
    blockPage?: boolean;
    prependTags?: string;
    prependSrc?: string;
    bridgeToken?: string;
    stripScriptSrc?: string;
    lowHtml?: string | null;
    alreadyHasGuard?: boolean | null;
    alreadyHasPrepend?: boolean | null;
  }
): string;
export function stripScriptBySrc(html: string, targetSrc: string, lowHtml?: string | null): string;
export function escapeHtmlAttr(s: unknown): string;
