import type { HardnessLevel, HardnessProfile } from "./rate-limit.js";
export {
  HARDNESS_PROFILES,
  VALID_HARDNESS_LEVELS,
  normalizeHardnessLevel,
  parseScheduleMs,
  resolveHardnessProfile,
} from "./rate-limit.js";

export const SOFTWARE_WEBGL_RE: RegExp;
export const HEADLESS_SW_WEBGL_RE: RegExp;
export const WINDOWS_BASIC_SW_RE: RegExp;
export const MOBILE_IAB_RE: RegExp;
export const SOCIAL_PREVIEW_CRAWLER_RE: RegExp;
export const SEARCH_INDEX_CRAWLER_RE: RegExp;
export function isWorkerUaCoherent(httpUa: string, workerUa: string, isMobileIab?: boolean): boolean;

export interface PolymorphicTicketOptions {
  basePath?: string;
  maxTickets?: number;
  scriptTtlMs?: number;
  handshakeTtlMs?: number;
}

export interface PolymorphicTicket {
  ticketId: string;
  hsId: string;
  scriptPath: string;
  hsPath: string;
  attestKey: Buffer;
  teleKey: Buffer;
  powPrefix: string;
  challenge: string;
  difficulty: number;
  xorKey: Buffer;
  wireKeys: Record<string, string>;
  varPrefix: string;
  glC1: number;
  glC2: number;
  glX2: number;
  glY2: number;
  bz: number[];
  expectedSvgLen: number;
  expectedGlPx: number[];
  expectedGlPx2: number[];
  ip: string;
  uaHash: string;
  routeKey: string;
  issuedAt: number;
  scriptExp: number;
  hsExp: number;
  scriptFetched: boolean;
  scriptFetchedAt?: number;
  hsUsed: boolean;
  scriptBuf: Buffer | null;
  expectedSelfHash: string;
}

export interface PolymorphicTicketStore {
  mint(params: { ip: string; uaHash: string; routeKey?: string; difficulty?: number; now?: number }): PolymorphicTicket;
  consumeScript(ticketId: string, ctx: { ip: string; uaHash: string; allowRebind?: boolean; now?: number }): { ok: boolean; reason?: string; ticket?: PolymorphicTicket; scriptBuf?: Buffer | null };
  consumeHandshake(hsId: string, ctx: { ip: string; uaHash: string; now?: number }): { ok: boolean; reason?: string; ticket?: PolymorphicTicket };
  prune(now?: number): void;
  size(): number;
}

export interface BlindTelemetryVerdict {
  ok: boolean;
  score: number;
  flags: number;
  hard: boolean;
  tier: 0 | 1 | 2;
  reason: string;
  /** Non-empty on Tier-2 verdicts; callers must enforce `TrialRateLimiter.recordAdvisory()` when `ok && advisories.length > 0` and deny if `!allowed`. */
  advisories: readonly string[];
}

export function parseHardnessOverridesFromEnv(env?: Record<string, string | undefined>): HardnessProfile;
export function computeExpectedShaderPx(g1: number, g2: number, coordX?: number, coordY?: number, dim?: number): number[];
export function computeExpectedBezierLen(bz: readonly number[]): number;
export function createPolymorphicTicketStore(options?: PolymorphicTicketOptions): PolymorphicTicketStore;
export function xorEncodeBytes(buf: Buffer, keyBuf: Buffer): Buffer;
export function xorEncodeJson(obj: unknown, keyBuf: Buffer): string;
export function decryptTelemetryBlob(b64: string, keyBuf: Buffer): Record<string, unknown> | null;
export function signCapabilityCookie(secret: string | Buffer, params: { ip: string; uaHash: string; routeKey: string; ttlMs?: number; now?: number }): string;
export function verifyCapabilityCookie(secret: string | Buffer, cookieVal: string, ctx: { ip: string; uaHash: string; now?: number }): { ok: boolean; reason?: string; routeKey?: string; exp?: number };
export function verifyHumanKinematics(
  kin: unknown,
  options?: { minMoves?: number; minPathPx?: number; minSpanMs?: number; requireCoalescedPointer?: boolean; isChromiumDesktop?: boolean }
): { ok: boolean; reason?: string; kind?: string; hard?: boolean };
export function verifyWebglGpuCoherence(params?: {
  wr?: string;
  workerWr?: string;
  glMs?: number;
  workerGpuMs?: number;
  cpuRatio?: number;
  hasCpuRatio?: boolean;
  glPx?: number[] | null;
  glPx2?: number[] | null;
  expectedPx?: number[];
  expectedPx2?: number[] | null;
  blockSoftwareWebgl?: boolean;
  strictWindowsBasicDriver?: boolean;
  requireShaderWitness?: boolean;
  requireGpuTiming?: boolean;
  gpuTimingMaxMs?: number;
  gpuCpuContentionRatio?: number;
  maxTimingSkewMs?: number;
  isMobile?: boolean;
}): { ok: boolean; reason?: string; mild?: boolean };
export function evaluateBlindTelemetry(
  raw: unknown,
  ticket: PolymorphicTicket & { expectedSvgLen: number },
  ctx?: { ua?: string },
  profile?: HardnessLevel | HardnessProfile | string | null
): BlindTelemetryVerdict;
