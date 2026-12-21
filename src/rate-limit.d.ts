export type HardnessLevel = "relaxed" | "standard" | "strict" | "hardened" | "fortress";

export interface HardnessProfile {
  readonly level: HardnessLevel;
  readonly powBits: number;
  readonly powStepBits: number;
  readonly maxPowBits: number;
  readonly requireHumanKinematics: boolean;
  readonly blockSoftwareWebgl: boolean;
  readonly requireGpuTiming: boolean;
  readonly gpuTimingMaxMs: number;
  readonly gpuCpuContentionRatio: number;
  readonly requireCoalescedPointer: boolean;
  readonly maxAuditBurstMs: number;
  readonly maxWorkerDriftMs: number;
  readonly maxWorkerGapMs: number;
  readonly obfuscateStage1: boolean;
  readonly serverSideJudgeOnly: boolean;
  readonly windowMs: number;
  readonly banMemoryMs: number;
  readonly uaLockoutThreshold: number;
  readonly ipHardThreshold: number;
  readonly maxTrialsPerWindow: number;
  readonly subnetHardThreshold: number;
  readonly lockoutScheduleMs: readonly number[];
  readonly penalizeBannedHits: boolean;
  readonly banHitExtendMs: number;
  readonly tarpitMs: number;
  readonly abandonedScriptThreshold: number;
}

export const DEFAULT_LOCKOUT_SCHEDULE_MS: readonly number[];
export const HARDNESS_PROFILES: Readonly<Record<HardnessLevel, HardnessProfile>>;
export const VALID_HARDNESS_LEVELS: readonly HardnessLevel[];

export function normalizeHardnessLevel(level?: string, fallback?: HardnessLevel): HardnessLevel;
export function parseScheduleMs(raw: string | readonly number[] | null | undefined): readonly number[] | null;
export function resolveHardnessProfile(
  level?: HardnessLevel | string,
  overrides?: Partial<Omit<HardnessProfile, "level" | "lockoutScheduleMs">> & { lockoutScheduleMs?: string | readonly number[] }
): HardnessProfile;
export function extractSubnetKey(ip: string): string;

export interface TrialLockoutEvent {
  ip: string;
  uaHash: string;
  subnet: string;
  scope: "ua" | "ip" | "subnet";
  tier: number;
  lockoutMs: number;
  reason: string;
  uaStrikes: number;
  ipStrikes: number;
}

export interface TrialRateLimiterOptions {
  hardness?: HardnessLevel | string;
  windowMs?: number;
  banMemoryMs?: number;
  uaLockoutThreshold?: number;
  ipHardThreshold?: number;
  maxTrialsPerWindow?: number;
  subnetHardThreshold?: number;
  lockoutScheduleMs?: string | readonly number[];
  baseLockoutMs?: number;
  maxLockoutMs?: number;
  penalizeBannedHits?: boolean;
  banHitExtendMs?: number;
  tarpitMs?: number;
  persistPath?: string;
  banStorePath?: string;
  persistDebounceMs?: number;
  powStepBits?: number;
  maxPowBits?: number;
  maxAdvisoriesPerUa?: number;
  maxAdvisoriesPerIp?: number;
  /** Sliding Tier-2 advisory budget window in ms (clamped to `[1000, windowMs]`). */
  advisoryWindowMs?: number;
  maxEntries?: number;
  onLockout?: ((event: TrialLockoutEvent) => void) | null;
}

export interface TrialCheckResult {
  allowed: boolean;
  blocked: boolean;
  scope: "none" | "ua" | "ip" | "subnet";
  retryAfterMs: number;
  extendedByMs?: number;
  tier: number;
  reason: string;
  uaStrikes: number;
  uaAdvisories: number;
  ipStrikes: number;
  ipAdvisories: number;
  extraPowBits: number;
  tarpitMs: number;
}

export interface TrialAdvisoryResult {
  allowed: boolean;
  exceeded: boolean;
  blocked: boolean;
  scope: "none" | "ua" | "ip" | "subnet";
  /** Current (or attempted, when `exceeded` is true) per-UA advisory count in the active window. */
  uaAdvisories: number;
  /** Current (or attempted, when `exceeded` is true) per-IP advisory count in the active window. */
  ipAdvisories: number;
  failure?: TrialFailureResult;
}

export interface TrialFailureResult {
  blocked: boolean;
  subnetBlocked?: boolean;
  scope: "none" | "ua" | "ip" | "subnet";
  tier: number;
  lockoutMs: number;
  retryAfterMs: number;
  uaStrikes: number;
  ipStrikes: number;
}

export interface TrialRateLimiterStats {
  activeUaBans: number;
  activeIpBans: number;
  activeSubnetBans: number;
  trackedUaKeys: number;
  trackedIps: number;
  totalFailures: number;
  totalProbes: number;
  totalAdvisories: number;
  totalLockouts: number;
}

export interface TrialRateLimiter {
  readonly hardness: string;
  readonly profile: HardnessProfile | null;
  readonly windowMs: number;
  readonly banMemoryMs: number;
  readonly uaLockoutThreshold: number;
  readonly ipHardThreshold: number;
  readonly maxTrialsPerWindow: number;
  readonly subnetHardThreshold: number;
  readonly maxAdvisoriesPerUa: number;
  readonly maxAdvisoriesPerIp: number;
  readonly advisoryWindowMs: number;
  readonly tarpitMs: number;
  readonly lockoutScheduleMs: readonly number[];
  readonly persistPath: string;
  check(opts?: { ip?: string; userAgent?: string; now?: number; recordHit?: boolean }): TrialCheckResult;
  computePowBits(baseBits: number, opts?: { ip?: string; userAgent?: string; now?: number }): number;
  recordFailure(opts?: {
    ip?: string;
    userAgent?: string;
    weight?: number;
    hard?: boolean;
    reason?: string;
    now?: number;
  }): TrialFailureResult;
  recordAdvisory(opts?: { ip?: string; userAgent?: string; reason?: string; now?: number }): TrialAdvisoryResult;
  recordProbe(opts?: { ip?: string; userAgent?: string; path?: string; reason?: string; hard?: boolean; now?: number }): TrialFailureResult;
  recordSuccess(opts?: { ip?: string; userAgent?: string; now?: number }): boolean;
  ban(opts?: { ip?: string; userAgent?: string; subnet?: string; ttlMs?: number; reason?: string; now?: number }): {
    ok: boolean;
    scope: "ua" | "ip" | "subnet";
    exp: number;
  };
  unban(opts?: { ip?: string; userAgent?: string; subnet?: string }): boolean;
  flush(now?: number): boolean;
  stats(now?: number): TrialRateLimiterStats;
  reset(): void;
}

export function computeDynamicPowBits(
  baseBits: number | { baseBits: number; strikes?: number; stepBits?: number; maxBits?: number },
  strikes?: number,
  opts?: { stepBits?: number; maxBits?: number }
): number;

export function createTrialRateLimiter(options?: TrialRateLimiterOptions): TrialRateLimiter;
