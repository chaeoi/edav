// Runtime constants and environment-configurable limits for Pure D1 storage.

/**
 * Chunk size for splitting files larger than 1 MB across D1 blob rows.
 * D1 enforces a 2 MB row limit; 1 MB leaves ample room for AES-GCM overhead,
 * metadata columns, and RPC serialization.
 */
export const CHUNK_SIZE = 1_000_000;

/**
 * Hard ceiling per file to stay well under Cloudflare Pages Functions'
 * 128 MB isolate memory limit during buffered PUT/GET and AES-GCM operations.
 */
export const HARD_MAX_FILE_BYTES = 25_000_000;

export const DEFAULT_MAX_FILE_BYTES = 10_000_000;
export const DEFAULT_MIN_FILE_BYTES = 0;

/**
 * Default per-user quota (400 MB) leaves headroom inside D1's 500 MB
 * free-tier database limit for metadata, versions, and trash.
 */
export const DEFAULT_MAX_TOTAL_BYTES = 400_000_000;
export const DEFAULT_MAX_FILES = 10_000;

export const MIN_PASSWORD_LENGTH = 16;
export const GC_DELETE_BATCH_SIZE = 50;

function parseNonNegInt(raw, fallback) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const value = String(raw).trim();
  const n = Number(value);
  return /^\d+$/.test(value) && Number.isSafeInteger(n) ? n : fallback;
}

export function getLimits(env = {}) {
  const configuredMax = parseNonNegInt(env.MAX_FILE_BYTES, DEFAULT_MAX_FILE_BYTES);
  return {
    maxFile: Math.min(configuredMax, HARD_MAX_FILE_BYTES),
    minFile: parseNonNegInt(env.MIN_FILE_BYTES, DEFAULT_MIN_FILE_BYTES),
    maxTotal: parseNonNegInt(env.MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_BYTES),
    maxFiles: parseNonNegInt(env.MAX_FILES, DEFAULT_MAX_FILES),
  };
}
