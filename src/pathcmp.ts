/**
 * Comparing local file paths as strings. On macOS and Linux a path is split on "/" only and
 * compared exactly, as before. On Windows both "\" and "/" separate segments, and comparisons
 * ignore case, as the file system does. Paths of remote machines (always POSIX) don't go
 * through here.
 */

type Platform = NodeJS.Platform;

const isWin = (platform: Platform): boolean => platform === "win32";
const SEPS_WIN = /[\\/]/;

/** Same file system location as far as strings go (case-insensitive on Windows). */
function fold(p: string, platform: Platform): string {
  return isWin(platform) ? p.replace(/\//g, "\\").toLowerCase() : p;
}

const endsWithSep = (p: string, platform: Platform): boolean => p.endsWith("/") || (isWin(platform) && p.endsWith("\\"));

/** `path` is `dir` or below it. */
export function isWithin(path: string, dir: string, platform: Platform = process.platform): boolean {
  const p = fold(path, platform);
  const d = fold(dir, platform);
  if (p === d) return true;
  const sep = isWin(platform) ? "\\" : "/";
  return p.startsWith(endsWithSep(d, platform) ? d : `${d}${sep}`);
}

/** The path's segments, without empty ones ("" for a leading "/"). */
export function segments(path: string, platform: Platform = process.platform): string[] {
  return path.split(isWin(platform) ? SEPS_WIN : "/").filter(Boolean);
}

/** The segments of `path` below `dir` (which `isWithin` must accept). */
export function segmentsBelow(path: string, dir: string, platform: Platform = process.platform): string[] {
  return segments(path.slice(dir.length), platform);
}

/** Last segment, for labels: "app" for "/code/app" or "C:\code\app". */
export function lastSegment(path: string, platform: Platform = process.platform): string {
  return path.split(isWin(platform) ? SEPS_WIN : "/").pop() || path;
}

/** "/" or, on Windows, a drive root such as "C:\" (nothing above it to walk to). */
export function isFsRoot(path: string, platform: Platform = process.platform): boolean {
  return path === "/" || (isWin(platform) && /^[A-Za-z]:[\\/]?$|^\\\\[^\\]+\\[^\\]+\\?$/.test(path));
}

/** Same path (case-insensitive on Windows). */
export function samePath(a: string, b: string, platform: Platform = process.platform): boolean {
  return fold(a, platform) === fold(b, platform);
}
