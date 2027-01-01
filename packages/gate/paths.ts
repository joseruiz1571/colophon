/**
 * Canonical paths for the sandbox check. The policy decides on a string, so a
 * symlink inside a permitted directory that points outside it would pass a
 * string-prefix test while the write lands elsewhere (S61). The gate and the
 * hook resolve links first and hand the policy the real location; the policy
 * itself is unchanged. This module transforms an input and never names an
 * effect.
 *
 * Not covered: a link swapped between this check and the tool's own open (a
 * check-then-use gap no path-based check closes), and tools that resolve
 * paths differently from the filesystem.
 */
import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";

const MAX_LINK_HOPS = 40;

function linkTarget(p: string): string | undefined {
  try {
    return lstatSync(p).isSymbolicLink() ? readlinkSync(p) : undefined;
  } catch {
    return undefined; // does not exist, or cannot be looked at
  }
}

/**
 * Where a write to `p` would land, walked one component at a time as the
 * filesystem does: a link is followed even when its target does not exist yet,
 * and `..` goes up from where the link led, not from where it was written. The
 * part that exists takes the spelling `real` gives it. Undefined when the links
 * never end, which no write gets through.
 */
export function landingPath(p: string, real: (p: string) => string = realpathSync): string | undefined {
  const todo = (isAbsolute(p) ? p : `${process.cwd()}/${p}`).split("/");
  let at = "/";
  let hops = 0;
  while (todo.length > 0) {
    const part = todo.shift()!;
    if (part === "" || part === ".") continue;
    if (part === "..") {
      at = dirname(at);
      continue;
    }
    const next = join(at, part);
    const to = linkTarget(next);
    if (to === undefined) {
      at = next;
      continue;
    }
    if (++hops > MAX_LINK_HOPS) return undefined;
    if (isAbsolute(to)) at = "/";
    todo.unshift(...to.split("/"));
  }
  const tail: string[] = [];
  for (let head = at; ; head = dirname(head)) {
    try {
      return join(real(head), ...tail);
    } catch {
      if (head === dirname(head)) return at;
      tail.unshift(basename(head));
    }
  }
}

/** `landingPath`, or the path as given when its links never end. */
export function realpathLoose(abs: string): string {
  return landingPath(abs) ?? abs;
}

/**
 * The path as the policy should see it: cwd-relative when the real location is
 * inside the real cwd, absolute otherwise (which no relative sandbox prefix
 * admits). `cwd` defaults to the process's.
 *
 * `..` after a link has two readings. The filesystem goes up from where the
 * link led; a tool that tidies the text first goes up from where it was
 * written. The gate cannot know which one a tool uses, so when they land in
 * different places the path is handed over as written, and the policy admits no
 * path that still holds `..` (S110). A link loop is handed over as absolute.
 */
export function canonicalPath(cwd: string | undefined, p: string): string {
  const base = resolve(cwd ?? process.cwd());
  const lexical = resolve(base, p);
  const real = landingPath(lexical);
  const walked = landingPath(isAbsolute(p) ? p : `${base}/${p}`);
  if (real !== walked) return p;
  if (real === undefined) return lexical;
  const rel = relative(realpathLoose(base), real);
  if (rel === "") return ".";
  if (!rel.startsWith("..") && !isAbsolute(rel)) return rel;
  // Really outside. Report the path as written when it was written outside too,
  // and the real location when a link inside the cwd is what carries it out.
  const lexRel = relative(base, lexical);
  return lexRel.startsWith("..") || isAbsolute(lexRel) ? lexical : real;
}

/**
 * The path as a packet should name it: relative to the working directory when
 * the real location is inside it, as written otherwise. Both sides are resolved
 * through symlinks first. `process.cwd()` reports the real directory, so a path
 * reached through a link (macOS's /var, a linked home or state folder) would
 * otherwise compare as outside and keep this machine's absolute path (S91).
 */
export function packetPath(p: string): string {
  const rel = relative(realpathLoose(process.cwd()), realpathLoose(resolve(p)));
  return rel.length > 0 && !rel.startsWith("..") && !isAbsolute(rel) ? rel : p;
}
