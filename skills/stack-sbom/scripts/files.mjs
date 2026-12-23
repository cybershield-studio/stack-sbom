/**
 * The one way the skill's scripts write a file of their own (design §6 rule
 * 1: nothing outside `<repository>/.stack-sbom/`).
 *
 * Every folder on the way from the repository must be a real folder, never
 * a link, and the file is written whole to a temporary file that is created
 * new (`wx`: an existing file or link at that name is an error, never
 * followed), then renamed into place. A stopped run leaves the old file, and
 * a link planted at any name cannot send the write elsewhere (Codex, K2b
 * round 2).
 */

import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, linkSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

/** The skill's name: its working folder in each repository and its folder in the cache are named after it. */
export const SKILL_NAME = "stack-sbom";

/** The release of this copy of the skill: its changelog's newest `## Release <number>`, or null when there is none to read. */
export function skillRelease() {
  try {
    return /^## Release (\d+) \(/m.exec(readFileSync(new URL("../CHANGELOG.md", import.meta.url), "utf8"))?.[1] ?? null;
  } catch {
    return null;
  }
}

/** The working folder in each repository: every path the scripts build into it starts here. */
export const FOLDER = `.${SKILL_NAME}`;

/**
 * What a person must not commit (design §5.5: `stack.json` may be committed,
 * and a team shares it). The probe and collection records and the built file
 * name hosts, images and registries; the gap report is the person's to send.
 * The standard copy lists every package, Grype's findings say which are
 * vulnerable, and Grype's database is large (export design §5a.2). A
 * release file and a saved image are large, and are another party's files.
 */
export const IGNORED = ["probes/", "parts/", "out/", "uploads/", "export/", "grype/", "grype-db/", "release/", "images/", "gap-report.txt", "*.draft.json", ".*.tmp", "*.lock"];

/**
 * The folder `<root>/.stack-sbom/<...folders>`, made when missing,
 * each step a real folder, never a link. Throws an Error that says why.
 * The first time, it writes the folder's `.gitignore`.
 */
export function folderInside(root, folders) {
  let current = root;
  for (const folder of [FOLDER, ...folders]) {
    current = path.join(current, folder);
    // Two runs may make it at once: the one that loses finds it made, and checks it as any found folder (K13).
    if (!existsSync(current) && !isLink(current)) {
      try {
        mkdirSync(current);
      } catch (error) {
        if (error?.code !== "EEXIST") throw error;
      }
    }
    if (isLink(current) || !lstatSync(current).isDirectory()) throw new Error(`${path.relative(root, current)} is not a folder; nothing was written.`);
  }
  // Written the first time, and given any line a later version adds: a folder from before `uploads/` gets it too (Codex, K5 round 5).
  const ignore = path.join(root, FOLDER, ".gitignore");
  // Git does not read a link as ignore rules: the private records would be committable (Codex, K5 round 6).
  if (isLink(ignore)) throw new Error(`${path.relative(root, ignore)} is a link; make it a plain file. Nothing was written.`);
  // Made whole, then linked in place: a run at the same moment never reads it half written (K13).
  let made = false;
  if (!existsSync(ignore)) {
    const draft = path.join(root, FOLDER, `.gitignore.${process.pid}.${randomBytes(8).toString("hex")}.tmp`);
    writeFileSync(draft, `${IGNORED.join("\n")}\n`, { flag: "wx" });
    try {
      linkSync(draft, ignore);
      made = true;
    } catch (error) {
      if (error?.code !== "EEXIST") throw error;
    } finally {
      rmSync(draft, { force: true });
    }
  }
  if (!made) {
    if (isLink(ignore)) throw new Error(`${path.relative(root, ignore)} is a link; make it a plain file. Nothing was written.`);
    const present = readFileSync(ignore, "utf8").split(/\r?\n/);
    const missing = IGNORED.filter((line) => !present.includes(line));
    if (missing.length > 0) appendFileSync(ignore, `${present.at(-1) === "" ? "" : "\n"}${missing.join("\n")}\n`);
  }
  return current;
}

/**
 * Writes `text` to `<root>/.stack-sbom/<...parts>`. Returns the
 * written path, or throws an Error whose message says why nothing was written.
 */
export function writeInside(root, parts, text) {
  const current = folderInside(root, parts.slice(0, -1));
  const target = path.join(current, parts.at(-1));
  if (isLink(target)) throw new Error(`${path.relative(root, target)} is a link; nothing was written.`);
  const temporary = path.join(current, `.${parts.at(-1)}.${randomBytes(8).toString("hex")}.tmp`);
  writeFileSync(temporary, text, { flag: "wx" });
  try {
    renameSync(temporary, target);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
  return target;
}

/**
 * A lock of one name in `<root>/.stack-sbom/`, so that two runs on
 * one machine do not both change what one of them read (K13: several app
 * instances, repeated at the same time). Waits up to `waitMs`. Returns the
 * release function, or null when another run holds it.
 *
 * Each run makes a file of its own, `<name>.<pid>.<token>.lock`, then lists
 * the others of the name. It holds the lock when none is left; otherwise it
 * removes its own and tries again. Of two runs, the later always sees the
 * earlier one's file, so both cannot hold it. A file whose process is gone
 * is removed: it can never be a live run's, so no takeover can remove a
 * live lock (Codex, K13 rounds 1 and 2).
 *
 * A lock held is removed when the run ends: at exit, and on Ctrl+C or a
 * termination signal, which end Node without its exit event. Only a kill
 * that no process can catch leaves one, for the next run's check of its pid.
 */
export function takeLock(root, name, { waitMs = 0 } = {}) {
  return takeLockIn(folderInside(root, []), name, { waitMs });
}

/** The same lock in a folder the caller has checked: Grype's shared database folder's parent, held by one Docker run at a time. */
export function takeLockIn(folder, name, { waitMs = 0 } = {}) {
  const until = Date.now() + waitMs;
  for (;;) {
    const mine = `${name}.${process.pid}.${randomBytes(16).toString("hex")}.lock`;
    writeFileSync(path.join(folder, mine), "", { flag: "wx" });
    if (liveLocks(folder, name).every((entry) => entry === mine)) return hold(path.join(folder, mine));
    rmSync(path.join(folder, mine), { force: true });
    if (Date.now() >= until) return null;
    // A random pause, so that two runs that met do not meet again.
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50 + Math.floor(Math.random() * 150));
  }
}

/** The lock files this run holds, removed however it ends. */
const held = new Set();
const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];

function releaseAll() {
  for (const file of held) rmSync(file, { force: true });
  held.clear();
}

/** The release of one lock file; the first lock sets the handlers that release them all. */
function hold(file) {
  if (held.size === 0) {
    process.once("exit", releaseAll);
    // Released, then the same signal again: the run ends as the signal would have ended it.
    for (const signal of SIGNALS) process.once(signal, () => { releaseAll(); process.kill(process.pid, signal); });
  }
  held.add(file);
  return () => {
    held.delete(file);
    rmSync(file, { force: true });
  };
}

/** The lock files of `name` whose process runs; those of a process that is gone are removed. */
function liveLocks(folder, name) {
  const live = [];
  for (const entry of readdirSync(folder)) {
    if (!entry.startsWith(`${name}.`)) continue;
    const pid = /^\.([0-9]+)\.[0-9a-f]{32}\.lock$/.exec(entry.slice(name.length))?.[1];
    if (pid === undefined) continue;
    try {
      process.kill(Number(pid), 0);
      live.push(entry);
    } catch (error) {
      if (error?.code === "ESRCH") rmSync(path.join(folder, entry), { force: true });
      else live.push(entry);
    }
  }
  return live;
}

function isLink(file) {
  try {
    return lstatSync(file).isSymbolicLink();
  } catch {
    return false;
  }
}

/**
 * The parts of an instance as one text: every field of each unit but its
 * `bom_ref` and its approval, keys in order. A probe record names the parts
 * it was made for, so any change to a part, a field added later included,
 * makes the record stale (Codex, K2b rounds 5 and 7).
 */
export function partsKey(instance) {
  const units = Array.isArray(instance?.units) ? instance.units : [];
  const fields = (unit) => (unit && typeof unit === "object"
    // A link to a detected unit changes nothing a probe read (amendment 2026-12-04 §10.3); nor does a saved decline, which collect.mjs reads (owner, 2026-12-12).
    ? Object.keys(unit).filter((key) => key !== "bom_ref" && key !== "approved_commands" && key !== "detected" && key !== "not_covered").sort().map((key) => [key, unit[key] ?? null])
    : unit);
  return JSON.stringify(units.map(fields));
}

/**
 * The saved declines (each unit's `not_covered`) a collection was made
 * under: a collection is bound to them, so one made under a decline the
 * person has since changed is never built or uploaded (Codex, saved decline
 * round 2). `[]` when none, as for a collection made before the key.
 */
export function declinesKey(instance) {
  const units = Array.isArray(instance?.units) ? instance.units : [];
  return JSON.stringify(units.filter((unit) => unit && Array.isArray(unit.not_covered)).map((unit) => [unit.name, [...unit.not_covered].sort()]).sort((a, b) => String(a[0]).localeCompare(String(b[0]))));
}

/**
 * A hash of the answers a built file depends on: a file is bound to the
 * answers it was built from (Codex, K5 round 5). The asset, the stop before
 * upload and the approval do not change the file, and the upload itself
 * saves the asset's id, so they are left out (Codex, K5 round 7). So is a
 * unit's link to a detected unit: it changes no answer the file holds
 * (Codex, K14 round 5). So is the standard copy's answer: it is saved after
 * the build, and the upload must still take that build (export design §6).
 */
export function answersKey(instance) {
  const { asset: _asset, stop_before_upload: _stop, standard_export: _export, ...rest } = instance ?? {};
  // A saved decline stays in: a file built under one is not uploaded once it changes (Codex, saved decline round 1).
  const units = Array.isArray(rest.units) ? rest.units.map((unit) => (unit && typeof unit === "object" ? (({ approved_commands: _approved, detected: _detected, ...other }) => other)(unit) : unit)) : rest.units;
  return createHash("sha256").update(JSON.stringify({ ...rest, units })).digest("hex");
}
