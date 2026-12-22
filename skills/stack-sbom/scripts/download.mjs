/**
 * A program the skill downloads after the person's yes, and keeps in its own
 * folder of the user's cache folder: Syft (`syft.mjs`) and Grype
 * (`grype.mjs`). One copy of the rules: the pin in `routes.json`, the https
 * download, the check of the archive and of the program, the folders it is
 * kept in, and the check before each use. Nothing is installed: no system
 * path, no change to `PATH`, no package manager.
 */

import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, chownSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { SKILL_NAME } from "./files.mjs";
import { plain, redacted } from "./cli.mjs";

/** A home connection takes a minute or two for 30 MB; a slow one, longer. */
const DOWNLOAD_TIMEOUT_MS = 15 * 60 * 1000;

/**
 * The skill's folder in the user's cache folder: `$XDG_CACHE_HOME`, else
 * `~/Library/Caches` on a Mac, `%LOCALAPPDATA%` on Windows, `~/.cache`
 * elsewhere. Grype's shared database and the downloaded programs live there.
 * @param {Record<string, string | undefined>} [env]
 * @param {string} [platform]
 * @param {string} [home]
 */
export function skillCache(env = process.env, platform = process.platform, home = homedir()) {
  const cache = env.XDG_CACHE_HOME && path.isAbsolute(env.XDG_CACHE_HOME) ? env.XDG_CACHE_HOME
    : platform === "darwin" ? path.join(home, "Library", "Caches")
      : platform === "win32" ? (env.LOCALAPPDATA || path.join(home, "AppData", "Local"))
        : path.join(home, ".cache");
  return path.join(cache, SKILL_NAME);
}

/**
 * The pinned file of a tool for this machine, or null when none is offered
 * (Windows, another architecture), or when the table is for another version
 * than the tested one.
 */
export function toolPin(routes, tool, platform = process.platform, arch = process.arch) {
  const table = routes[`${tool}_download`];
  if (!table || table.version !== routes[`${tool}_tested`]) return null;
  return table.files?.[`${platform}-${arch}`] ?? null;
}

/** Where a downloaded program is kept: `<cache>/stack-sbom/<tool>/<version>/<tool>`. */
export const keptProgram = (tool, version, cache = skillCache()) => path.join(cache, tool, version, tool);

const sha256File = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

/** No one but the owner may write: neither the group nor others. */
const ownerOnlyWrites = (stat) => (stat.mode & 0o022) === 0;
const me = () => process.getuid?.() ?? -1;

/**
 * Whether a path is the person's own, as the program the skill runs needs
 * it: not a link, of the kind asked, owned by this user, and writable by no
 * one else. A hash checked before the run proves nothing when another user
 * can replace the file after it (Codex, Syft download round 1). Access
 * control lists are not read: one that lets another user write the
 * person's own cache folder is the person's own grant (round 4, declined).
 */
function ownedHere(file, kind) {
  try {
    const stat = lstatSync(file);
    if (stat.isSymbolicLink() || !(kind === "folder" ? stat.isDirectory() : stat.isFile())) return false;
    return stat.uid === me() && ownerOnlyWrites(stat);
  } catch {
    return false;
  }
}

/**
 * The cache folder's real path when no other user can move what is in it,
 * else null. It is the person's to set (a link to another disk is followed,
 * as for Grype's database), so it is resolved first; then each folder from
 * it up to `/` is this user's or the system's, and writable by no one else
 * or sticky, as `/tmp` is. Every folder above counts, not only the cache
 * folder: another user's folder anywhere on the way could be renamed, with
 * a copy of the whole path in its place (Codex, round 3). Sticky counts only
 * in a folder of this user's or the system's: the owner of a sticky folder
 * may still rename what is in it (round 2).
 */
function trustedCache(cache) {
  let folder;
  try {
    folder = realpathSync(cache);
  } catch {
    return null;
  }
  for (let current = folder; ; current = path.dirname(current)) {
    try {
      const stat = lstatSync(current);
      if (!stat.isDirectory() || !(stat.uid === me() || stat.uid === 0) || !(ownerOnlyWrites(stat) || (stat.mode & 0o1000) !== 0)) return null;
    } catch {
      return null;
    }
    if (path.dirname(current) === current) return folder;
  }
}

/** The skill's three folders above the program, from the top: `stack-sbom`, `<tool>`, `<version>`. */
const foldersOf = (program) => {
  const version = path.dirname(program);
  const tool = path.dirname(version);
  return [path.dirname(tool), tool, version];
};

/**
 * The kept copy's real path when it can run, else null: a plain file,
 * owned by this user and writable by no one else, in the skill's own
 * folders (the same, none a link) under a trusted cache folder, whose
 * SHA-256 is the pinned one. The real path is the one run, so no link on
 * the way is read twice.
 */
export function readyCopy(program, pin) {
  if (!pin) return null;
  const cache = trustedCache(path.dirname(foldersOf(program)[0]));
  if (cache === null) return null;
  const real = path.join(cache, path.relative(path.dirname(foldersOf(program)[0]), program));
  if (!foldersOf(real).every((folder) => ownedHere(folder, "folder")) || !ownedHere(real, "file")) return null;
  try {
    return sha256File(real) === pin.program_sha256 ? real : null;
  } catch {
    return null;
  }
}

const megabytes = (bytes) => `about ${Math.round(bytes / 1_000_000)} MB`;

/** The size of the download, said to the person: the archive, and the program once unpacked. */
export const downloadSize = (pin) => `${megabytes(pin.archive_size)} to download, ${megabytes(pin.program_size)} on disk`;

/** The path as the person reads it: their home as `~`, so no user name is printed. */
export function shownPath(file) {
  const home = homedir();
  return redacted(file.startsWith(`${home}${path.sep}`) ? `~${file.slice(home.length)}` : file);
}

/**
 * Makes the skill's folders in the cache, each a real folder and never
 * through a link. The cache folder itself is the person's own and is
 * followed, as for Grype's database. Returns the program's real path,
 * under the cache folder's real path as checked: every later write goes
 * there, so a link on the way that is changed during the download sends
 * nothing elsewhere (Codex, round 5). Throws with the shown path.
 */
function prepareFolders(program, label) {
  const folders = foldersOf(program);
  const cache = path.dirname(folders[0]);
  try {
    mkdirSync(cache, { recursive: true });
  } catch (error) {
    if (error?.code !== "EEXIST") throw new Error(`${shownPath(cache)} could not be made (${error?.code ?? "an error"}).`);
  }
  const real = trustedCache(cache);
  if (real === null) throw new Error(`${shownPath(cache)}, or a folder above it, can be written by another user: ${label} is not kept there.`);
  const target = path.join(real, path.relative(cache, program));
  for (const folder of foldersOf(target)) {
    try {
      mkdirSync(folder, { mode: 0o700 });
    } catch (error) {
      if (error?.code !== "EEXIST") throw new Error(`${shownPath(folder)} could not be made (${error?.code ?? "an error"}).`);
    }
    if (!ownedHere(folder, "folder")) throw new Error(`${shownPath(folder)} is a link, not a folder, or not only yours to write: ${label} is not kept there.`);
  }
  return target;
}

/**
 * The download, after the person's yes. Every file is written under a new
 * name no one can guess, checked, then renamed into place: a stopped run or
 * a second run at the same moment never leaves a half-written program.
 * Returns `{ ok: true }` or `{ ok: false, why }`.
 * @param {{ tool: string, label: string, install: string, pin: { archive: string, archive_sha256: string, archive_size: number, program_sha256: string } | null, program: string, release: string, fetchArchive?: (url: string, size: number) => Promise<Buffer> }} options `tool` is the program's name in the archive, `label` its name to the person
 */
export async function downloadProgram({ tool, label, install, pin, program, release, fetchArchive = fetchHttps }) {
  if (!pin) return { ok: false, why: `no download is offered for this machine: ${install}` };
  let target;
  try {
    target = prepareFolders(program, label);
  } catch (error) {
    return { ok: false, why: plain(error instanceof Error ? error.message : error) };
  }
  const folder = path.dirname(target);
  const unique = `${process.pid}.${randomBytes(8).toString("hex")}`;
  const archive = path.join(folder, `.${pin.archive}.${unique}.tmp`);
  const unpacked = path.join(folder, `.unpack.${unique}.tmp`);
  try {
    let bytes;
    try {
      bytes = await fetchArchive(`${release}${pin.archive}`, pin.archive_size);
    } catch (error) {
      return { ok: false, why: `the download failed (${plain(error instanceof Error ? error.message : error)})` };
    }
    const got = createHash("sha256").update(bytes).digest("hex");
    if (got !== pin.archive_sha256) return { ok: false, why: `the archive's SHA-256 is ${got}, not the pinned ${pin.archive_sha256}: it was removed, and nothing was kept` };
    writeFileSync(archive, bytes, { flag: "wx", mode: 0o600 });
    mkdirSync(unpacked, { mode: 0o700 });
    const tar = spawnSync("tar", ["-xzf", archive, "-C", unpacked, tool], { encoding: "utf8", timeout: 5 * 60 * 1000 });
    const inside = path.join(unpacked, tool);
    if (tar.status !== 0 || !existsSync(inside)) return { ok: false, why: "tar could not unpack the program from the archive" };
    const stat = lstatSync(inside);
    if (stat.isSymbolicLink() || !stat.isFile()) return { ok: false, why: `the archive's ${tool} is not a plain file` };
    const program256 = sha256File(inside);
    if (program256 !== pin.program_sha256) return { ok: false, why: `the program's SHA-256 is ${program256}, not the pinned ${pin.program_sha256}: nothing was kept` };
    // As root, tar keeps the publisher's user id on the file, and `ownedHere` would refuse the copy (measured on Linux, 2026-12-22).
    // Not tar's `-o`: the approved command list names `tar -xzf`, and a changed list is approved again by everyone.
    if (me() === 0) chownSync(inside, 0, process.getgid());
    chmodSync(inside, 0o755);
    renameSync(inside, target);
    return { ok: true };
  } catch (error) {
    // A full disk or a folder that cannot be written: said by its code and the shown path, never Node's message with the full one (Codex, Grype download round 2).
    return { ok: false, why: plain(`${shownPath(folder)} could not be written (${error?.code ?? "an error"})`) };
  } finally {
    // A folder that cannot be searched refuses the clean-up too: the answer above is already said (Antigravity).
    for (const left of [archive, unpacked]) {
      try {
        rmSync(left, { recursive: true, force: true });
      } catch {
        // Nothing was written there, or it stays under its temporary name and is never run.
      }
    }
  }
}

/**
 * The archive over https. Each of the release's redirects is followed by
 * hand, so none can reach plain http (Codex, Syft download round 1), and
 * the body is read only up to the pinned size: a larger one is stopped,
 * never held whole in memory.
 */
export async function fetchHttps(url, size) {
  const signal = AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS);
  let address = url;
  let response;
  for (let hop = 0; ; hop += 1) {
    if (!address.startsWith("https://")) throw new Error("the release redirected away from https");
    response = await fetch(address, { signal, redirect: "manual" });
    if (response.status < 300 || response.status >= 400) break;
    const next = response.headers.get("location");
    await response.body?.cancel();
    if (!next || hop >= 5) throw new Error("too many redirects");
    address = new URL(next, address).href;
  }
  if (!response.ok || !response.body) throw new Error(`HTTP ${response.status}`);
  const chunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    total += chunk.length;
    if (total > size) {
      await response.body.cancel().catch(() => {});
      throw new Error(`the archive is larger than the pinned ${size} bytes`);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
