#!/usr/bin/env node
/**
 * Which Syft runs, and the download when none is installed (owner,
 * 2026-12-11: Syft is no longer a step to do before the skill).
 *
 *   node scripts/syft.mjs --status [--json]
 *   node scripts/syft.mjs --download [--json]
 *
 * - The order: an installed Syft at `syft_tested` or newer (as before; a
 *   newer one runs with a note); else the copy this script downloaded, at
 *   `syft_tested`; else none, and the person is offered the download.
 * - `--status` runs nothing but `syft version` and writes nothing. It says
 *   which Syft would run, or the offer and its size.
 * - `--download` is the person's yes. It downloads the release archive for
 *   this machine from `syft_download.release`, checks it against the SHA-256
 *   pinned in `routes.json` (taken from the release's checksum file by
 *   `scripts/deployed-stack-sbom/syft-pins.mjs`), unpacks only the `syft`
 *   program with the system's `tar`, checks the program against its own
 *   pinned hash, and keeps it as
 *   `deployed-stack-sbom/syft/<version>/syft` in the user's cache folder,
 *   beside Grype's database. Nothing is installed: no system path, no change
 *   to `PATH`, no package manager. Delete the folder to remove it.
 * - The kept copy is checked against its pinned hash before each use: a
 *   changed file, or a link, is never run.
 * - Windows and other machines are offered no download: install Syft.
 * - `collect.mjs` and `repeat.mjs` never download and never ask: they use
 *   what is here, or say that a part was not collected and why.
 *
 * Exit: 0 Syft can run here (or `--status`); 1 the download failed;
 * 2 a usage error, or no download for this machine.
 */

import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { compareVersions } from "./capability.mjs";
import { fail, plain, redacted } from "./cli.mjs";

const USAGE = "Usage: node scripts/syft.mjs (--status | --download) [--json]";
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROUTES = JSON.parse(readFileSync(path.join(HERE, "..", "routes.json"), "utf8"));
const INSTALL = "install Syft (brew install syft, or the release from github.com/anchore/syft)";
/** A home connection takes a minute or two for 30 MB; a slow one, longer. */
const DOWNLOAD_TIMEOUT_MS = 15 * 60 * 1000;

/**
 * The skill's folder in the user's cache folder: `$XDG_CACHE_HOME`, else
 * `~/Library/Caches` on a Mac, `%LOCALAPPDATA%` on Windows, `~/.cache`
 * elsewhere. Grype's shared database and the downloaded Syft live there.
 * @param {Record<string, string | undefined>} [env]
 * @param {string} [platform]
 * @param {string} [home]
 */
export function skillCache(env = process.env, platform = process.platform, home = homedir()) {
  const cache = env.XDG_CACHE_HOME && path.isAbsolute(env.XDG_CACHE_HOME) ? env.XDG_CACHE_HOME
    : platform === "darwin" ? path.join(home, "Library", "Caches")
      : platform === "win32" ? (env.LOCALAPPDATA || path.join(home, "AppData", "Local"))
        : path.join(home, ".cache");
  return path.join(cache, "deployed-stack-sbom");
}

/** The pinned file for this machine, or null when none is offered (Windows, another architecture). */
export function pinFor(platform = process.platform, arch = process.arch, routes = ROUTES) {
  if (routes.syft_download?.version !== routes.syft_tested) return null;
  return routes.syft_download.files?.[`${platform}-${arch}`] ?? null;
}

/** Where the downloaded program is kept: `<cache>/deployed-stack-sbom/syft/<version>/syft`. */
export const downloadedProgram = (cache = skillCache(), version = ROUTES.syft_tested) => path.join(cache, "syft", version, "syft");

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

/** The skill's three folders above the program, from the top: `deployed-stack-sbom`, `syft`, `<version>`. */
const foldersOf = (program) => {
  const version = path.dirname(program);
  const syft = path.dirname(version);
  return [path.dirname(syft), syft, version];
};

/**
 * The kept copy's real path when it can run, else null: a plain file,
 * owned by this user and writable by no one else, in the skill's own
 * folders (the same, none a link) under a trusted cache folder, whose
 * SHA-256 is the pinned one. The real path is the one run, so no link on
 * the way is read twice.
 */
export function readyProgram(program = downloadedProgram(), pin = pinFor()) {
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

/** Whether the kept copy can run (`readyProgram`). */
export const downloadedReady = (program = downloadedProgram(), pin = pinFor()) => readyProgram(program, pin) !== null;

/** The installed Syft's version, or null when none answers. */
export function installedVersion() {
  const result = spawnSync("syft", ["version"], { encoding: "utf8", timeout: 90_000, env: { ...process.env, SYFT_CHECK_FOR_APP_UPDATE: "false" } });
  if (result.error || result.status !== 0) return null;
  return result.stdout.match(/^Version:\s*v?(\S+)/m)?.[1] ?? null;
}

const megabytes = (bytes) => `about ${Math.round(bytes / 1_000_000)} MB`;

/** The size of the download, said to the person: the archive, and the program once unpacked. */
export const downloadSize = (pin) => `${megabytes(pin.archive_size)} to download, ${megabytes(pin.program_size)} on disk`;

/**
 * Which Syft would run here, from what is found (the arguments are for the
 * tests). `way`: `installed`, `downloaded`, or null. `version`: the one that
 * would run, or the installed one when it is too old and nothing else is
 * here, or null. `command`: what to run. `offer`: `download` when the
 * person can be offered it, else null; `size` with it.
 * @param {{ installed?: string | null, ready?: boolean, pin?: { archive_size: number, program_size: number } | null, program?: string, tested?: string }} [found]
 */
export function syftStatus({ installed = installedVersion(), ready, pin = pinFor(), program, tested = ROUTES.syft_tested } = {}) {
  const order = compareVersions(installed, tested);
  if (installed !== null && order !== null && order >= 0) return { way: "installed", version: installed, command: "syft", installed, offer: null };
  // The kept copy's real path, hashed once here (about 90 MB); the tests say `ready` and `program` instead.
  const found = ready === undefined ? readyProgram() : ready ? program : null;
  if (found) return { way: "downloaded", version: tested, command: found, installed, offer: null };
  return { way: null, version: installed, command: null, installed, offer: pin ? "download" : null, ...(pin ? { size: downloadSize(pin) } : {}) };
}

/**
 * The program to run for one scan, checked again now: the downloaded copy
 * is hashed before each use, not once for a whole collection (Codex, round
 * 2). Null when it changed since: that scan does not run.
 */
export const commandNow = (status, pin = pinFor()) => (status.way !== "downloaded" ? status.command : readyProgram(status.command, pin));

/** Why no Syft can run here, and what the person can do: one line, for the plan and the collection. */
export function noSyftLine(status, tested = ROUTES.syft_tested) {
  const found = status.installed === null ? "Syft is not on this machine" : `Syft ${status.installed} is older than the tested ${tested}`;
  return status.offer === "download"
    ? `${found}: with the person's yes, download Syft ${tested} to the cache folder (node scripts/syft.mjs --download, ${status.size}), or ${INSTALL} at ${tested} or newer`
    : `${found}: ${INSTALL} at ${tested} or newer`;
}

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
function prepareFolders(program) {
  const folders = foldersOf(program);
  const cache = path.dirname(folders[0]);
  try {
    mkdirSync(cache, { recursive: true });
  } catch (error) {
    if (error?.code !== "EEXIST") throw new Error(`${shownPath(cache)} could not be made (${error?.code ?? "an error"}).`);
  }
  const real = trustedCache(cache);
  if (real === null) throw new Error(`${shownPath(cache)}, or a folder above it, can be written by another user: Syft is not kept there.`);
  const target = path.join(real, path.relative(cache, program));
  for (const folder of foldersOf(target)) {
    try {
      mkdirSync(folder, { mode: 0o700 });
    } catch (error) {
      if (error?.code !== "EEXIST") throw new Error(`${shownPath(folder)} could not be made (${error?.code ?? "an error"}).`);
    }
    if (!ownedHere(folder, "folder")) throw new Error(`${shownPath(folder)} is a link, not a folder, or not only yours to write: Syft is not kept there.`);
  }
  return target;
}

/**
 * The download, after the person's yes. Every file is written under a new
 * name no one can guess, checked, then renamed into place: a stopped run or
 * a second run at the same moment never leaves a half-written program.
 * Returns `{ ok: true }` or `{ ok: false, why }`.
 * @param {{ pin?: { archive: string, archive_sha256: string, archive_size: number, program_sha256: string } | null, program?: string, release?: string, fetchArchive?: (url: string, size: number) => Promise<Buffer> }} [options] the tests give the pin, the place and the archive
 */
export async function downloadSyft({ pin = pinFor(), program = downloadedProgram(), release = ROUTES.syft_download?.release, fetchArchive = fetchHttps } = {}) {
  if (!pin) return { ok: false, why: `no download is offered for this machine: ${INSTALL}` };
  let target;
  try {
    target = prepareFolders(program);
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
    const tar = spawnSync("tar", ["-xzf", archive, "-C", unpacked, "syft"], { encoding: "utf8", timeout: 5 * 60 * 1000 });
    const inside = path.join(unpacked, "syft");
    if (tar.status !== 0 || !existsSync(inside)) return { ok: false, why: "tar could not unpack the program from the archive" };
    const stat = lstatSync(inside);
    if (stat.isSymbolicLink() || !stat.isFile()) return { ok: false, why: "the archive's syft is not a plain file" };
    const program256 = sha256File(inside);
    if (program256 !== pin.program_sha256) return { ok: false, why: `the program's SHA-256 is ${program256}, not the pinned ${pin.program_sha256}: nothing was kept` };
    chmodSync(inside, 0o755);
    renameSync(inside, target);
    return { ok: true };
  } finally {
    rmSync(archive, { force: true });
    rmSync(unpacked, { recursive: true, force: true });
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

function say(json, out, lines) {
  if (json) console.log(JSON.stringify(redacted(out), null, 2));
  else console.log(lines.map(plain).join("\n"));
}

/** The status as the person and the agent read it. */
function statusLines(status) {
  if (status.way === "installed") {
    const newer = compareVersions(status.version, ROUTES.syft_tested) === 1;
    return [`Syft ${status.version} is installed here${newer ? `, newer than the tested ${ROUTES.syft_tested}: it runs, and its output may differ` : ""}. Nothing to download.`];
  }
  if (status.way === "downloaded") return [`Syft ${status.version}, downloaded by the skill, is in ${shownPath(status.command)}. Nothing to download.`];
  if (status.offer !== "download") return [`${noSyftLine(status)}. The skill offers no download on this machine.`];
  return [
    `${status.installed === null ? "Syft is not on this machine" : `Syft ${status.installed} is older than the tested ${ROUTES.syft_tested}`}. The skill needs it to read each container's image.`,
    `With the person's yes, the skill downloads Syft ${ROUTES.syft_tested} from its publisher's release (${status.size}),`,
    "checks it against the SHA-256 the skill pins, and keeps it in your cache folder:",
    `${shownPath(downloadedProgram())}. Nothing is installed; delete that folder to remove it. Later runs use it, and never download again.`,
    "",
    "Ask the person. On their yes, run: node scripts/syft.mjs --download",
  ];
}

async function main(argv) {
  const json = argv.includes("--json");
  const rest = argv.filter((arg) => arg !== "--json");
  if (rest.length !== 1 || !["--status", "--download"].includes(rest[0])) fail(USAGE);
  const status = syftStatus();
  if (rest[0] === "--status" || status.way !== null) {
    say(json, { ...status, command: status.command ? shownPath(status.command) : null, tested: ROUTES.syft_tested }, statusLines(status));
    return;
  }
  if (status.offer !== "download") fail(`${noSyftLine(status)}.`);
  const done = await downloadSyft();
  if (!done.ok) {
    say(json, { downloaded: false, why: done.why }, [`Syft was not downloaded: ${done.why}.`]);
    process.exitCode = 1;
    return;
  }
  const program = downloadedProgram();
  say(json, { downloaded: true, version: ROUTES.syft_tested, program: shownPath(program) }, [
    `Syft ${ROUTES.syft_tested} was downloaded and checked: ${shownPath(program)}.`,
    "The skill uses it from now on. Delete its folder to remove it.",
  ]);
}

// Run as a command; imported, it only gives its functions.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) await main(process.argv.slice(2));
