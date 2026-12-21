#!/usr/bin/env node
/**
 * Route K, a release artifact (skill design decision 31, amendment
 * 2026-12-20 §3): a release file the person names is taken into the skill's
 * work folder, checked against the release's checksum file, and unpacked
 * safely. `collect.mjs` then reads it with Syft. Nothing of it is ever run.
 *
 *   node scripts/release-artifact.mjs <repository> --status [--json]
 *   node scripts/release-artifact.mjs <repository> (--file <path> | --url <https address>)
 *        (--checksums <path> | --checksums-url <https address> | --unverified) [--yes] [--target <name>] [--json]
 *   node scripts/release-artifact.mjs <repository> --none [--target <name>] [--json]
 *
 * - `--status` says whether a release artifact is offered: only when the
 *   checkout's working tree is clean and `HEAD` is exactly at a tag. It
 *   gives the release page's address, made from the `origin` remote when it
 *   is on a forge `routes.json` lists. It searches for no file, calls no
 *   API of the forge, and sends nothing.
 * - `--file` takes a file already on this machine. `--url` downloads one.
 *   **A download needs the person's yes for that address.** Without
 *   `--yes`, the script shows each address and its size and downloads
 *   nothing: to read the size it asks the server for the headers only.
 *   With `--yes`, it downloads: HTTPS only, no user, password or query in
 *   the address, at most `max_download_bytes`, and a redirect is followed
 *   only to the same host or to a download host `routes.json` lists for
 *   that forge.
 * - The checksum: `--checksums` or `--checksums-url` names the release's
 *   checksum file (`SHA256SUMS`, `*_checksums.txt`), taken by the same
 *   rules. The artifact's SHA-256 must be the one the file gives for its
 *   name. A mismatch stops: the artifact is removed, and the unit is "not
 *   collected: checksum mismatch". `--unverified` is the person's word that
 *   the release publishes no checksums, and that they go on: the file says
 *   the artifact was not verified.
 * - A `.zip`, `.tar.gz` or `.tgz` is unpacked by `unpack.mjs`, which says
 *   what it refuses. Any other file is read as it is.
 * - `--none`: the person gives no file. The unit is saved, and collected
 *   as not collected, `no_access`.
 *
 * Everything is kept in `<repository>/.deployed-stack-sbom/release/`, which
 * the folder's `.gitignore` keeps out of a commit. The script prints the
 * unit to save. With `--target`, the unit joins that deployment target
 * (what runs and a release are separate units, decision 34); without, the
 * release is a deployment target of its own.
 *
 * Exit: 0 taken, or shown, or `--status`; 1 not taken (a mismatch, a refused
 * archive, a failed download); 2 a usage error, or not offered.
 */

import { createHash } from "node:crypto";
import { closeSync, createReadStream, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, rmSync, statSync, writeSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { counted, targetArgs } from "./cli.mjs";
import { FOLDER, folderInside, writeInside } from "./files.mjs";
import { TAG_NAME, checkoutState, fail, instanceNames, loadInstance, plain, redacted, run } from "./session.mjs";
import { LABEL_MAX, RELEASE_FILE, proposeName } from "./stack.mjs";
import { UnpackRefused, archiveKind, treeHash, unpackArchive } from "./unpack.mjs";
import { privateKinds } from "./private-values.mjs";

const USAGE = ["Usage: node scripts/release-artifact.mjs <repository> --status [--json]",
  "       node scripts/release-artifact.mjs <repository> (--file <path> | --url <https address>) (--checksums <path> | --checksums-url <https address> | --unverified) [--yes] [--target <name>] [--json]",
  "       node scripts/release-artifact.mjs <repository> --none [--target <name>] [--json]"].join("\n");
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROUTES = JSON.parse(readFileSync(path.join(HERE, "..", "routes.json"), "utf8"));
/** The limits and the forges (`routes.json` `release_artifact`). */
export const LIMITS = ROUTES.release_artifact;
const DOWNLOAD_TIMEOUT_MS = 30 * 60 * 1000;


/** What went wrong with a release file, said to the person as it is. */
export class ReleaseProblem extends Error {
  constructor(message, code = "failed") {
    super(message);
    this.code = code;
  }
}

/**
 * The release page of a tag, from the `origin` remote, when it is on a
 * forge `routes.json` lists. Made from the remote's host, owner and
 * repository alone: a user, a password or a query in the remote is never
 * printed. Null when the remote is elsewhere, or does not read as one.
 *
 * @returns {{ forge: string, page: string } | null}
 */
export function releasePage(remote, tag, forges = LIMITS.forges) {
  if (typeof remote !== "string" || !TAG_NAME.test(tag)) return null;
  let text = remote.trim();
  const scp = text.match(/^(?:[^@/\s]+@)?([^:/\s]+):(?!\/)(.+)$/);
  if (scp && !/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `ssh://${scp[1]}/${scp[2]}`;
  let url;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  const forge = Object.hasOwn(forges, host) ? forges[host] : null;
  if (!forge) return null;
  const parts = url.pathname.replace(/\.git\/*$/, "").split("/").filter(Boolean);
  if (parts.length < 2 || (parts.length > 2 && !forge.groups) || !parts.every((part) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(part))) return null;
  return { forge: host, page: forge.page.replace("{path}", parts.join("/")).replace("{tag}", encodeURIComponent(tag)) };
}

/**
 * A checksum file's lines as name → SHA-256: `<hex>  <name>` and
 * `<hex> *<name>` (sha256sum), and `SHA256 (<name>) = <hex>` (BSD). A name
 * is kept as the file writes it, less a `./` at its start. A name listed
 * twice with two hashes is kept as a conflict, never as the first.
 *
 * @returns {Map<string, string | null>} null: listed with two hashes
 */
export function parseChecksums(text) {
  const sums = new Map();
  for (const line of String(text).split(/\r?\n/)) {
    const gnu = line.match(/^([0-9a-fA-F]{64})[ \t]+\*?(.+)$/);
    const bsd = line.match(/^SHA256 \((.+)\) = ([0-9a-fA-F]{64})$/);
    const [written, hex] = gnu ? [gnu[2], gnu[1]] : bsd ? [bsd[1], bsd[2]] : [null, null];
    if (written === null) continue;
    const name = written.replace(/^(?:\.\/)+/, "");
    const sum = hex.toLowerCase();
    sums.set(name, sums.has(name) && sums.get(name) !== sum ? null : sum);
  }
  return sums;
}

/**
 * The SHA-256 a checksum file gives for a release file: the entry of
 * exactly that name. With none, the entries of that name in a folder
 * (`dist/tool.zip`, as `sha256sum dist/*` writes them) when they all give
 * one value; two values are a conflict (Codex, RK3 round 1).
 *
 * @returns {string | null | undefined} null: a conflict; undefined: not named
 */
export function checksumFor(sums, name) {
  if (sums.has(name)) return sums.get(name);
  const inFolders = [...sums].filter(([listed]) => listed.endsWith(`/${name}`)).map(([, sum]) => sum);
  if (inFolders.length === 0) return undefined;
  return inFolders.every((sum) => sum !== null && sum === inFolders[0]) ? inFolders[0] : null;
}

/**
 * An address the skill downloads from, or the refusal: HTTPS, a host name
 * with a dot (never an IP address, never a name of this network alone), no
 * user, password, query or fragment, and nothing the privacy check flags.
 * A query can hold a token, and the address is shown to the person and to
 * the agent.
 */
export function downloadAddress(text) {
  let url;
  try {
    url = new URL(String(text));
  } catch {
    throw new ReleaseProblem("the address does not read as one");
  }
  if (url.protocol !== "https:") throw new ReleaseProblem("the address is not https");
  if (url.username !== "" || url.password !== "") throw new ReleaseProblem("the address holds a user or a password: give the file's path instead");
  if (url.search !== "" || url.hash !== "") throw new ReleaseProblem("the address holds a query or a fragment, which can be a token: download the file yourself and give its path");
  if (url.port !== "" && url.port !== "443") throw new ReleaseProblem("the address names a port");
  // The address is shown for the person's yes: one whose path holds a token is not taken (Codex, RK3 round 1).
  if (privateKinds(url.href).length > 0) throw new ReleaseProblem("the address holds something that looks like a secret: download the file yourself and give its path");
  const host = url.hostname.toLowerCase();
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/.test(host)) throw new ReleaseProblem("the address's host is not a public host name");
  return url;
}

/** The hosts a redirect from `first` may go to: itself, and its forge's download hosts. */
const allowedHosts = (first, forges) => new Set([first, ...(Object.hasOwn(forges, first) ? forges[first].download_hosts : [])]);

/**
 * One request that follows each redirect by hand: only to https, and only
 * to the first host or a download host of its forge. The redirect's own
 * address can hold a signed query: it is followed, and never printed.
 */
async function request(address, method, { forges, fetchImpl, signal }) {
  const first = downloadAddress(address);
  const allowed = allowedHosts(first.hostname.toLowerCase(), forges);
  let url = first;
  for (let hop = 0; ; hop += 1) {
    const response = await fetchImpl(url.href, { method, redirect: "manual", signal, headers: { accept: "application/octet-stream, */*" } });
    if (response.status < 300 || response.status >= 400) return response;
    const location = response.headers.get("location");
    await response.body?.cancel().catch(() => {});
    if (!location || hop >= 5) throw new ReleaseProblem("the server redirected too many times");
    let next;
    try {
      next = new URL(location, url);
    } catch {
      throw new ReleaseProblem("the server redirected to an address that does not read as one");
    }
    if (next.protocol !== "https:") throw new ReleaseProblem("the server redirected away from https");
    if ((next.port !== "" && next.port !== "443") || next.username !== "" || next.password !== "") throw new ReleaseProblem("the server redirected to an address the skill does not follow");
    const host = next.hostname.toLowerCase();
    if (!allowed.has(host)) throw new ReleaseProblem(`the server redirected to ${plain(host)}, which is not a download host of ${plain(first.hostname.toLowerCase())}: download the file yourself and give its path`);
    url = next;
  }
}

/**
 * The size the server says for an address, in bytes, or null when it says none. Headers only: nothing is downloaded.
 *
 * @param {string} address
 * @param {{ forges?: Record<string, { download_hosts: string[] }>, fetchImpl?: typeof fetch }} [options]
 * @returns {Promise<number | null>}
 */
export async function sizeOf(address, { forges = LIMITS.forges, fetchImpl = fetch } = {}) {
  const response = await request(address, "HEAD", { forges, fetchImpl, signal: AbortSignal.timeout(60_000) });
  await response.body?.cancel().catch(() => {});
  if (!response.ok) throw new ReleaseProblem(`the server answered HTTP ${response.status}`);
  const length = response.headers.get("content-length");
  return length !== null && /^\d{1,15}$/.test(length) ? Number(length) : null;
}

/**
 * The download, after the person's yes: each chunk to `sink`, never more
 * than `cap` bytes. Returns the bytes and the SHA-256.
 *
 * @param {string} address
 * @param {(chunk: Uint8Array) => void} sink
 * @param {{ cap: number, forges?: Record<string, { download_hosts: string[] }>, fetchImpl?: typeof fetch }} options
 * @returns {Promise<{ bytes: number, sha256: string }>}
 */
export async function download(address, sink, { cap, forges = LIMITS.forges, fetchImpl = fetch }) {
  const response = await request(address, "GET", { forges, fetchImpl, signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
  if (!response.ok || !response.body) {
    await response.body?.cancel().catch(() => {});
    throw new ReleaseProblem(`the server answered HTTP ${response.status}`);
  }
  const hash = createHash("sha256");
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.length;
    if (bytes > cap) {
      await response.body.cancel().catch(() => {});
      throw new ReleaseProblem(`the file is larger than the limit of ${megabytes(cap)}`);
    }
    hash.update(chunk);
    sink(chunk);
  }
  return { bytes, sha256: hash.digest("hex") };
}

const megabytes = (bytes) => (bytes >= 1_000_000 ? `${Math.round(bytes / 1_000_000)} MB` : `${Math.max(1, Math.round(bytes / 1000))} kB`);

/** A file on this machine, streamed to `sink`: a plain file, at most `cap` bytes. */
async function copy(file, sink, cap) {
  let stat;
  try {
    stat = statSync(file);
  } catch {
    throw new ReleaseProblem("the file could not be read");
  }
  if (!stat.isFile()) throw new ReleaseProblem("the path is not a file");
  if (stat.size > cap) throw new ReleaseProblem(`the file is larger than the limit of ${megabytes(cap)}`);
  const hash = createHash("sha256");
  let bytes = 0;
  try {
    for await (const chunk of createReadStream(file)) {
      bytes += chunk.length;
      if (bytes > cap) throw new ReleaseProblem(`the file is larger than the limit of ${megabytes(cap)}`);
      hash.update(chunk);
      sink(chunk);
    }
  } catch (error) {
    if (error instanceof ReleaseProblem) throw error;
    throw new ReleaseProblem("the file could not be read");
  }
  return { bytes, sha256: hash.digest("hex") };
}

/** Where a release file's record and data are kept: `release/<tag>/<file>/` in the work folder. */
export const releaseParts = (tag, file) => ["release", tag, file];

/**
 * The record of a release file taken before, or null: read by `probe.mjs`
 * and `collect.mjs`. A link anywhere on the way is not followed.
 */
export function releaseRecord(root, tag, file) {
  if (!TAG_NAME.test(String(tag)) || !RELEASE_FILE.test(String(file))) return null;
  let current = path.join(root, FOLDER);
  try {
    for (const part of releaseParts(tag, file)) {
      if (!lstatSync(current).isDirectory()) return null;
      current = path.join(current, part);
    }
    if (!lstatSync(current).isDirectory()) return null;
    const record = path.join(current, "record.json");
    if (!lstatSync(record).isFile()) return null;
    const read = JSON.parse(readFileSync(record, "utf8"));
    return read && typeof read === "object" && read.tag === tag && read.file === file ? { ...read, folder: current } : null;
  } catch {
    return null;
  }
}

/** The SHA-256 of a file, streamed. */
export async function sha256Of(file) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest("hex");
}

/**
 * Takes one release file: into the work folder, checked, unpacked, and its
 * record written. Throws `ReleaseProblem`; on any, nothing of the artifact
 * is kept, and a checksum mismatch or a refused archive leaves a record
 * that says so, for the unit's "not collected".
 *
 * @param {string} root the repository
 * @param {object} what
 * @param {{ tag: string, commit: string }} what.checkout the clean checkout at a tag
 * @param {{ file?: string, url?: string }} what.artifact
 * @param {{ file?: string, url?: string } | null} what.checksums null: the person's word that there are none
 * @param {{ fetchImpl?: typeof fetch, limits?: typeof LIMITS }} [options] the tests give both
 */
export async function takeRelease(root, { checkout, artifact, checksums }, { fetchImpl = fetch, limits = LIMITS } = {}) {
  const name = artifactName(artifact);
  const parts = releaseParts(checkout.tag, name);
  // A file taken before is replaced whole: the folder is the skill's own, never a link (folderInside).
  const folder = folderInside(root, parts);
  for (const old of ["artifact", "unpacked", "record.json"]) rmSync(path.join(folder, old), { recursive: true, force: true });
  const base = { version: 1, tag: checkout.tag, commit: checkout.commit, file: name, from: artifact.url ? "url" : "file", at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z") };
  const record = (more) => writeInside(root, [...parts, "record.json"], `${JSON.stringify({ ...base, ...more }, null, 2)}\n`);
  const kept = path.join(folder, "artifact");
  mkdirSync(kept, { mode: 0o700 });
  const target = path.join(kept, name);
  const drop = () => rmSync(kept, { recursive: true, force: true });

  let taken;
  const fd = openSync(target, "wx", 0o600);
  try {
    const sink = (chunk) => writeSync(fd, chunk);
    taken = artifact.url ? await download(artifact.url, sink, { cap: limits.max_download_bytes, forges: limits.forges, fetchImpl }) : await copy(artifact.file, sink, limits.max_download_bytes);
  } catch (error) {
    closeSync(fd);
    drop();
    throw error instanceof ReleaseProblem ? error : new ReleaseProblem(`the ${artifact.url ? "download" : "copy"} failed (${plain(error?.name === "TimeoutError" ? "it took too long" : error?.cause?.code ?? error?.code ?? "an error")})`);
  }
  closeSync(fd);

  let verified = false;
  if (checksums) {
    let text;
    try {
      const chunks = [];
      const sink = (chunk) => chunks.push(Buffer.from(chunk));
      if (checksums.url) await download(checksums.url, sink, { cap: limits.max_checksum_file_bytes, forges: limits.forges, fetchImpl });
      else await copy(checksums.file, sink, limits.max_checksum_file_bytes);
      text = Buffer.concat(chunks).toString("utf8");
    } catch (error) {
      drop();
      throw new ReleaseProblem(`the checksum file was not read: ${error instanceof ReleaseProblem ? error.message : "the download failed"}`);
    }
    const expected = checksumFor(parseChecksums(text), name);
    if (expected === undefined) {
      drop();
      throw new ReleaseProblem(`the checksum file does not name ${plain(name)}: give the checksum file of this release, with the file under the name the release gives it`);
    }
    if (expected !== taken.sha256) {
      drop();
      record({ size: taken.bytes, sha256: taken.sha256, problem: "checksum mismatch" });
      throw new ReleaseProblem(expected === null ? `checksum mismatch: the checksum file lists ${plain(name)} twice, with two values` : `checksum mismatch: the file's SHA-256 is ${taken.sha256}, and the checksum file says ${expected}`, "checksum mismatch");
    }
    verified = true;
  }

  const kind = archiveKind(name);
  let unpacked = null;
  if (kind) {
    const out = path.join(folder, "unpacked");
    mkdirSync(out, { mode: 0o700 });
    try {
      unpacked = await unpackArchive(target, out, kind, limits);
      // What the archive held, as one hash: collect.mjs takes it again before Syft reads the folder.
      unpacked.tree = treeHash(out);
    } catch (error) {
      rmSync(out, { recursive: true, force: true });
      drop();
      const why = error instanceof UnpackRefused ? error.message : "the archive could not be read";
      record({ size: taken.bytes, sha256: taken.sha256, verified, problem: `the archive was refused: ${why}` });
      throw new ReleaseProblem(`the archive was refused: ${why}`, "refused");
    }
  }
  record({ size: taken.bytes, sha256: taken.sha256, verified, kind: kind ?? "file", ...(unpacked ? { entries: unpacked.entries, unpacked_bytes: unpacked.bytes, unpacked_sha256: unpacked.tree } : {}) });
  return { ...base, size: taken.bytes, sha256: taken.sha256, verified, kind: kind ?? "file", ...(unpacked ?? {}) };
}

/** The release file's name: the last part of its path or of its address, as the release names it. */
export function artifactName(artifact) {
  const name = artifact.url ? decodeURIComponent(downloadAddress(artifact.url).pathname.split("/").at(-1) ?? "") : path.basename(String(artifact.file));
  if (!RELEASE_FILE.test(name)) throw new ReleaseProblem(`the file's name must be letters, digits, ".", "_", "+", "@" and "-", at most 150 characters, as a release names its files: ${plain(JSON.stringify(name.slice(0, 160)))}`);
  return name;
}

/** At most `max` characters, never ended in the middle of a word's separator. */
const clip = (text, max) => (text.length <= max ? text : text.slice(0, max).trim());

/** The longest unit name the saved answers take (stack.mjs). */
const UNIT_NAME_MAX = 100;

/**
 * `<repository> <tag> release (<file>)` (amendment §3). Past the longest
 * name the saved answers take, the name keeps that shape: the file's name
 * is cut in its middle, so its start and its extension stay, and a
 * repository name that leaves it under 30 characters is cut first.
 */
export function releaseUnitName(repository, tag, file) {
  const whole = `${repository} ${tag} release`;
  if (!file) return clip(whole, UNIT_NAME_MAX);
  if (whole.length + file.length + 3 <= UNIT_NAME_MAX) return `${whole} (${file})`;
  const tail = ` ${tag} release`;
  const kept = Math.min(file.length, 30);
  const head = whole.length + kept + 3 <= UNIT_NAME_MAX ? whole : `${clip(repository, Math.max(1, UNIT_NAME_MAX - tail.length - kept - 3))}${tail}`;
  const room = UNIT_NAME_MAX - head.length - 3;
  if (file.length <= room) return `${head} (${file})`;
  // A tag so long that nothing else fits is cut too: the file's name stays, so two files of one tag are two names.
  if (room < 8) return releaseUnitName(clip(repository, 20), clip(tag, 40), file);
  const end = Math.floor(room / 2);
  return `${head} (${file.slice(0, room - end - 1)}…${file.slice(-end)})`;
}

/**
 * The unit of a release file, and the deployment target it is by itself
 * (amendment §3): named `<repository> <tag> release (<file>)`, in the
 * target `<repository> <tag> (release)`, environment `other`.
 */
export function releaseDraft(root, { tag, commit, file = null }) {
  const repository = path.basename(root);
  const unit = { name: releaseUnitName(repository, tag, file), kind: "application", where: { release: file ? { tag, file } : { tag } }, commit };
  const instance = { name: proposeName({ repository, what: `${tag}-release`, taken: instanceNames(root).filter(Boolean) }), environment: "other", asset: { new: true, label: clip(`${repository} ${tag} (release)`, LABEL_MAX) }, units: [unit] };
  return { unit, instance };
}

function say(json, out, lines) {
  if (json) console.log(JSON.stringify(redacted(out), null, 2));
  else console.log(lines.map(plain).join("\n"));
}

/** What to do with the unit: its own deployment target, or one more unit of a saved one. */
function nextLines(root, draft, target) {
  if (target) {
    return [`Add this unit to the units of the deployment target ${target}, and save all of them (scripts/answers.mjs save): what runs and a release are separate units.`, JSON.stringify(draft.unit),
      `Then probe, collect and build ${target} again.`];
  }
  return ["Save the release as a deployment target of its own (scripts/answers.mjs save), with this draft. The person may change its name and its label:", JSON.stringify({ instance: draft.instance }),
    `Then: node scripts/probe.mjs <repository> --target ${draft.instance.name} --approved <hash>, collect.mjs and build.mjs, as for any deployment target.`];
}

async function main(argv) {
  const json = argv.includes("--json");
  const flags = { status: false, none: false, unverified: false, yes: false };
  const values = { file: null, url: null, checksums: null, "checksums-url": null, instance: null };
  const rest = [];
  const args = argv.filter((arg) => arg !== "--json");
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    const key = arg.startsWith("--") ? arg.slice(2) : null;
    if (key !== null && Object.hasOwn(flags, key)) flags[key] = true;
    else if (key !== null && Object.hasOwn(values, key)) {
      const value = args[index + 1];
      if (value === undefined || value.startsWith("--") || values[key] !== null) fail(USAGE);
      values[key] = value;
      index += 1;
    } else rest.push(arg);
  }
  if (rest.length !== 1 || rest[0].startsWith("-")) fail(USAGE);
  const root = path.resolve(rest[0]);
  const artifactGiven = [values.file, values.url].filter((value) => value !== null).length;
  const checksumsGiven = [values.checksums, values["checksums-url"]].filter((value) => value !== null).length + (flags.unverified ? 1 : 0);
  const modes = (flags.status ? 1 : 0) + (flags.none ? 1 : 0) + (artifactGiven > 0 ? 1 : 0);
  if (modes !== 1 || artifactGiven > 1) fail(USAGE);
  if ((flags.status || flags.none) && (checksumsGiven > 0 || flags.yes)) fail(USAGE);
  if (flags.status && values.instance) fail(USAGE);
  if (values.instance) loadInstance(root, values.instance);

  const checkout = checkoutState(root);
  const whyNot = checkout.git !== true ? "this folder is not a git checkout with a commit" : checkout.clean === false ? "the working tree has changes that are not committed, so it is not what a release was built from"
    : checkout.clean !== true ? "whether the working tree is clean could not be read" : !checkout.tag ? "the checkout is not exactly at a tag, so no release is known to be built from it" : null;
  const remote = checkout.git ? run("git", ["-C", root, "--no-optional-locks", "remote", "get-url", "origin"]) : null;
  const page = whyNot === null && remote?.status === 0 ? releasePage(remote.stdout.trim(), checkout.tag) : null;

  if (flags.status) {
    say(json, { offered: whyNot === null, why_not: whyNot, tag: checkout.tag ?? null, commit: checkout.commit ?? null, release_page: page?.page ?? null, limits: { max_download_bytes: LIMITS.max_download_bytes, max_entries: LIMITS.max_entries, max_unpacked_bytes: LIMITS.max_unpacked_bytes } },
      whyNot !== null ? [`A release artifact is not offered: ${whyNot}.`] : [
        `A release artifact can be offered: the checkout is clean and exactly at the tag ${checkout.tag}.`,
        page ? `The release page, if the project published this tag as a release: ${page.page}` : "The origin remote is not on a forge the skill knows, so it gives no release page: ask the person where the project publishes its releases.",
        "The skill searches for no file and calls no API. Ask the person for one of two things: the path of the release file, already downloaded, or the file's https address.",
        "Ask too whether the release publishes checksums (a file such as SHA256SUMS or *_checksums.txt): its path or address, or the person's word that there is none.",
        "Then: node scripts/release-artifact.mjs <repository> (--file <path> | --url <address>) (--checksums <path> | --checksums-url <address> | --unverified)",
        "When the person gives no file: node scripts/release-artifact.mjs <repository> --none",
      ]);
    return;
  }
  if (whyNot !== null) fail(`A release artifact is not offered: ${whyNot}. Nothing was taken.`);

  if (flags.none) {
    const draft = releaseDraft(root, { tag: checkout.tag, commit: checkout.commit });
    say(json, { taken: false, unit: draft.unit, ...(values.instance ? { target: values.instance } : { instance: draft.instance }) },
      ["No release file was given. The unit is saved all the same, and the file says it was not collected (no_access).", ...nextLines(root, draft, values.instance)]);
    return;
  }
  if (checksumsGiven !== 1) fail(`Say whether the release publishes checksums: --checksums <path>, --checksums-url <address>, or --unverified on the person's word that it publishes none and that they go on.\n${USAGE}`);

  const artifact = values.url ? { url: values.url } : { file: path.resolve(values.file) };
  const checksums = flags.unverified ? null : values["checksums-url"] ? { url: values["checksums-url"] } : { file: path.resolve(values.checksums) };
  let name;
  try {
    name = artifactName(artifact);
    if (checksums?.url) downloadAddress(checksums.url);
  } catch (error) {
    fail(`Nothing was taken: ${error.message}.`);
  }

  // Each address and its size, before the person's yes: nothing is downloaded without it.
  const addresses = [artifact.url, checksums?.url].filter(Boolean);
  if (addresses.length > 0 && !flags.yes) {
    const shown = [];
    for (const address of addresses) {
      let size = null;
      let problem = null;
      try {
        size = await sizeOf(address);
      } catch (error) {
        problem = error instanceof ReleaseProblem ? error.message : "the server did not answer";
      }
      shown.push({ address, size, problem });
    }
    say(json, { downloaded: false, needs_yes: shown, limit: LIMITS.max_download_bytes }, [
      "Nothing was downloaded. Show the person each address and its size, and ask for their yes for each:",
      ...shown.map((entry) => `  - ${entry.address}: ${entry.problem ? `its size could not be read (${entry.problem})` : entry.size === null ? `the server does not say its size; at most ${megabytes(LIMITS.max_download_bytes)} is downloaded` : `${megabytes(entry.size)} (${entry.size} bytes)`}`),
      `The file goes to ${FOLDER}/release/ in the repository. It is read by Syft and never run.`,
      "On their yes, run the same command with --yes.",
    ]);
    return;
  }

  let taken;
  try {
    taken = await takeRelease(root, { checkout, artifact, checksums });
  } catch (error) {
    if (!(error instanceof ReleaseProblem)) throw error;
    const draft = releaseDraft(root, { tag: checkout.tag, commit: checkout.commit, file: name });
    const kept = error.code === "checksum mismatch" || error.code === "refused";
    say(json, { taken: false, why: error.message, ...(kept ? { unit: draft.unit } : {}) }, [`The release file was not taken: ${error.message}.`, "Nothing of it was kept.",
      ...(kept ? ["Tell the person. When they still want the release in the file, save its unit: it is collected as not collected, with this reason.", JSON.stringify(draft.unit)] : [])]);
    process.exitCode = 1;
    return;
  }
  const draft = releaseDraft(root, { tag: checkout.tag, commit: checkout.commit, file: name });
  say(json, { taken: true, file: taken.file, size: taken.size, sha256: taken.sha256, verified: taken.verified, kind: taken.kind, entries: taken.entries ?? null, unpacked_bytes: taken.bytes ?? null, unit: draft.unit, ...(values.instance ? { target: values.instance } : { instance: draft.instance }) }, [
    `The release file ${taken.file} was taken: ${megabytes(taken.size)}, SHA-256 ${taken.sha256}.`,
    taken.verified ? "Its SHA-256 is the one the release's checksum file gives." : "NOT VERIFIED: no checksum file was given. The person said the release publishes none, and went on. The file says so.",
    taken.kind === "file" ? "It is one file, read as it is." : `It was unpacked: ${counted(taken.entries, "entry").replace(/ys$/, "ies")}, ${megabytes(taken.bytes)}. Nothing in it was run or made executable.`,
    "",
    ...nextLines(root, draft, values.instance),
  ]);
}

// Run as a command; imported, it only gives its functions.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) await main(targetArgs(process.argv.slice(2), USAGE));
