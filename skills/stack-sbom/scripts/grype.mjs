#!/usr/bin/env node
/**
 * Grype on the standard copy, here, when the person picks it (export design
 * §5a.2, §5a.3; slice X3).
 *
 *   node scripts/grype.mjs <repository> --target <name> --status [--json]
 *   node scripts/grype.mjs <repository> --target <name> [--names keep|neutral] [--download] [--docker | --download-grype] [--json]
 *   node scripts/grype.mjs --file <inventory.cdx.json> --out <folder> [--json]
 *
 * - Which Grype (`chooseGrype`; owner, 2026-12-22): an installed one at
 *   `grype_tested` or newer; else the copy the skill downloaded; else its
 *   image, when Docker answers; else the person is offered the download.
 *   Docker comes before the download: nothing new to run on the machine
 *   itself, and the container sees only the part's file and the database.
 *   An older installed Grype is left as it is, and never run.
 * - `--status` runs no scan and writes nothing. It says, before question 11
 *   is asked, what the Grype choice would need here: Grype ready, Grype's database
 *   to download first (`DATABASE_SIZE`), Grype from its image in Docker,
 *   Grype's own download, or nothing to run it with. The agent adds its
 *   note to the Grype choice, so the person decides knowing the size. Its
 *   last line says which choice goes first: Grype, or AppSec Watch when an
 *   upload token is stored here (the person has an account).
 * - Grype installed with no database yet: it stops and exits 3 unless
 *   `--download`, the person's yes to that download.
 * - It runs `export.mjs` first, then Grype once for each part's file, with
 *   that part's distribution, and writes `.stack-sbom/grype/<app
 *   instance>/`: Grype's JSON for each part and one `findings.json`, each
 *   finding once when two of Grype's matchers report it. The second form
 *   writes beside the export in `<folder>`; the comparison scripts use it.
 * - A newer Grype than the tested one runs, with a warning.
 * - No Grype and no Docker: it prints the offer and exits 3. Only with
 *   `--download-grype`, the person's yes to Grype and its database, it
 *   downloads the pinned release by `download.mjs`'s rules, as Syft's: into
 *   `stack-sbom/grype/<version>/` in the user's cache folder, checked
 *   against its SHA-256 now and before each part. Nothing is installed. Its
 *   database is the one the container uses (`grype-db/`). Windows is
 *   offered no download.
 * - Grype missing and Docker present: it prints the offer and the commands,
 *   and exits 3: the agent asks the person. Only with `--docker`, after
 *   their yes, it runs Grype from `grype_image`, the publisher's image named
 *   by the digest of its multi-arch index. The container gets the part's
 *   file read-only and one database folder for Grype's database, shared
 *   by every repository on this machine (the owner, 2026-12-10: one 3.5 GB
 *   copy, not one in each repository): `stack-sbom/grype-db/` in
 *   the user's cache folder (`$XDG_CACHE_HOME`, else `~/Library/Caches` on
 *   a Mac, `~/.cache` elsewhere), the one place it writes outside
 *   `.stack-sbom/`, as an installed Grype keeps its own in its
 *   cache. Nothing else: no Docker socket, no repository, no
 *   credential. It runs as the person's own user, with a private `/tmp` in
 *   memory: the image's own is not writable for that user. `TMPDIR` is the
 *   database folder: Grype downloads its archive (218 MB) there, on disk,
 *   not into the memory of a small Docker machine.
 * - No configuration of the person's reaches a run: Grype reads only
 *   `assets/grype-config.yaml`, which sets nothing, and no `GRYPE_*`
 *   variable but the update check, switched off.
 * - Grype's JSON goes straight from its standard output to its file, and
 *   its messages to a log. The log is kept as `<part>.grype.log` only when
 *   Grype fails, and named, never printed: Grype's error can name a package.
 * - The last run's findings and logs are removed first, before any stop.
 * - It prints a summary: counts by severity, how many have a fix, how many
 *   are known exploited. Never a package or a finding: they are more
 *   sensitive than the file. Then one offer of AppSec Watch.
 *
 * Exit: 0 every part read; 1 Grype failed on a part (the others still ran)
 * or its download failed, or the export refused; 2 a usage error, no way to
 * run Grype here and no download for this machine, `--docker` with no
 * Docker, `--docker` or `--download-grype` with Grype installed, or no
 * database in the comparison's form (it never downloads one); 3 ask the
 * person first: Docker (then `--docker`), Grype's download (then
 * `--download-grype`), or no database yet (then `--download`). `--status` exits 0, or 2 on a usage error.
 */

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { MAX_BYTES, coverageRows, notCheckedRows, readAssetInventory, shrinkInventory } from "./reader.mjs";
import { compareVersions } from "./capability.mjs";
import { counted, fail, plain, redacted } from "./cli.mjs";
import { FOLDER, SKILL_NAME, folderInside, takeLockIn, writeInside } from "./files.mjs";
import { ownFolder } from "./export.mjs";
import { findToken } from "./token.mjs";
import { reportHtml } from "./grype-report.mjs";
import { downloadProgram, downloadSize, keptProgram, readyCopy, shownPath, skillCache, toolPin } from "./download.mjs";
import { targetArgs } from "./cli.mjs";

const USAGE = [
  "Usage: node scripts/grype.mjs <repository> --target <name> --status [--json]",
  "       node scripts/grype.mjs <repository> --target <name> [--names keep|neutral] [--download] [--docker | --download-grype] [--json]",
  "       node scripts/grype.mjs --file <inventory.cdx.json> --out <folder> [--json]",
].join("\n");
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROUTES = JSON.parse(readFileSync(path.join(HERE, "..", "routes.json"), "utf8"));
const CONFIG = path.join(HERE, "..", "assets", "grype-config.yaml");
const INSTALL = "Install Grype: on a Mac, brew install grype; on Linux and Windows, see https://github.com/anchore/grype#installation. The skill installs nothing.";
/** A large image's match can take minutes; the first run also downloads the database. */
const TIMEOUT_MS = 30 * 60 * 1000;

export const SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"];

/**
 * Measured 2026-12-09, Grype 0.121.3, database schema v6: the archive Grype
 * downloads is 218 MB, and the database takes 3.5 GB once unpacked; the
 * image, 88 MB. Measure again when `grype_tested` moves.
 */
export const DATABASE_SIZE = "about 220 MB to download, 3.5 GB on disk once unpacked";
export const IMAGE_SIZE = "about 90 MB";

/**
 * The free check's sentence (export design §5a.3): what its result page
 * shows (`components/appsec-site/SbomCheckViews.tsx`). The test holds it
 * equal to the design's.
 */
export const FREE_CHECK_SENTENCE = "AppSec Watch's free check reads this file once, with no account, and keeps nothing. It shows the vulnerability advisory matches by severity, groups them, and suggests remediation actions: open <address> and choose <the full file>.";

// ── Grype's output (moved from app_stack/compare/compare_grype.py) ─────────

const PREFIXED_CVE = /^[A-Z]+-(CVE-\d{4}-\d+)$/;

/** `DEBIAN-CVE-2025-1234` → `CVE-2025-1234`; other ids upper-cased and kept. */
export function normId(value) {
  const upper = String(value ?? "").trim().toUpperCase();
  return PREFIXED_CVE.exec(upper)?.[1] ?? upper;
}

/**
 * One version written several ways: `0:1.2-3` (an rpm with a zero epoch) is
 * `1.2-3`; Go's `v1.20.1` and `go1.27.3` are `1.20.1` and `1.27.3`; a Debian
 * binary rebuild `…-1+b1` is its source version `…-1`.
 */
export function normVersion(version) {
  return String(version ?? "").trim().replace(/^0:/, "").replace(/^(?:v|go)(?=\d)/, "").replace(/\+b\d+$/, "");
}

const isRecord = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const listOf = (value) => (Array.isArray(value) ? value.filter(isRecord) : []);
const exploited = (vulnerability) => Array.isArray(vulnerability?.knownExploited) && vulnerability.knownExploited.length > 0;

/**
 * The findings of one part from Grype's JSON, in a plain form, each once
 * (unit, package, version, id) when two of Grype's matchers report it.
 * `unit` is `{ name, ref }`: its name in the index, its bom-ref in the full file.
 */
export function findingsOf(unit, grype) {
  const found = [];
  const seen = new Map();
  for (const match of listOf(grype?.matches)) {
    const vulnerability = isRecord(match.vulnerability) ? match.vulnerability : {};
    const artifact = isRecord(match.artifact) ? match.artifact : {};
    const related = listOf(match.relatedVulnerabilities);
    const id = String(vulnerability.id ?? "");
    const key = JSON.stringify([unit.ref, String(artifact.name ?? "").toLowerCase(), normVersion(artifact.version), id]);
    const fix = isRecord(vulnerability.fix) ? vulnerability.fix : {};
    const finding = {
      unit: unit.name,
      unit_ref: unit.ref,
      package: String(artifact.name ?? ""),
      version: String(artifact.version ?? ""),
      purl: String(artifact.purl ?? ""),
      id,
      related: [...new Set(related.map((entry) => normId(entry.id)).filter((other) => other && other !== normId(id)))].sort(),
      severity: SEVERITIES.includes(vulnerability.severity) ? vulnerability.severity : "Unknown",
      fix_state: typeof fix.state === "string" && fix.state !== "" ? fix.state : "unknown",
      fixed: Array.isArray(fix.versions) ? fix.versions.filter((version) => typeof version === "string") : [],
      match_types: [...new Set(listOf(match.matchDetails).map((detail) => String(detail.type ?? "?")))].sort(),
      known_exploited: exploited(vulnerability) || related.some(exploited),
    };
    const first = seen.get(key);
    if (first) merge(first, finding);
    else {
      seen.set(key, finding);
      found.push(finding);
    }
  }
  return found;
}

const union = (a, b) => [...new Set([...a, ...b])].sort();

/** A second matcher's report of one finding adds what it knows: its match type, related ids, fix, and known exploitation. */
function merge(first, other) {
  first.match_types = union(first.match_types, other.match_types);
  first.related = union(first.related, other.related);
  first.fixed = union(first.fixed, other.fixed);
  first.known_exploited ||= other.known_exploited;
  if (first.fix_state !== "fixed" && other.fix_state !== "unknown") first.fix_state = other.fix_state;
  if (first.severity === "Unknown") first.severity = other.severity;
  if (!first.purl) first.purl = other.purl;
}

/** Counts for the summary: never a package or an id. */
export function countsOf(findings) {
  const bySeverity = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  for (const finding of findings) bySeverity[finding.severity] += 1;
  return {
    findings: findings.length,
    by_severity: bySeverity,
    with_fix: findings.filter((finding) => finding.fix_state === "fixed").length,
    known_exploited: findings.filter((finding) => finding.known_exploited).length,
  };
}

// ── The run ────────────────────────────────────────────────────────────────

/** A value for a shell line: quoted when it holds anything but plain characters. */
const quote = (value) => (/^[A-Za-z0-9_./:@=-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`);

/** Whether the installed Grype has a database, read with the run's own settings: none of the person's. */
export function localDatabase() {
  const result = spawnSync("grype", ["db", "status", "-o", "json", "-c", CONFIG], { encoding: "utf8", timeout: 60_000, env: cleanEnv() });
  try {
    return JSON.parse(result.stdout)?.valid === true;
  } catch {
    return false;
  }
}

/**
 * The container's database folder, one for every repository on this machine:
 * `stack-sbom/grype-db/` in the user's cache folder.
 * @param {Record<string, string | undefined>} [env]
 * @param {string} [platform]
 * @param {string} [home]
 */
export function sharedDatabaseFolder(env = process.env, platform = process.platform, home = homedir()) {
  return path.join(skillCache(env, platform, home), "grype-db");
}

/**
 * Made for a run, after the person's yes. The cache folder is the person's
 * own, as they set it up: a link there is their choice (another disk), and
 * no repository can set it, so it is followed (Codex, shared database round
 * 2, a P1 declined: the link guards are against a scanned repository).
 * The skill's two folders in it, `stack-sbom` and `grype-db`, are
 * each checked before the next is made, and never followed through a link:
 * the container mounts the last (Codex, shared database round 1). A folder
 * that cannot be made is said by its shown path, never Node's message with
 * the full one (round 4).
 */
function prepareDatabase(folder) {
  const cache = path.dirname(path.dirname(folder));
  const made = (current, options) => {
    try {
      mkdirSync(current, options);
    } catch (error) {
      if (error?.code !== "EEXIST") fail(`${plain(shownPath(current))} could not be made (${plain(String(error?.code ?? "an error"))}): Grype's database needs it.`);
    }
  };
  made(cache, { recursive: true });
  for (const current of [path.dirname(folder), folder]) {
    made(current, { mode: 0o700 });
    if (!ownFolderHere(current)) fail(`${plain(shownPath(current))} is a link or not a folder: Grype's database is not mounted from it.`);
  }
}

/** Whether a path is a real folder, not a link. */
function ownFolderHere(folder) {
  try {
    const stat = lstatSync(folder);
    return !stat.isSymbolicLink() && stat.isDirectory();
  } catch {
    return false;
  }
}

/**
 * Whether the container's folder holds a database: Grype keeps it as
 * `<schema>/vulnerability.db`. Only through the skill's own two folders,
 * never a link, as the run mounts it (Codex, shared database round 4).
 */
export function containerDatabase(folder) {
  if (!ownFolderHere(path.dirname(folder)) || !ownFolderHere(folder)) return false;
  try {
    return readdirSync(folder).some((name) => existsSync(path.join(folder, name, "vulnerability.db")));
  } catch {
    return false;
  }
}

/**
 * Which Grype runs here, from what is found. `way`: `installed`,
 * `downloaded` (the skill's own copy, at `program`), `docker`, or null;
 * with null, `offer` is `download` when this machine has a pinned file.
 * `installed` stays the installed version, too old or not, to be said.
 * @param {{ installed: string | null, docker: "running" | "stopped" | "absent", program: string | null, pin: { archive_size: number, program_size: number } | null, tested?: string }} found
 */
export function chooseGrype({ installed, docker, program, pin, tested = ROUTES.grype_tested }) {
  const order = installed === null ? null : compareVersions(installed, tested);
  const here = { installed, docker, program: null, offer: null, size: pin ? downloadSize(pin) : null };
  if (order !== null && order >= 0) return { ...here, way: "installed", newer: order === 1 };
  if (program) return { ...here, way: "downloaded", program };
  if (docker === "running") return { ...here, way: "docker" };
  return { ...here, way: null, offer: pin ? "download" : null };
}

/** What is on this machine in place of a Grype that can run. */
const noGrype = ({ installed }) => (installed === null ? "Grype is not installed here" : `Grype ${installed} here is older than the tested ${ROUTES.grype_tested}, so it is not used`);
const STOPPED = "Docker is here but does not answer";

/**
 * The note `--status` gives for the Grype choice of question 11, or null when Grype
 * is ready. `choice` is `chooseGrype`'s; `database` whether the database it
 * would use is there.
 */
export function choiceNote(choice, database) {
  const once = `download its vulnerability database once for every repository on this machine: ${DATABASE_SIZE}`;
  if (choice.way === "installed") return database ? null : `The first time, Grype downloads its vulnerability database: ${DATABASE_SIZE}.`;
  if (choice.way === "downloaded") return database ? null : `Grype would ${once}.`;
  if (choice.way === "docker") {
    const image = `${noGrype(choice)}: it would run from its publisher's image in Docker (${IMAGE_SIZE}), after a yes`;
    return database ? `${image}.` : `${image}, and ${once}.`;
  }
  const start = choice.docker === "stopped" ? ` ${STOPPED}: with Docker started, Grype can run there instead.` : "";
  if (choice.offer === "download") {
    const program = `${noGrype(choice)}: the skill would download it (${choice.size}), after a yes; nothing is installed`;
    return `${program}${database ? "." : `. It would also ${once}.`}${start}`;
  }
  return `${noGrype(choice)}, and the skill has no download for this machine: the Grype choice needs Docker running, or Grype installed first.`;
}

/**
 * Which choice of question 11 goes first, marked as recommended. Grype needs
 * no account and its result is here in minutes, so it is first for a person
 * with no account (owner, 2026-12-28; it was AppSec Watch since 2026-12-08).
 * A stored upload token means an account: there the daily match is the
 * better check, and it stays first.
 * @param {boolean} token whether an upload token is stored here
 * @returns {"grype" | "appsec_watch"}
 */
export const recommended = (token) => (token ? "appsec_watch" : "grype");

/** The last line of `--status`, for each answer of `recommended`. */
export const FIRST_CHOICE = {
  grype: "First choice, marked as recommended: Grype. No AppSec Watch upload token is stored here.",
  appsec_watch: "First choice, marked as recommended: AppSec Watch. An upload token is stored here, so the person has an account.",
};

/** The installed Grype's version, or null when none answers. */
export function grypeVersion() {
  const result = spawnSync("grype", ["version"], { encoding: "utf8", timeout: 60_000, env: cleanEnv() });
  if (result.error || result.status !== 0) return null;
  return result.stdout.match(/^Version:\s*v?(\S+)/m)?.[1] ?? null;
}

/** Docker here: `running` when its engine answers, `stopped` when only its command is here, else `absent`. */
export function dockerState() {
  const result = spawnSync("docker", ["version", "--format", "{{.Server.Version}}"], { encoding: "utf8", timeout: 60_000 });
  if (result.error?.code === "ENOENT") return "absent";
  return !result.error && result.status === 0 ? "running" : "stopped";
}

/** This process's environment without any `GRYPE_*` setting of the person's, and with Grype's update check off. */
function cleanEnv() {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.toUpperCase().startsWith("GRYPE_")));
  return { ...env, GRYPE_CHECK_FOR_APP_UPDATE: "false" };
}

/** Grype's own arguments for one part. Not `-q`: it hides Grype's error too. */
const grypeArgs = (sbom, distro) => [`sbom:${sbom}`, ...(distro ? ["--distro", distro] : []), "-o", "json"];

/** The local run of one part, by the installed Grype or the downloaded one: Grype reads only the empty configuration. */
export const localCommand = (file, distro, program = "grype") => ({ command: program, args: [...grypeArgs(file, distro), "-c", CONFIG] });

/**
 * The container run of one part (design §5a.2): the image by its index
 * digest, the part's file read-only, the database folder (also Grype's
 * temporary folder: the archive it downloads goes there, not to `/tmp` in
 * memory), the person's own user, the update check off, no other mount, no
 * socket, no terminal.
 */
export function dockerCommand(file, distro, database, { uid = process.getuid?.() ?? 0, gid = process.getgid?.() ?? 0, image = ROUTES.grype_image } = {}) {
  const inside = `/sbom/${path.basename(file)}`;
  return {
    command: "docker",
    args: ["run", "--rm", "--user", `${uid}:${gid}`, "--tmpfs", "/tmp:mode=1777", "-v", `${file}:${inside}:ro`, "-v", `${database}:/grype-db`,
      "-e", "GRYPE_DB_CACHE_DIR=/grype-db", "-e", "TMPDIR=/grype-db", "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false", image, ...grypeArgs(inside, distro)],
  };
}

/**
 * One word of a command as the person reads it: their home as `~`, so no
 * user name is printed (Codex, shared database round 1), or as `"$HOME"`
 * before a quoted rest when the rest needs quotes, since a shell does not
 * expand `~` inside them (round 5). Any value the privacy check flags is
 * hidden. Docker gets the full paths.
 */
export function shownArg(value) {
  const home = homedir();
  if (!value.startsWith(`${home}${path.sep}`)) return quote(redacted(value));
  const rest = redacted(value.slice(home.length));
  return /^[A-Za-z0-9_./:@=-]+$/.test(rest) ? `~${rest}` : `"$HOME"${quote(rest)}`;
}

const shown = ({ command, args }) => [command, ...args].map(shownArg).join(" ");

/**
 * One run: Grype's JSON streamed to `out`, its messages to a log; neither is
 * held in a buffer. On a failure the log stays beside it as `<part>.grype.log`
 * and is named, never printed: Grype's error can name a package.
 */
function runTo({ command, args }, out, env) {
  // Names no one can guess, made new: a link left at either path is never followed.
  const unique = `${process.pid}.${randomBytes(8).toString("hex")}`;
  const temporary = `${out}.${unique}.tmp`;
  const log = `${out}.${unique}.log`;
  const [fd, logFd] = [openSync(temporary, "wx"), openSync(log, "wx")];
  let result;
  try {
    result = spawnSync(command, args, { stdio: ["ignore", fd, logFd], timeout: TIMEOUT_MS, env, cwd: path.dirname(out) });
  } finally {
    closeSync(fd);
    closeSync(logFd);
  }
  const why = result.error ? (result.error.code === "ETIMEDOUT" ? "timed out" : "did not start") : result.status !== 0 ? `exit ${result.status ?? result.signal}` : null;
  if (why !== null) {
    rmSync(temporary, { force: true });
    const kept = out.replace(/\.json$/, ".log");
    renameSync(log, kept);
    return { ok: false, why, log: kept };
  }
  rmSync(log, { force: true });
  renameSync(temporary, out);
  return { ok: true };
}

const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** X and Y of "AppSec Watch compares X of the Y packages in this file": the rows `check.mjs` prints. */
export function coverageOf(text) {
  let input = text;
  if (Buffer.byteLength(input, "utf8") > MAX_BYTES) {
    const shrunk = shrinkInventory(input);
    if (shrunk.status !== "shrunk") return null;
    input = shrunk.text;
  }
  const read = readAssetInventory(input);
  if (!read.ok) return null;
  const rows = [...coverageRows(read.summary.ecosystems), ...notCheckedRows(read.summary)];
  return { compared: rows.filter((row) => row.compared).reduce((sum, row) => sum + row.count, 0), total: rows.reduce((sum, row) => sum + row.count, 0) };
}

/**
 * The offer after Grype (design §5a.3), once. With an upload token, the
 * upload; without, the free check. When AppSec Watch compares less than
 * half of the packages, only that Grype is the better check here.
 */
export function offerLines({ findings, parts, coverage, token, address, file, upload }) {
  const lines = [`Grype listed ${count(findings, "finding")} in ${count(parts, "part")}.`];
  if (!coverage) return lines;
  const compares = `AppSec Watch compares ${coverage.compared} of the ${counted(coverage.total, "package")} in this file.`;
  if (coverage.compared * 2 < coverage.total) return [...lines, `${compares} Grype is the better check for this stack.`];
  if (token) lines.push(`AppSec Watch can keep this file checked: uploaded, it is matched again each time new advisories arrive. With the person's yes: ${upload}`);
  else lines.push(FREE_CHECK_SENTENCE.replace("<address>", address).replace("<the full file>", file));
  return [...lines, compares];
}

/**
 * The offer on the page (design §5a.5): the same facts as offerLines, said
 * to the person, never as a command. The page sells AppSec Watch only where
 * the terminal does: not when AppSec Watch compares less than half of the
 * packages.
 */
export function pageOffer({ findings, coverage, token, address, file }) {
  if (!coverage) return { title: null, lines: [] };
  const compares = `AppSec Watch compares ${coverage.compared} of the ${counted(coverage.total, "package")} in this file.`;
  if (coverage.compared * 2 < coverage.total) return { title: null, lines: [`${compares} Grype is the better check for this stack.`] };
  // Question 11's words: the ongoing match is the account's, never the free check's (Codex, report round 1).
  const lines = token
    ? ["With AppSec Watch, the file is matched again each time new advisories arrive; an email tells you when a later match needs a look; and the matches become remediation actions, by part of your stack.", 'To upload it, tell your agent: "upload it".']
    : ["With an AppSec Watch account, the file is matched again each time new advisories arrive, and an email tells you when a later match needs a look. Without one:", FREE_CHECK_SENTENCE.replace("<address>", address).replace("<the full file>", file)];
  return { title: `${count(findings, "finding")}. Where do you start?`, lines: [...lines, compares] };
}

/**
 * The page, with every value the terminal hides hidden the same way
 * (redacted): the person may share it, and the agent opens it.
 */
export function pageOf({ instance, grype, database, ranAt, results, findings, offer }) {
  return reportHtml({ instance: redacted(instance), grype, database, ranAt, results: redacted(results), findings: redacted(findings), offer });
}

function parseArgs(argv) {
  const out = { json: false, docker: false, download: false, downloadGrype: false, status: false, names: null, instance: null, file: null, out: null, positional: [] };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const value = () => {
      const next = argv[index + 1];
      if (next === undefined || next.startsWith("--")) fail(USAGE);
      index += 1;
      return next;
    };
    if (arg === "--json") out.json = true;
    else if (arg === "--docker") out.docker = true;
    else if (arg === "--download") out.download = true;
    else if (arg === "--download-grype") out.downloadGrype = true;
    else if (arg === "--status") out.status = true;
    else if (arg === "--names") out.names = value();
    else if (arg === "--instance") out.instance = value();
    else if (arg === "--file") out.file = value();
    else if (arg === "--out") out.out = value();
    else if (arg.startsWith("-")) fail(USAGE);
    else out.positional.push(arg);
  }
  if (out.names !== null && !["keep", "neutral"].includes(out.names)) fail(USAGE);
  // Two ways to run it: one yes is for one of them.
  if (out.docker && out.downloadGrype) fail(USAGE);
  const repositoryForm = out.positional.length === 1 && out.instance && !out.file && !out.out && !(out.status && (out.docker || out.download || out.downloadGrype || out.names !== null));
  // The comparison's form: Grype installed, names kept, nothing offered or asked.
  const fileForm = out.positional.length === 0 && out.file && out.out && !out.instance && !out.docker && !out.download && !out.downloadGrype && !out.status && out.names === null;
  if (!repositoryForm && !fileForm) fail(USAGE);
  return out;
}

function say(json, out, lines) {
  if (json) console.log(JSON.stringify(redacted(out), null, 2));
  else console.log(lines.map(plain).join("\n"));
}

async function main(argv) {
  const args = parseArgs(argv);

  // Which Grype. The comparison's form takes the installed one only.
  const pin = toolPin(ROUTES, "grype");
  const kept = keptProgram("grype", ROUTES.grype_tested);
  let choice = chooseGrype({ installed: grypeVersion(), docker: args.file ? "absent" : dockerState(), program: args.file ? null : readyCopy(kept, pin), pin: args.file ? null : pin });
  const shared = sharedDatabaseFolder();

  // Before question 11: what the Grype choice needs here, so the person decides knowing the download, and which choice goes first. Nothing runs or is written.
  if (args.status) {
    const { DEFAULT_WATCH_URL, loadInstance, watchAddress } = await import("./session.mjs");
    const root = path.resolve(args.positional[0]);
    loadInstance(root, args.instance);
    const database = choice.way === "installed" ? localDatabase() : containerDatabase(shared);
    const note = choiceNote(choice, database);
    const recommend = recommended(findToken(watchAddress(process.env.APPSEC_WATCH_URL || DEFAULT_WATCH_URL) ?? DEFAULT_WATCH_URL).token !== "");
    say(args.json, { grype: choice.installed, tested: ROUTES.grype_tested, way: choice.way, docker: choice.docker, offer: choice.offer, database, note, recommend }, [note === null ? "Grype is ready here, with its database: the Grype choice needs no note." : `For the Grype choice: ${note}`, FIRST_CHOICE[recommend]]);
    return;
  }

  // The last run's findings go first, before any stop: a refusal or a question must not leave them to pass for this run's.
  let root = null;
  let instance = null;
  let record = null;
  if (args.file) {
    if (existsSync(path.resolve(args.out))) clearGrype(path.resolve(args.out));
  } else {
    const { loadInstance, recordName } = await import("./session.mjs");
    root = path.resolve(args.positional[0]);
    instance = loadInstance(root, args.instance);
    record = recordName(instance);
    // Only the skill's own folder, never through a link.
    const last = ownFolder(root, ["grype", record]);
    if (last) clearGrype(last);
  }

  if (choice.way === "installed" && (args.docker || args.downloadGrype)) fail(`Grype is installed here: run without ${args.docker ? "--docker" : "--download-grype"}. ${args.docker ? "The container" : "The download"} is only for a machine without a Grype that can run.`);
  if (args.docker) {
    if (choice.docker !== "running") fail(`${choice.docker === "stopped" ? `${STOPPED}: start it, and run again` : "Docker is not here: run without --docker to see what can run Grype"}.`);
    // The yes was for the container: it runs there even when a kept copy is here too, never in its place on this machine.
    choice = { ...choice, way: "docker", program: null };
  }
  if (args.downloadGrype && choice.way !== "downloaded") {
    if (!pin) fail(`The skill has no download of Grype for this machine. ${INSTALL}`);
    const done = await downloadProgram({ tool: "grype", label: "Grype", install: "install Grype, or start Docker", pin, program: kept, release: ROUTES.grype_download.release });
    const program = done.ok ? readyCopy(kept, pin) : null;
    if (program === null) {
      const why = done.why ?? "the kept copy is not the pinned one";
      say(args.json, { ran: false, downloaded: false, why }, [`Grype was not downloaded: ${why}.`]);
      process.exitCode = 1;
      return;
    }
    choice = { ...choice, way: "downloaded", program };
  }
  if (choice.way === null) {
    if (choice.offer !== "download") fail(`${plain(noGrype(choice))}${choice.docker === "stopped" ? `, and ${STOPPED}: start it, or install Grype` : args.file ? "" : ", and neither is Docker"}. ${INSTALL}`);
    const database = containerDatabase(shared);
    say(args.json, { ran: false, ask: "download-grype", size: choice.size, database: database ? null : DATABASE_SIZE, docker: choice.docker }, [
      `${noGrype(choice)}${choice.docker === "stopped" ? `. ${STOPPED}: start it, and run this again to use Grype there. Or the` : ", and neither is Docker. The"} skill can`,
      `download Grype ${ROUTES.grype_tested} from its publisher's release (${choice.size}), checked against the SHA-256`,
      `the skill pins, into ${shownPath(path.dirname(kept))}.`,
      database
        ? `Grype's vulnerability database is already in ${shownPath(shared)}; a newer one is downloaded when it is out.`
        : `Grype then downloads its vulnerability database into ${shownPath(shared)}: ${DATABASE_SIZE}. It stays there for every repository on this machine.`,
      "Grype runs as your own user, on this machine, and sends nothing of yours. Nothing is installed: delete the two folders to remove it.",
      "",
      "Ask the person. On their yes, run: node scripts/grype.mjs <repository> --target <name> --download-grype",
    ]);
    process.exitCode = 3;
    return;
  }
  const { way } = choice;
  const docker = way === "docker";
  // The version that runs; null for the container, which is named by its image.
  const version = way === "installed" ? choice.installed : way === "downloaded" ? ROUTES.grype_tested : null;
  // The comparison's form never downloads the database: its script runs `grype db update` first, with the same settings.
  if (args.file && !localDatabase()) fail("Grype has no vulnerability database here. The comparison's script downloads it first (grype-compare.sh).");
  if (!docker && !args.file && !args.download && !args.downloadGrype && !(way === "installed" ? localDatabase() : containerDatabase(shared))) {
    say(args.json, { ran: false, ask: "download", size: DATABASE_SIZE }, [
      `Grype has no vulnerability database here yet. The first run downloads it into ${way === "installed" ? "Grype's own cache" : shownPath(shared)}: ${DATABASE_SIZE}.`,
      "Later runs download a newer one when it is out.",
      "",
      "Ask the person. On their yes, run: node scripts/grype.mjs <repository> --target <name> --download",
    ]);
    process.exitCode = 3;
    return;
  }
  const notes = choice.newer ? [`Grype ${version} is newer than the tested ${ROUTES.grype_tested}: it runs, and its output may differ.`] : [];

  // The standard copy first: Grype reads its files.
  let exportFolder;
  let outFolder;
  let fullFile;
  if (args.file) {
    exportFolder = path.resolve(args.out);
    outFolder = exportFolder;
    fullFile = args.file;
  } else {
    exportFolder = path.join(root, FOLDER, "export", record);
    outFolder = folderInside(root, ["grype", record]);
    fullFile = path.join(root, FOLDER, "out", `${record}.cdx.json`);
  }
  const exportArgs = args.file ? ["--file", args.file, "--out", args.out] : [root, "--instance", args.instance, ...(args.names ? ["--names", args.names] : [])];
  const exported = spawnSync(process.execPath, [path.join(HERE, "export.mjs"), ...exportArgs, "--json"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  let index;
  try {
    index = JSON.parse(exported.stdout);
  } catch {
    index = null;
  }
  if (exported.status !== 0 || !index?.written) {
    const why = index?.message ?? (`${exported.stdout}${exported.stderr}`.trim() || `export.mjs exited ${exported.status}`);
    const lines = ["The standard copy was not written, so Grype did not run.", `  ${why}`];
    if (index?.check) lines.push(`  Check: ${index.check}`);
    for (const place of (index?.places ?? []).slice(0, 50)) lines.push(`  ${place.path}: ${place.kind}`);
    say(args.json, { ran: false, export: index ?? { written: false, message: why } }, lines);
    process.exitCode = exported.status === 2 ? 2 : 1;
    return;
  }
  const units = index.units;
  // The container and the downloaded Grype share one database; an installed Grype keeps its own.
  const database = way === "installed" ? null : shared;
  const commands = units.filter((unit) => unit.file).map((unit) => {
    const file = path.join(exportFolder, unit.file);
    return { unit, command: docker ? dockerCommand(file, unit.distro, database) : localCommand(file, unit.distro, choice.program ?? undefined) };
  });

  if (docker && !args.docker) {
    const lines = [
      `${noGrype(choice)}, but Docker is. The skill can run Grype once from its publisher's image,`,
      `named by digest: ${ROUTES.grype_image}`,
      `Docker downloads the image (${IMAGE_SIZE}).`,
      containerDatabase(database)
        ? `Grype's vulnerability database is already in ${shownPath(database)}, shared by every repository here; a newer one is downloaded when it is out.`
        : `Grype downloads its vulnerability database into ${shownPath(database)}: ${DATABASE_SIZE}. It stays there for the next run, shared by every repository on this machine.`,
      "Each run gets one part's file, read-only, and that database folder. It gets no Docker socket, no repository and",
      "no credential, and runs as your own user. Nothing is installed; Docker keeps the image until you remove it",
      // Pulled by digest, the image has no tag: it is removed by its digest.
      `(docker image rm ${ROUTES.grype_image.replace(/:[^@]+@/, "@")}). The commands, one for each part:`,
      ...commands.map(({ command }) => `  ${shown(command)}`),
      "",
      "Ask the person. On their yes, run: node scripts/grype.mjs <repository> --target <name> --docker",
    ];
    say(args.json, { ran: false, ask: "docker", image: ROUTES.grype_image, commands: commands.map(({ command }) => shown(command)) }, lines);
    process.exitCode = 3;
    return;
  }

  // The last run's files go: a part removed since must leave none. The comparison's folder holds the export too, so only now.
  const results = [];
  const findings = [];
  let databaseBuilt = null;
  if (database !== null) {
    prepareDatabase(database);
    // One run at a time on the shared database: Grype replaces its schema folder on an update, under another run's scan (Codex, shared database round 3).
    // The lock is inside the database folder, the one place the skill writes outside the repository (round 4); Grype replaces only `<schema>/` in it.
    // A folder that cannot be written is said by its shown path, never Node's message with the full one (round 5).
    const lock = (options) => {
      try {
        return takeLockIn(database, "grype-db", options);
      } catch (error) {
        return fail(`${plain(shownPath(database))} cannot be written (${plain(String(error?.code ?? "an error"))}): Grype's database needs it.`);
      }
    };
    if (lock({}) === null) {
      process.stderr.write("Another run is using Grype's shared database: waiting for it to end (up to 30 minutes).\n");
      if (lock({ waitMs: 30 * 60_000 }) === null) fail("Another run still holds Grype's shared database after 30 minutes. Run again when it ends.");
    }
  }
  // The downloaded Grype gets the container's settings: the shared database, also as its temporary folder.
  const env = docker ? process.env : { ...cleanEnv(), ...(way === "downloaded" ? { GRYPE_DB_CACHE_DIR: database, TMPDIR: database } : {}) };
  for (const unit of units) {
    if (!unit.file) {
      results.push({ name: unit.name, skipped: unit.reason ?? "no file" });
      continue;
    }
    const { command } = commands.find((entry) => entry.unit === unit);
    // Hashed again before each part, as the downloaded Syft is before each scan.
    if (way === "downloaded" && readyCopy(kept, pin) !== command.command) {
      results.push({ name: unit.name, failed: "the downloaded Grype changed since it was checked, so it was not run" });
      continue;
    }
    const out = path.join(outFolder, `${path.basename(unit.file, ".cdx.json")}.grype.json`);
    const ran = runTo(command, out, env);
    if (!ran.ok) {
      results.push({ name: unit.name, failed: ran.why, log: path.relative(root ?? process.cwd(), ran.log) });
      continue;
    }
    let grype;
    try {
      grype = JSON.parse(readFileSync(out, "utf8"));
    } catch {
      results.push({ name: unit.name, failed: "Grype's output is not JSON" });
      continue;
    }
    databaseBuilt ??= typeof grype?.descriptor?.db?.status?.built === "string" ? grype.descriptor.db.status.built : null;
    const found = findingsOf({ name: unit.name, ref: unit.ref }, grype);
    findings.push(...found);
    results.push({ name: unit.name, distro: unit.distro, ...countsOf(found) });
  }
  const text = `${JSON.stringify({ about: `Grype's findings on the standard copy, one per part, package, version and id (${SKILL_NAME}, scripts/grype.mjs). More sensitive than the inventory: it says what is vulnerable. It stays on this machine.`, grype: version ?? `container ${ROUTES.grype_image}`, findings }, null, 1)}\n`;
  if (root) writeInside(root, ["grype", record, "findings.json"], text);
  else {
    const temporary = path.join(outFolder, `.findings.json.${randomBytes(8).toString("hex")}.tmp`);
    writeFileSync(temporary, text, { flag: "wx" });
    renameSync(temporary, path.join(outFolder, "findings.json"));
  }

  const ran = results.filter((result) => result.findings !== undefined);
  const totals = countsOf(findings);
  const lines = [...notes, `Grype ${version ?? "(container)"} on the standard copy: ${plain(path.relative(root ?? process.cwd(), outFolder) || ".")}/`];
  for (const result of results) {
    const name = plain(redacted(result.name));
    if (result.skipped) lines.push(`  - ${name}: no file (${plain(result.skipped)})`);
    else if (result.failed) lines.push(`  - ${name}: Grype failed (${plain(result.failed)})${result.log ? `; its messages are in ${plain(result.log)}` : ""}`);
    else lines.push(`  - ${name}: ${countLine(result)}`);
  }
  lines.push(`  Total: ${countLine(totals)}`);
  if (!existsSync(path.join(outFolder, "findings.json"))) lines.push("  findings.json was not written.");
  lines.push("", "The findings are in findings.json and each part's .grype.json (and .grype.log when Grype failed). They say what is vulnerable: open them only when the person asks.");
  let offer = [];
  let page = null;
  // One offer, and only after Grype read at least one part.
  if (root && ran.length > 0) {
    const { DEFAULT_WATCH_URL, freeCheckAddress, watchAddress } = await import("./session.mjs");
    const watch = watchAddress(process.env.APPSEC_WATCH_URL || DEFAULT_WATCH_URL) ?? DEFAULT_WATCH_URL;
    let coverage = null;
    try {
      coverage = coverageOf(readFileSync(fullFile, "utf8"));
    } catch {
      coverage = null;
    }
    offer = offerLines({
      findings: totals.findings,
      parts: ran.length,
      coverage,
      token: findToken(watch).token !== "",
      address: freeCheckAddress(watch),
      file: path.relative(root, fullFile),
      upload: `node scripts/upload.mjs <repository> --target ${quote(instance.name)} --yes`,
    });
    lines.push("", ...offer);
    page = pageOffer({ findings: totals.findings, coverage, token: findToken(watch).token !== "", address: freeCheckAddress(watch), file: path.relative(root, fullFile) });
  }
  // The page beside findings.json, in the person's run only: the comparison's form writes Grype's files and no more.
  if (root) {
    writeInside(root, ["grype", record, "report.html"], pageOf({ instance: instance.name, grype: version ?? `container ${ROUTES.grype_image}`, database: databaseBuilt, ranAt: new Date().toISOString().replace(/\.\d+Z$/, "Z"), results, findings, offer: page }));
    const shownPage = path.relative(root, path.join(outFolder, "report.html"));
    lines.splice(lines.indexOf("") + 1, 0, `The report, every finding with filters: ${plain(shownPage)}. Open it in a browser; it stays on this machine.`, "");
  }
  if (database !== null) {
    if (way === "downloaded") lines.push("", `Grype ${version}, downloaded by the skill, is in ${shownPath(path.dirname(kept))}. Delete the folder to remove it.`);
    lines.push("", `The database stays in ${shownPath(database)} for the next run, shared by every repository on this machine. Delete the folder to remove it.`);
    // Before 2026-12-10 each repository kept its own copy.
    if (containerDatabase(path.join(root ?? "", FOLDER, "grype-db"))) lines.push(`An older copy, from before the database was shared, is in ${FOLDER}/grype-db/: delete that folder to free about 3.5 GB.`);
  }
  else lines.push("", "Grype keeps its database in its own cache; the first run downloads it.");
  say(args.json, { ran: true, grype: version ?? ROUTES.grype_image, folder: outFolder, report: root ? path.join(outFolder, "report.html") : null, units: results, totals, offer }, lines);
  process.exitCode = results.some((result) => result.failed) ? 1 : 0;
}

/** Grype's own files in its folder, and no other. */
function clearGrype(folder) {
  for (const name of readdirSync(folder)) if (name.endsWith(".grype.json") || name.endsWith(".grype.log") || name === "findings.json" || name === "report.html") rmSync(path.join(folder, name), { force: true });
}

function countLine(counts) {
  const severities = SEVERITIES.filter((severity) => counts.by_severity[severity] > 0).map((severity) => `${severity} ${counts.by_severity[severity]}`);
  return `${count(counts.findings, "finding")}${severities.length > 0 ? ` (${severities.join(", ")})` : ""}, ${counts.with_fix} with a fix, ${counts.known_exploited} known exploited`;
}

// Run as a command; imported (by the tests), it only gives its functions.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) await main(targetArgs(process.argv.slice(2), USAGE));
