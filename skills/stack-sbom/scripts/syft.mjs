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
 *   `scripts/stack-sbom/tool-pins.mjs`), unpacks only the `syft`
 *   program with the system's `tar`, checks the program against its own
 *   pinned hash, and keeps it as
 *   `stack-sbom/syft/<version>/syft` in the user's cache folder,
 *   beside Grype's database. Nothing is installed: no system path, no change
 *   to `PATH`, no package manager. Delete the folder to remove it.
 * - The download itself is `download.mjs`, shared with Grype's.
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
import { readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { compareVersions } from "./capability.mjs";
import { downloadProgram, downloadSize, keptProgram, readyCopy, shownPath, skillCache, toolPin } from "./download.mjs";
import { fail, plain, redacted } from "./cli.mjs";

const USAGE = "Usage: node scripts/syft.mjs (--status | --download) [--json]";
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROUTES = JSON.parse(readFileSync(path.join(HERE, "..", "routes.json"), "utf8"));
const INSTALL = "install Syft (brew install syft, or the release from github.com/anchore/syft)";

/** The pinned file for this machine, or null when none is offered (Windows, another architecture). */
export const pinFor = (platform = process.platform, arch = process.arch, routes = ROUTES) => toolPin(routes, "syft", platform, arch);

/** Where the downloaded program is kept: `<cache>/stack-sbom/syft/<version>/syft`. */
export const downloadedProgram = (cache = skillCache(), version = ROUTES.syft_tested) => keptProgram("syft", version, cache);

/** The kept copy's real path when it can run, else null (`readyCopy`). */
export const readyProgram = (program = downloadedProgram(), pin = pinFor()) => readyCopy(program, pin);

/** Whether the kept copy can run (`readyProgram`). */
export const downloadedReady = (program = downloadedProgram(), pin = pinFor()) => readyProgram(program, pin) !== null;

/** The installed Syft's version, or null when none answers. */
export function installedVersion() {
  const result = spawnSync("syft", ["version"], { encoding: "utf8", timeout: 90_000, env: { ...process.env, SYFT_CHECK_FOR_APP_UPDATE: "false" } });
  if (result.error || result.status !== 0) return null;
  return result.stdout.match(/^Version:\s*v?(\S+)/m)?.[1] ?? null;
}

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

/**
 * The download, after the person's yes (`downloadProgram`).
 * @param {{ pin?: { archive: string, archive_sha256: string, archive_size: number, program_sha256: string } | null, program?: string, release?: string, fetchArchive?: (url: string, size: number) => Promise<Buffer> }} [options] the tests give the pin, the place and the archive
 */
export const downloadSyft = ({ pin = pinFor(), program = downloadedProgram(), release = ROUTES.syft_download?.release, fetchArchive } = {}) =>
  downloadProgram({ tool: "syft", label: "Syft", install: INSTALL, pin, program, release, fetchArchive });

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
