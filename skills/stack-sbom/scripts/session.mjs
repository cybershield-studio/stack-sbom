/**
 * What `probe.mjs` and `collect.mjs` share: the saved instance, the approval
 * of the command list (design §5.8 item 4), and the one way a host script
 * runs, here or over ssh (§5.8 item 1). One copy, so the two scripts cannot
 * differ on what is approved or how a host is reached.
 */

import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { plan } from "./capability.mjs";
import { FOLDER, partsKey } from "./files.mjs";
import { awsLabel } from "./aws-ecs.mjs";
import { commandList } from "./host-script.mjs";
import { readDockerfile } from "./dockerfile.mjs";
import { fail, fileName, plain } from "./cli.mjs";
import { RELEASE_TAG, fileProblems, savedProblems } from "./stack.mjs";

export { fail, fileName, onlyArgument, plain, redacted } from "./cli.mjs";
export { DEFAULT_WATCH_URL, freeCheckAddress, isWatchAddress, watchAddress } from "./stack.mjs";

/** Runs one command of the approved list. */
export function run(command, args, { input, timeout = 90_000, env } = {}) {
  const result = spawnSync(command, args, { input, encoding: "utf8", timeout, maxBuffer: 16 * 1024 * 1024, env: env ? { ...process.env, ...env } : process.env });
  return { status: result.status, stdout: result.stdout ?? "", error: result.error ?? null };
}

/** One saved app instance as read: a save given this hash writes only over the same answers (Codex, K13 round 5). */
export function instanceHash(instance) {
  return createHash("sha256").update(JSON.stringify(instance)).digest("hex");
}

/** The names of the saved app instances, in the file's order, null for an entry with no name; none when it does not read. */
export function instanceNames(root) {
  try {
    const stack = JSON.parse(readFileSync(path.join(root, FOLDER, "stack.json"), "utf8"));
    return (Array.isArray(stack?.instances) ? stack.instances : []).map((entry) => (typeof entry?.name === "string" ? entry.name : null));
  } catch {
    return [];
  }
}

/**
 * The saved app instance by name, or a usage failure that says what to run.
 * Checked again as `answers.mjs save` checks a draft: the file can be edited
 * by hand or come in a commit, and its values reach ssh and git as arguments.
 */
export function loadInstance(root, name) {
  let stack;
  try {
    stack = JSON.parse(readFileSync(path.join(root, FOLDER, "stack.json"), "utf8"));
  } catch {
    fail(`No saved answers in ${FOLDER}/stack.json: run scripts/answers.mjs first.`);
  }
  if (fileProblems(stack).length > 0) fail(`The saved answers in ${FOLDER}/stack.json are not valid, so nothing was run: see scripts/answers.mjs show.`);
  const instances = Array.isArray(stack?.instances) ? stack.instances : [];
  const index = instances.findIndex((entry) => entry?.name === name);
  if (index === -1 || !Array.isArray(instances[index].units)) fail(`No saved deployment target named ${plain(name)}: run scripts/answers.mjs show.`);
  if (savedProblems(instances, index).length > 0) fail(`The saved answers of ${plain(name)} are not valid, so nothing was run: see scripts/answers.mjs show, and save them again.`);
  return instances[index];
}

/** The hosts an instance reaches, as the approved list names them. */
export const hostsOf = (instance) => instance.units.filter((unit) => unit.kind === "host" && unit.where);
export const hostLabel = (unit) => (unit.where.here ? "this machine" : unit.where.ssh_alias ?? unit.where.ssh_host);
/** The containers on ECS an instance reads with an AWS profile (route J). */
export const ecsUnitsOf = (instance) => instance.units.filter((unit) => unit.kind === "container" && unit.where?.aws_ecs);

/** The instance's command list: its hosts and its AWS profiles. */
export const instanceList = (instance) => commandList(hostsOf(instance).map(hostLabel), ecsUnitsOf(instance).map((unit) => awsLabel(unit.where.aws_ecs)));

/**
 * Whether the person approved this list for the instance: a unit the list
 * reaches (a host, a container on ECS) saved its hash. The hash covers every
 * host and every AWS target the list reaches (profile, region, and the stack,
 * service or schedule), so a host or an ECS target added or changed after the
 * approval makes another list and is asked about again; a container added in
 * the same task does not, and needs no second approval (TA1 §3.4; review
 * checklist, finding 2; Codex, TA1 round 1). None to save it on: only the
 * hash passed counts.
 */
export function listSaved(instance, list) {
  const reached = [...hostsOf(instance), ...ecsUnitsOf(instance)];
  return reached.some((unit) => unit.approved_commands === list.hash);
}

/** The instance's command list, refused unless the hash was passed or a unit it reaches saved it. */
export function approvedList(instance, approved) {
  const list = instanceList(instance);
  const saved = listSaved(instance, list);
  if (approved !== list.hash && !saved) fail("The command list was not approved, or it changed: run scripts/probe.mjs with --dry-run, show the list, and pass its hash.");
  return list;
}

/** A record's file name for an instance: its bom-ref, made safe. */
export const recordName = (instance) => fileName(instance.bom_ref);

/** A plan is only as current as its probe: an hour, for one run (Codex, K3 round 1). */
const PROBE_MAX_AGE = 60 * 60 * 1000;
const ROUTES = JSON.parse(readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "routes.json"), "utf8"));

/**
 * The instance's current probe record, and its plan made again from the
 * record's facts, never taken from the record's plan (Codex, TA1 round 2);
 * or `problem`, why there is none. `hash`: the approved list's, when the
 * record must have been made with it. `collect.mjs` collects on it, and
 * `answers.mjs` checks a new saved decline against it (owner, 2026-12-12).
 */
export function currentProbe(root, instance, hash = null) {
  let probe;
  try {
    probe = JSON.parse(readFileSync(path.join(root, FOLDER, "probes", `${recordName(instance)}.json`), "utf8"));
  } catch {
    return { problem: "No probe record for this deployment target: run scripts/probe.mjs first." };
  }
  if ((hash !== null && probe?.hash !== hash) || probe?.parts !== partsKey(instance)) return { problem: "The parts or the command list changed since the last probe: run scripts/probe.mjs again first." };
  const age = Date.now() - Date.parse(probe.at ?? "");
  if (!(age >= 0 && age <= PROBE_MAX_AGE)) return { problem: "The last probe is more than an hour old: run scripts/probe.mjs again first." };
  if (!probe.facts || typeof probe.facts !== "object") return { problem: "The probe record holds no facts: run scripts/probe.mjs again first." };
  return { probe, plan: plan(instance, probe.facts, ROUTES) };
}

/** A tag's name the scripts take: plain characters only, so it can be printed and put in an address as it is. */
export const TAG_NAME = RELEASE_TAG;

/**
 * The state of the checkout, for the order of collection (decision 32,
 * amendment 2026-12-20 §3): its commit, whether its working tree is clean,
 * and the tag `HEAD` is exactly at. Read with git, which writes nothing here:
 * no optional lock, and no file-system monitor the repository's own
 * configuration could name. The skill's own folder is not the person's
 * change, so it is left out of "clean": without that, a release would never
 * be offered after the first save.
 *
 * `git status` runs the clean or process filter a repository's own
 * configuration names, on a changed file: a program the checkout brings.
 * When the repository's or the worktree's configuration names one, the
 * status is not run, and `clean` is null (Codex, RK2 round 1). A filter in
 * the person's own global configuration, such as Git LFS, is theirs. A
 * submodule is compared by its commit only: no git runs inside it.
 *
 * @returns `{ git: false }` when the folder is no checkout with a commit; else
 *   `{ git: true, commit, clean, tag }`, `clean` null when it could not be
 *   read, `tag` null when `HEAD` is at none the scripts take.
 */
export function checkoutState(root) {
  const git = (...args) => run("git", ["-C", root, "--no-optional-locks", "-c", "core.fsmonitor=false", ...args]);
  const head = git("rev-parse", "--verify", "HEAD^{commit}");
  const commit = head.status === 0 ? head.stdout.trim() : "";
  // SHA-1 names only, as every saved commit of the skill (stack.mjs `commit`): a SHA-256 repository is not read (Codex, RK2 round 4).
  if (!/^[0-9a-f]{40}$/.test(commit)) return { git: false };
  const described = git("describe", "--exact-match", "--tags", "HEAD");
  const tag = described.status === 0 ? described.stdout.trim() : "";
  const state = { git: true, commit, tag: TAG_NAME.test(tag) ? tag : null };
  // Exit 1 with no output: no such key. Anything else, a key included, leaves the status not run.
  const filters = git("config", "--show-scope", "--get-regexp", "^filter\\..*\\.(clean|smudge|process)$");
  const own = filters.status === 1 && filters.stdout.trim() === "" ? [] : filters.status === 0 ? filters.stdout.split("\n").filter((line) => /^(local|worktree)\t/.test(line)) : null;
  if (own === null || own.length > 0) return { ...state, clean: null };
  const status = git("status", "--porcelain", "--ignore-submodules=dirty", "--", ".", `:(exclude)${FOLDER}`);
  return { ...state, clean: status.status === 0 ? status.stdout.trim() === "" : null };
}

/** `ssh -G <name>`'s host name, or undefined. */
function resolvedHost(name) {
  const config = run("ssh", ["-G", name]);
  return config.status === 0 ? config.stdout.match(/^hostname (.+)$/m)?.[1]?.trim() : undefined;
}

/**
 * Whether the alias has a Host entry of its own. With none, `ssh -G` gives
 * the alias itself, or what a wildcard entry makes of any name. So the alias
 * is compared with a random name no entry can name: when the two resolve
 * alike, only a wildcard matched (Codex, K2b round 5). An entry whose
 * HostName is the alias also resolves by DNS, so it counts as none.
 */
export function aliasConfigured(alias) {
  const hostname = resolvedHost(alias);
  if (hostname === undefined) return null;
  const probe = `dss-probe-${randomBytes(8).toString("hex")}`;
  const wildcard = resolvedHost(probe);
  if (wildcard === undefined) return null;
  return hostname !== alias && hostname !== wildcard.split(probe).join(alias);
}

/**
 * Runs one of the fixed scripts on a host: `sh -s` here (Linux, or macOS, where only Docker answers: decision 33), or
 * `ssh -o BatchMode=yes <alias or [user@]host> sh -s` with the script on standard input.
 * `complete` says whether the output ran to its end.
 *
 * @returns `{ status: "ok", stdout }`, or `{ status }` of `not-linux`,
 *   `alias-not-configured` (with `configured`: false or null), `refused`
 *   (ssh's own failure, 255 with no output) or `broken` (anything else)
 */
export function runOnHost(unit, script, complete, { checkAlias = true } = {}) {
  if (unit.where?.here) {
    // A Mac has no host packages to read, but its Docker answers the same scripts (route C, decision 33): the host's own
    // unit is left out by the plan (capability.mjs hostLeftOut), not here, so the run goes on to its containers.
    if (process.platform !== "linux" && process.platform !== "darwin") return { status: "not-linux" };
    const result = run("sh", ["-s"], { input: script });
    return complete(result) ? { status: "ok", stdout: result.stdout } : { status: "broken" };
  }
  // A host name (`ssh_host`) has no Host entry to check: ssh looks it up as it is.
  const alias = unit.where.ssh_alias;
  const destination = alias ?? unit.where.ssh_host;
  if (checkAlias && alias) {
    const configured = aliasConfigured(alias);
    if (configured !== true) return { status: "alias-not-configured", configured };
  }
  // `sh`, not `bash`: an Alpine host often has no bash, and every script is plain POSIX shell.
  const result = run("ssh", ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", destination, "sh", "-s"], { input: script, timeout: 300_000 });
  if (complete(result)) return { status: "ok", stdout: result.stdout };
  return { status: result.status === 255 && result.stdout.trim() === "" ? "refused" : "broken" };
}

/**
 * The Dockerfile of an image the person builds, at the commit the image's
 * revision label names, and the base its final stage is built on (guide §6.3
 * step 6). `{ why }` when it cannot tell; with `dockerfile` when the file was
 * read but its base comes through a build argument, never taken from a
 * default the build may have changed (Codex, K3 round 1). One reading for the
 * collection's ONBUILD check and the file's `image_base`.
 */
export function baseAtRevision(root, unit, revision) {
  if (typeof unit.dockerfile !== "string") return { why: "no Dockerfile saved for it" };
  if (!/^[0-9a-f]{7,40}$/.test(revision ?? "")) return { why: "the image names no commit it was built from (org.opencontainers.image.revision)" };
  // A checkout behind the deploy is the common case, not a missing file: say which (owner's test run, 2026-12-10).
  if (run("git", ["-C", root, "show", `${revision}:`]).status !== 0) return { why: `this checkout does not have commit ${revision.slice(0, 7)}, the one the image was built from: fetch it (git fetch), then collect again` };
  const shown = run("git", ["-C", root, "show", `${revision}:${unit.dockerfile}`]);
  if (shown.status !== 0) return { why: `${unit.dockerfile} is not in the repository at commit ${revision.slice(0, 7)}, the one the image was built from` };
  const { base, fromBuild, fromArgs } = readDockerfile(shown.stdout);
  if (!base || fromBuild.length > 0 || fromArgs || base.includes("$")) return { why: "the Dockerfile's base is set through a build argument", dockerfile: shown.stdout };
  return { base, dockerfile: shown.stdout };
}
