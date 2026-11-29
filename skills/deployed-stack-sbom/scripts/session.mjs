/**
 * What `probe.mjs` and `collect.mjs` share: the saved instance, the approval
 * of the command list (design §5.8 item 4), and the one way a host script
 * runs, here or over ssh (§5.8 item 1). One copy, so the two scripts cannot
 * differ on what is approved or how a host is reached.
 */

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { FOLDER } from "./files.mjs";
import { commandList } from "./host-script.mjs";
import { privateKinds } from "./private-values.mjs";

export const plain = (value) => String(value).replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");

export function fail(message) {
  console.error(message);
  process.exit(2);
}

/** Runs one command of the approved list. */
export function run(command, args, { input, timeout = 90_000, env } = {}) {
  const result = spawnSync(command, args, { input, encoding: "utf8", timeout, maxBuffer: 16 * 1024 * 1024, env: env ? { ...process.env, ...env } : process.env });
  return { status: result.status, stdout: result.stdout ?? "", error: result.error ?? null };
}

/** Every string, with a value the privacy check flags replaced by its kinds. */
export function redacted(value) {
  if (typeof value === "string") {
    const kinds = privateKinds(value);
    return kinds.length > 0 ? `[hidden: ${kinds.join(", ")}]` : value;
  }
  if (Array.isArray(value)) return value.map(redacted);
  if (value !== null && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, redacted(inner)]));
  return value;
}

/** The saved app instance by name, or a usage failure that says what to run. */
export function loadInstance(root, name) {
  let stack;
  try {
    stack = JSON.parse(readFileSync(path.join(root, FOLDER, "stack.json"), "utf8"));
  } catch {
    fail(`No saved answers in ${FOLDER}/stack.json: run scripts/answers.mjs first.`);
  }
  const instance = (Array.isArray(stack?.instances) ? stack.instances : []).find((entry) => entry?.name === name);
  if (!instance || !Array.isArray(instance.units)) fail(`No saved app instance named ${plain(name)}: run scripts/answers.mjs show.`);
  return instance;
}

/** The hosts an instance reaches, as the approved list names them. */
export const hostsOf = (instance) => instance.units.filter((unit) => unit.kind === "host" && unit.where);
export const hostLabel = (unit) => (unit.where.here ? "this machine" : unit.where.ssh_alias ?? unit.where.ssh_host);

/** The instance's command list, refused unless the hash was passed or every host saved it. */
export function approvedList(instance, approved) {
  const hosts = hostsOf(instance);
  const list = commandList(hosts.map(hostLabel));
  const saved = hosts.length > 0 && hosts.every((unit) => unit.approved_commands === list.hash);
  if (approved !== list.hash && !saved) fail("The command list was not approved, or it changed: run scripts/probe.mjs with --dry-run, show the list, and pass its hash.");
  return list;
}

/** A record's file name for an instance: its bom-ref, made safe. */
export const recordName = (instance) => String(instance.bom_ref).replace(/[^a-z0-9.-]+/gi, "-");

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
 * Runs one of the fixed scripts on a host: `sh -s` here (Linux only), or
 * `ssh -o BatchMode=yes <alias or [user@]host> sh -s` with the script on standard input.
 * `complete` says whether the output ran to its end.
 *
 * @returns `{ status: "ok", stdout }`, or `{ status }` of `not-linux`,
 *   `alias-not-configured` (with `configured`: false or null), `refused`
 *   (ssh's own failure, 255 with no output) or `broken` (anything else)
 */
export function runOnHost(unit, script, complete, { checkAlias = true } = {}) {
  if (unit.where?.here) {
    if (process.platform !== "linux") return { status: "not-linux" };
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

export function syftVersion() {
  const result = run("syft", ["version"]);
  if (result.error || result.status !== 0) return null;
  return result.stdout.match(/^Version:\s*v?(\S+)/m)?.[1] ?? null;
}
