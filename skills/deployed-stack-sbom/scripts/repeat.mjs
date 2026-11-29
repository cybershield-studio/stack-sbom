#!/usr/bin/env node
/**
 * The repeat after a deploy, or on a schedule (skill design §5.13, slice
 * K8): probe, collect, build, check, the privacy check and the upload, from
 * the saved answers, with no question asked.
 *
 *   node scripts/repeat.mjs <repository> --instance <name> [--approved <hash>] [--commit <unit>=<commit>]… [--json]
 *
 * - The command list must be the one the person approved: the hash every
 *   host saved as `approved_commands`. `--approved` counts only for an
 *   instance with no host, which has nowhere to save it; it never stands in
 *   for a host's own approval (Codex, K8 round 1). A new version of the
 *   skill with another list stops here, so the person reads the new list
 *   before anything runs (design §5.8 item 4).
 * - `--commit` saves the commit an application unit's platform serves now,
 *   as the person would answer question 6; a deploy script knows it.
 * - It uploads only when the person saved `stop_before_upload: false`
 *   (question 10). Otherwise the file is built and kept.
 * - It never passes `--privacy-reviewed`, `--allow-missing` or
 *   `--without-lockfile`: each of those is the person's word, given in a run
 *   they watch. A file that needs one is kept, and the run says which.
 *
 * Exit: 0 every part collected, the file built, and uploaded when the saved
 * answers say so; 1 stopped, with the step and its reason, or a part not
 * collected (the rest still runs, and the file says why); 2 a usage error.
 */

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { commandList } from "./host-script.mjs";
import { fail, hostLabel, hostsOf, loadInstance, plain, recordName } from "./session.mjs";
import { FOLDER, writeInside } from "./files.mjs";

const USAGE = "Usage: node scripts/repeat.mjs <repository> --instance <name> [--approved <hash>] [--commit <unit>=<commit>]... [--json]";
const HERE = path.dirname(fileURLToPath(import.meta.url));
const COMMIT = /^[0-9a-f]{7,40}$/;

/** One script of the skill, its exit code and what it printed. */
function step(script, args) {
  const result = spawnSync(process.execPath, [path.join(HERE, script), ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout: 30 * 60 * 1000 });
  return { status: result.status ?? 2, output: `${result.stdout ?? ""}${result.stderr ?? ""}`.trim() };
}

function parse(argv) {
  const json = argv.includes("--json");
  const rest = argv.filter((arg) => arg !== "--json");
  const take = (flag) => {
    const values = [];
    for (let at = rest.indexOf(flag); at !== -1; at = rest.indexOf(flag)) {
      const value = rest[at + 1];
      if (value === undefined || value.startsWith("--")) fail(USAGE);
      values.push(value);
      rest.splice(at, 2);
    }
    return values;
  };
  const [name, ...more] = take("--instance");
  const approved = take("--approved");
  const commits = take("--commit").map((pair) => {
    const at = pair.lastIndexOf("=");
    const unit = pair.slice(0, at);
    const commit = pair.slice(at + 1);
    if (at < 1 || !COMMIT.test(commit)) fail(`${USAGE}\n--commit takes <unit>=<commit>, the commit as 7 to 40 hex digits.`);
    return { unit, commit };
  });
  if (!name || more.length > 0 || approved.length > 1 || rest.length !== 1) fail(USAGE);
  // One commit for each unit: two would save one and report both (Codex, K8 round 2).
  if (new Set(commits.map((entry) => entry.unit)).size !== commits.length) fail(`${USAGE}\n--commit names a unit twice.`);
  return { root: path.resolve(rest[0]), name, approved: approved[0] ?? null, commits, json };
}

function main(argv) {
  const { root, name, approved, commits, json } = parse(argv);
  const steps = [];
  const finish = (code, message) => {
    if (json) console.log(JSON.stringify({ instance: name, steps, result: message, code }, null, 2));
    else console.log([`Repeat for ${plain(name)}:`, ...steps.map((entry) => `  - ${entry.step}: ${entry.result}`), message].join("\n"));
    process.exitCode = code;
  };

  let instance = loadInstance(root, name);
  const hosts = hostsOf(instance);
  const list = commandList(hosts.map(hostLabel));
  // Every host saved this list's hash; only an instance with no host to save it on takes it from the caller.
  const saved = hosts.length > 0 ? hosts.every((unit) => unit.approved_commands === list.hash) : approved === list.hash;
  if (!saved) {
    return finish(1, "Stopped: the command list is not the one approved, or it changed with a new version of the skill. Run the skill with the person: they read the new list and approve it (scripts/probe.mjs --dry-run).");
  }

  if (commits.length > 0) {
    const units = instance.units.map((unit) => {
      const given = commits.find((entry) => entry.unit === unit.name);
      return given ? { name: unit.name, kind: unit.kind, commit: given.commit } : { name: unit.name, kind: unit.kind };
    });
    const unknown = commits.filter((entry) => !instance.units.some((unit) => unit.name === entry.unit && unit.kind === "application"));
    if (unknown.length > 0) return finish(1, `Stopped: --commit names no application unit of this instance: ${unknown.map((entry) => plain(entry.unit)).join(", ")}.`);
    // Through answers.mjs, which checks the draft as it checks the person's own (design §5.5).
    // A name of its own, so it never replaces a draft the person keeps there (Codex, K8 round 3).
    const draft = `.repeat-${recordName(instance)}-${randomBytes(8).toString("hex")}.draft.json`;
    writeInside(root, [draft], JSON.stringify({ instance: { name: instance.name, units } }));
    const result = step("answers.mjs", ["save", root, "--from", path.join(root, FOLDER, draft)]);
    rmSync(path.join(root, FOLDER, draft), { force: true });
    if (result.status !== 0) return finish(1, `Stopped: the commit was not saved.\n${result.output}`);
    steps.push({ step: "commit", result: commits.map((entry) => `${plain(entry.unit)} at ${entry.commit}`).join(", ") });
    instance = loadInstance(root, name);
  }

  const hash = ["--approved", list.hash];
  const at = ["--instance", name];
  const probe = step("probe.mjs", [root, ...at, ...hash]);
  if (probe.status === 2) return finish(1, `Stopped at the probe.\n${probe.output}`);
  steps.push({ step: "probe", result: probe.status === 0 ? "every part supported" : "a part not supported, or checked when collecting" });

  const collect = step("collect.mjs", [root, ...at, ...hash]);
  if (collect.status === 2) return finish(1, `Stopped at the collection.\n${collect.output}`);
  steps.push({ step: "collect", result: collect.status === 0 ? "every part collected" : "a part not collected: the file says why" });

  const build = step("build.mjs", [root, ...at]);
  if (build.status !== 0) return finish(1, `Stopped at the build: no file was written.\n${build.output}`);
  steps.push({ step: "build", result: "the file was written" });

  const file = path.join(root, FOLDER, "out", `${recordName(instance)}.cdx.json`);
  const check = step("check.mjs", [file]);
  if (check.status !== 0) return finish(1, `Stopped: the check refuses the file.\n${check.output}`);
  steps.push({ step: "check", result: "accepted" });

  const privacy = step("privacy.mjs", [file]);
  if (privacy.status !== 0) return finish(1, `Stopped: the privacy check found something. Nothing was sent. Run the skill with the person, so they look at each place.\n${privacy.output}`);
  steps.push({ step: "privacy", result: "nothing found" });

  // A part not collected is in the file as not collected; the run says so in its exit code too (Codex, K8 round 1).
  const partial = collect.status !== 0;
  const note = partial ? "\nA part was not collected: see the collect step; run the skill with the person to fix it." : "";
  if (instance.stop_before_upload !== false) return finish(partial ? 1 : 0, `Kept, not uploaded: the saved answers ask before each upload (stop_before_upload). The file: ${path.relative(root, file)}${note}`);
  const upload = step("upload.mjs", [root, ...at]);
  steps.push({ step: "upload", result: upload.status === 0 ? "accepted" : "not sent, or refused" });
  return finish(upload.status === 0 && !partial ? 0 : 1, `${upload.output}${note}`);
}

main(process.argv.slice(2));
