#!/usr/bin/env node
/**
 * The repeat after a deploy, or on a schedule (skill design §5.13, slice
 * K8): probe, collect, build, check, the privacy check and the upload, from
 * the saved answers, with no question asked.
 *
 *   node scripts/repeat.mjs <repository> --target <name> [--approved <hash>] [--commit <unit>=<commit>]… [--json]
 *   node scripts/repeat.mjs <repository> --all [--approved <hash>] [--json]
 *
 * - `--all` repeats every saved app instance, one after the other (K13).
 *   One that stops does not stop the rest; each has its own result. It takes
 *   no `--commit`: a commit belongs to one instance's deploy.
 * - Two repeats of one instance never run at once: the second stops and
 *   says so. Repeats of different instances may run together; their files
 *   are apart, and stack.json is saved under a lock.
 * - The command list must be the one the person approved: the hash a host
 *   or a container on ECS saved as `approved_commands`. `--approved` counts only for an
 *   instance with no host, which has nowhere to save it; it never stands in
 *   for a host's own approval (Codex, K8 round 1). A new version of the
 *   skill with another list stops here, so the person reads the new list
 *   before anything runs (design §5.8 item 4).
 * - `--commit` saves the commit an application unit's platform serves now,
 *   as the person would answer question 6; a deploy script knows it.
 * - It uploads only when the person saved `stop_before_upload: false`
 *   (question 10). Otherwise the file is built and kept.
 * - It writes the standard copy (`export.mjs`) after the check when the
 *   person saved `standard_export: true` (question 11), before the privacy
 *   check and the upload, so neither stop loses it. A failed export never
 *   stops the run; the exit code says so. It never runs Grype (export
 *   design decision 16).
 * - It never passes `--privacy-reviewed`, `--allow-missing` or
 *   `--without-lockfile`: each of those is the person's word, given in a run
 *   they watch. A file that needs one is kept, and the run says which.
 *
 * Exit: 0 every part collected, the file built, the standard copy written
 * and uploaded when the saved answers say so; 1 stopped, with the step and
 * its reason, a part not collected (the rest still runs, and the file says
 * why), or the standard copy not written; 2 a usage error.
 */

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { fail, onlyArgument, instanceHash, instanceList, instanceNames, listSaved, loadInstance, plain, recordName } from "./session.mjs";
import { FOLDER, takeLock, writeInside } from "./files.mjs";
import { clearExport } from "./export.mjs";
import { targetArgs } from "./cli.mjs";

const USAGE = "Usage: node scripts/repeat.mjs <repository> --target <name> [--approved <hash>] [--commit <unit>=<commit>]... [--json]\n       node scripts/repeat.mjs <repository> --all [--approved <hash>] [--json]";
const HERE = path.dirname(fileURLToPath(import.meta.url));
const COMMIT = /^[0-9a-f]{7,40}$/;

/** One script of the skill, its exit code and what it printed. */
function step(script, args, timeout = 30 * 60 * 1000) {
  const result = spawnSync(process.execPath, [path.join(HERE, script), ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout });
  return { status: result.status ?? 2, stdout: result.stdout ?? "", output: `${result.stdout ?? ""}${result.stderr ?? ""}`.trim() };
}

function parse(argv) {
  const json = argv.includes("--json");
  const all = argv.includes("--all");
  const rest = argv.filter((arg) => arg !== "--json" && arg !== "--all");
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
  if (all ? name || commits.length > 0 : !name || more.length > 0) fail(USAGE);
  if (approved.length > 1) fail(USAGE);
  const repository = onlyArgument(rest, USAGE);
  // One commit for each unit: two would save one and report both (Codex, K8 round 2).
  if (new Set(commits.map((entry) => entry.unit)).size !== commits.length) fail(`${USAGE}\n--commit names a unit twice.`);
  return { root: path.resolve(repository), name, all, approved: approved[0] ?? null, commits, json };
}

/** Every saved instance, each in a run of its own: what one does cannot change how the next one runs. */
function repeatAll(root, approved, json) {
  const names = instanceNames(root);
  if (names.length === 0) fail(`No saved deployment target in ${FOLDER}/stack.json: run the skill with the person first.`);
  // "All" must be all: an entry with no name would be left out and the run still say done (Codex, K13 round 3).
  if (names.includes(null)) fail(`A deployment target in ${FOLDER}/stack.json has no name: run scripts/answers.mjs show, and fix it with the person. Nothing was run.`);
  const runs = names.map((name) => {
    const args = [root, "--instance", name, ...(approved ? ["--approved", approved] : []), ...(json ? ["--json"] : [])];
    // An instance's run is six steps of 30 minutes at most: its limit is above their sum.
    const result = step("repeat.mjs", args, 4 * 60 * 60 * 1000);
    let parsed = null;
    if (json) {
      try {
        parsed = JSON.parse(result.output);
      } catch {
        parsed = null;
      }
    }
    return { name, status: result.status, output: result.output, parsed };
  });
  const failed = runs.filter((entry) => entry.status !== 0);
  if (json) console.log(JSON.stringify({ instances: runs.map((entry) => entry.parsed ?? { instance: entry.name, result: entry.output, code: entry.status }), code: failed.length > 0 ? 1 : 0 }, null, 2));
  else console.log([...runs.map((entry) => entry.output), `${runs.length - failed.length} of ${runs.length} deployment target(s) done.${failed.length > 0 ? ` Not done: ${failed.map((entry) => plain(entry.name)).join(", ")}.` : ""}`].join("\n\n"));
  process.exitCode = failed.length > 0 ? 1 : 0;
}

function main(argv) {
  const { root, name, all, approved, commits, json } = parse(argv);
  if (all) return repeatAll(root, approved, json);
  const steps = [];
  const finish = (code, message) => {
    if (json) console.log(JSON.stringify({ instance: name, steps, result: message, code }, null, 2));
    else console.log([`Repeat for ${plain(name)}:`, ...steps.map((entry) => `  - ${entry.step}: ${entry.result}`), message].join("\n"));
    process.exitCode = code;
  };

  let instance = loadInstance(root, name);
  // One repeat of an instance at a time: a second would write the same probe, parts and file (K13).
  let release;
  try {
    release = takeLock(root, `.repeat-${recordName(instance)}`, { waitMs: 2_000 });
  } catch (error) {
    return finish(1, `Stopped: ${plain(error instanceof Error ? error.message : error)}`);
  }
  // A pid the system gave again to another program keeps the lock: the person removes it (Codex, K13 round 5).
  if (!release) return finish(1, `Stopped: another repeat of this deployment target is running. Nothing was changed. If none runs, remove ${FOLDER}/.repeat-${recordName(instance)}.*.lock and repeat again.`);
  const list = instanceList(instance);
  // A host or container on ECS saved this list's hash; only an instance with none to save it on takes it from the caller.
  const reached = instance.units.some((unit) => (unit.kind === "host" && unit.where) || (unit.kind === "container" && unit.where?.aws_ecs));
  const saved = reached ? listSaved(instance, list) : approved === list.hash;
  if (!saved) {
    return finish(1, "Stopped: the command list is not the one approved, or it changed with a new version of the skill. Run the skill with the person: they read the new list and approve it (scripts/probe.mjs --dry-run).");
  }

  // The last standard copy goes before anything runs: a run that stops before its own export must not leave one that passes for this build's.
  if (instance.standard_export === true) clearExport(root, recordName(instance));

  if (commits.length > 0) {
    const units = instance.units.map((unit) => {
      const given = commits.find((entry) => entry.unit === unit.name);
      return given ? { name: unit.name, kind: unit.kind, commit: given.commit } : { name: unit.name, kind: unit.kind };
    });
    const unknown = commits.filter((entry) => !instance.units.some((unit) => unit.name === entry.unit && unit.kind === "application"));
    if (unknown.length > 0) return finish(1, `Stopped: --commit names no application unit of this deployment target: ${unknown.map((entry) => plain(entry.unit)).join(", ")}.`);
    // Through answers.mjs, which checks the draft as it checks the person's own (design §5.5).
    // A name of its own, so it never replaces a draft the person keeps there (Codex, K8 round 3).
    const draft = `.repeat-${recordName(instance)}-${randomBytes(8).toString("hex")}.draft.json`;
    writeInside(root, [draft], JSON.stringify({ instance: { name: instance.name, units } }));
    const result = step("answers.mjs", ["save", root, "--from", path.join(root, FOLDER, draft), "--expect", instanceHash(instance)]);
    rmSync(path.join(root, FOLDER, draft), { force: true });
    if (result.status !== 0) return finish(1, `Stopped: the commit was not saved.\n${result.output}`);
    steps.push({ step: "commit", result: commits.map((entry) => `${plain(entry.unit)} at ${entry.commit}`).join(", ") });
    instance = loadInstance(root, name);
  }

  const hash = ["--approved", list.hash];
  const at = ["--instance", name];
  const probe = step("probe.mjs", [root, ...at, ...hash]);
  if (probe.status === 2) return finish(1, `Stopped at the probe.\n${probe.output}`);
  steps.push({ step: "probe", result: probe.status === 0 ? "every part supported" : "a part not supported, or a running unit not settled" });

  // collect.mjs refuses a target whose running units are not settled (TA1 rules 5 and 7); a repeat never passes --not-covered.
  // It takes the person's saved declines (a unit's not_covered; owner, 2026-12-12), and the run says each, and each stale one.
  const collect = step("collect.mjs", [root, ...at, ...hash, "--json"]);
  if (collect.status === 2) return finish(1, `Stopped at the collection: nothing was collected, built or sent.\n${collect.output}`);
  steps.push({ step: "collect", result: collect.status === 0 ? "every part collected" : "a part not collected: the file says why" });
  let collected = null;
  try {
    collected = JSON.parse(collect.stdout);
  } catch {
    collected = null;
  }
  if (!collected) return finish(1, `Stopped at the collection: its result could not be read.\n${collect.output}`);
  for (const line of Array.isArray(collected.not_covered) ? collected.not_covered : []) steps.push({ step: "not covered, the person's word", result: plain(line) });
  for (const line of Array.isArray(collected.stale_not_covered) ? collected.stale_not_covered : []) steps.push({ step: "stale, ignored", result: plain(line) });

  const build = step("build.mjs", [root, ...at]);
  if (build.status !== 0) return finish(1, `Stopped at the build: no file was written.\n${build.output}`);
  steps.push({ step: "build", result: "the file was written" });

  const file = path.join(root, FOLDER, "out", `${recordName(instance)}.cdx.json`);
  const check = step("check.mjs", [file]);
  if (check.status !== 0) return finish(1, `Stopped: the check refuses the file.\n${check.output}`);
  steps.push({ step: "check", result: "accepted" });

  let exportFailed = false;
  if (instance.standard_export === true) {
    const exported = step("export.mjs", [root, ...at]);
    exportFailed = exported.status !== 0;
    steps.push({ step: "export", result: exportFailed ? `not written. ${exported.output.split("\n")[0]}` : "the standard copy was written" });
  }

  const privacy = step("privacy.mjs", [file]);
  if (privacy.status !== 0) return finish(1, `Stopped: the privacy check found something. Nothing was sent. Run the skill with the person, so they look at each place.\n${privacy.output}`);
  steps.push({ step: "privacy", result: "nothing found" });

  // A part not collected is in the file as not collected; the run says so in its exit code too (Codex, K8 round 1).
  const partial = collect.status !== 0;
  const note = `${partial ? "\nA part was not collected: see the collect step; run the skill with the person to fix it." : ""}${exportFailed ? "\nThe standard copy was not written: see the export step; run scripts/export.mjs with the person." : ""}`;
  const failed = partial || exportFailed;
  if (instance.stop_before_upload !== false) return finish(failed ? 1 : 0, `Kept, not uploaded: the saved answers ask before each upload (stop_before_upload). The file: ${path.relative(root, file)}${note}`);
  const upload = step("upload.mjs", [root, ...at]);
  steps.push({ step: "upload", result: upload.status === 0 ? "accepted" : "not sent, or refused" });
  return finish(upload.status === 0 && !failed ? 0 : 1, `${upload.output}${note}`);
}

main(targetArgs(process.argv.slice(2), USAGE));
