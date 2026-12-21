#!/usr/bin/env node
/**
 * The order of collection (skill design decision 32, amendment 2026-12-20
 * §2): what runs, then a release artifact, then the source. This script
 * says which step comes next for a checkout, and why. It collects nothing.
 *
 *   node scripts/steps.mjs <repository> [--target <name>] [--nothing-runs] [--json]
 *
 * With `--target`, whether anything of the stack runs is the answer of that
 * deployment target's last probe (at most an hour old). `--nothing-runs` is
 * the person's word that the stack is not deployed anywhere yet, when no
 * deployment target was probed. With neither, step 1 comes first: ask where
 * the stack runs.
 *
 * It reads the checkout with git: its commit, whether its working tree is
 * clean, and the tag `HEAD` is exactly at. A release artifact is offered
 * only for a clean checkout at a tag. It writes nothing. When the
 * repository's own git configuration names a filter program, `git status`
 * would run it: the skill does not, and says the state could not be read.
 *
 * Exit: 0 said, 2 a usage error or no saved answers for `--target`.
 */

import { lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import { FOLDER, partsKey } from "./files.mjs";
import { releaseRecord } from "./release-artifact.mjs";
import { checkoutState, currentProbe, fail, instanceNames, loadInstance, onlyArgument, plain, recordName, redacted, run } from "./session.mjs";
import { STEP_WORDS, collectionOrder, proposeName, stepOf } from "./stack.mjs";
import { toolingFolder } from "./clues.mjs";
import { targetArgs } from "./cli.mjs";

/** The most source units one draft proposes: a repository with more is a monorepo the person chooses from. */
const SOURCE_UNITS_MAX = 20;

/**
 * The application folders of the source at a commit: each folder that holds
 * a lockfile route A reads (`pnpm-lock.yaml`, `package-lock.json`), by
 * `git ls-tree`, which reads the commit and not the working tree. A copy
 * inside `node_modules` is a package's own, not the application's.
 * `workspace`: the lockfile holds several apps (a `pnpm-workspace.yaml`
 * beside it, or `workspaces` in its `package.json`), so a unit for its
 * folder would read the root package alone (Codex, RK2 round 3): which
 * folders are the applications is the person's to say.
 *
 * @returns {{ folder: string, lockfile: string | null, workspace: boolean, doubt: string | null }[] | null} null: the commit could not be listed; `lockfile` null: both kinds are in the folder
 */
function sourceFolders(root, commit) {
  const listed = run("git", ["-C", root, "--no-optional-locks", "ls-tree", "-r", "-z", "--name-only", commit]);
  if (listed.status !== 0) return null;
  const found = new Map();
  const files = new Set(listed.stdout.split("\0"));
  const workspace = (folder) => {
    const inside = (name) => (folder === "." ? name : `${folder}/${name}`);
    if (files.has(inside("pnpm-workspace.yaml"))) return true;
    const shown = run("git", ["-C", root, "--no-optional-locks", "show", `${commit}:${inside("package.json")}`]);
    try {
      return shown.status === 0 && JSON.parse(shown.stdout).workspaces !== undefined;
    } catch {
      return false;
    }
  };
  for (const file of files) {
    const name = file.slice(file.lastIndexOf("/") + 1);
    if ((name !== "pnpm-lock.yaml" && name !== "package-lock.json") || /(?:^|\/)node_modules\//.test(file)) continue;
    const folder = file.includes("/") ? file.slice(0, file.lastIndexOf("/")) : ".";
    // A folder the saved answers take: plain characters only (stack.mjs `folder`). Both kinds in one folder: the person says which.
    if (folder !== "." && !/^[\w.@+-]+(?:\/[\w.@+-]+)*$/.test(folder)) continue;
    found.set(folder, found.has(folder) ? null : file);
  }
  // `doubt`: the folder names tests or build tooling, as detect.mjs says of such a lockfile: never proposed, always said (Codex, RK2 round 4).
  return [...found].sort(([a], [b]) => a.localeCompare(b)).map(([folder, lockfile]) => ({ folder, lockfile, workspace: workspace(folder), doubt: toolingFolder(folder) ?? null }));
}

/** The source units of a draft: one for each application folder, named by the folder, each name once. */
function sourceUnits(repository, folders, commit) {
  const names = new Set();
  return folders.slice(0, SOURCE_UNITS_MAX).map(({ folder, lockfile }) => {
    const base = folder === "." ? repository : folder.slice(folder.lastIndexOf("/") + 1);
    let name = base;
    for (let n = 2; names.has(name); n += 1) name = `${base}-${n}`;
    names.add(name);
    return { name, kind: "application", where: { source: true }, folder, commit, ...(lockfile ? { lockfile } : {}) };
  });
}

const USAGE = "Usage: node scripts/steps.mjs <repository> [--target <name>] [--nothing-runs] [--json]";

function main(argv) {
  const json = argv.includes("--json");
  const nothingRuns = argv.includes("--nothing-runs");
  const rest = argv.filter((arg) => arg !== "--json" && arg !== "--nothing-runs");
  const at = rest.indexOf("--instance");
  const name = at === -1 ? null : rest[at + 1];
  if (at !== -1 && (!name || name.startsWith("--"))) fail(USAGE);
  if (at !== -1) rest.splice(at, 2);
  const root = path.resolve(onlyArgument(rest, USAGE));
  try {
    if (!lstatSync(root).isDirectory()) fail(`${plain(redacted(rest[0]))} is not a folder.`);
  } catch {
    fail(`Cannot read ${plain(redacted(rest[0]))}.`);
  }

  const checkout = checkoutState(root);
  let runs = nothingRuns ? false : null;
  let runsWhy = nothingRuns ? "the person said nothing of the stack runs" : "not known: no deployment target was probed";
  let has = [];
  let noFile = false;
  let unnamedHere = 0;
  let probeCurrent = false;
  if (name) {
    const instance = loadInstance(root, name);
    // A release unit gives the program only with a file that was taken and passed its checks: one with none is step 2 tried, not had.
    const read = (unit) => stepOf(unit) !== 2 || (typeof unit.where.release.file === "string" && releaseRecord(root, unit.where.release.tag, unit.where.release.file) !== null && !releaseRecord(root, unit.where.release.tag, unit.where.release.file).problem);
    has = [...new Set(instance.units.filter(read).map(stepOf))];
    noFile = instance.units.some((unit) => !read(unit));
    const { plan, problem } = currentProbe(root, instance);
    if (problem) {
      // With no current probe, the person's word does not stand in for it: what runs is not known (Antigravity, RK2).
      runs = null;
      runsWhy = `not known: ${problem}`;
    }
    else {
      probeCurrent = true;
      unnamedHere = plan.runs === null ? (plan.unnamed ?? []).length : 0;
      // What the probe could not say, the person can: `--nothing-runs` is their word. It never overrules a part that does run.
      runs = plan.runs === null && nothingRuns ? false : plan.runs;
      runsWhy = runs === true ? "the last probe found parts of the stack that run" : plan.runs === false ? "the last probe found nothing of the stack running" : runs === false ? "the person said nothing of the stack runs"
        : unnamedHere > 0 ? `not known: ${unnamedHere === 1 ? "a container runs" : "containers run"} on this machine that the answers do not name. When one is of the stack, add it and probe again; when none is, run this again with --nothing-runs` : "not known: a host's containers could not be listed";
    }
  }
  // The programs the last build of this deployment target found with no version (build.mjs): a release artifact gives it.
  let versionless = [];
  // Only on a current probe: a build of other answers, or of an older probe, says nothing now (Antigravity, RK4).
  if (name && probeCurrent) {
    try {
      const built = JSON.parse(readFileSync(path.join(root, FOLDER, "out", `${recordName(loadInstance(root, name))}.build.json`), "utf8"));
      // Only the build of the collection that is there now: after a new collection, an old build says nothing (Codex, RK4 round 1).
      const collection = JSON.parse(readFileSync(path.join(root, FOLDER, "parts", recordName(loadInstance(root, name)), "collection.json"), "utf8"));
      if (typeof collection.id === "string" && built.collection === collection.id && collection.parts === partsKey(loadInstance(root, name)) && Array.isArray(built.version_unknown)) versionless = built.version_unknown.filter((entry) => typeof entry === "string");
    } catch {
      versionless = [];
    }
  }
  const order = collectionOrder({ runs, versionless, checkout, has, noFile });
  const commit = checkout.git ? checkout.commit.slice(0, 12) : null;
  const repository = path.basename(root);
  const folders = order.next === 3 ? sourceFolders(root, checkout.commit) : null;
  const doubted = (folders ?? []).filter((entry) => entry.doubt).map(({ folder, doubt }) => ({ folder, under: doubt }));
  const sure = (folders ?? []).filter((entry) => !entry.doubt);
  const single = sure.filter((entry) => !entry.workspace);
  const workspaces = sure.filter((entry) => entry.workspace).map(({ folder, lockfile }) => ({ folder, lockfile }));
  const source = order.next !== 3 ? null : { name: proposeName({ repository, what: "source", taken: instanceNames(root).filter(Boolean) }), environment: "other", commit: checkout.commit,
    units: sourceUnits(repository, single, checkout.commit), workspaces, left_out: doubted, ...(single.length > SOURCE_UNITS_MAX ? { more_folders: single.length - SOURCE_UNITS_MAX } : {}) };
  const both = single.filter((entry) => entry.lockfile === null).map((entry) => entry.folder);
  const out = redacted({
    checkout: checkout.git ? { commit: checkout.commit, clean: checkout.clean, tag: checkout.tag } : null,
    runs, runs_why: runsWhy, version_unknown: versionless, next: order.next, wanted: order.wanted,
    release: { offered: order.offered, why_not: order.why_not },
    source,
  });
  if (json) {
    console.log(JSON.stringify(out, null, 2));
    return;
  }
  // As the JSON: a value the privacy check flags is not printed (Antigravity, RK2).
  const show = (value) => plain(redacted(value));
  const lines = ["The order of collection: what runs, then a release artifact, then the source."];
  lines.push(`  Checkout: ${checkout.git ? `commit ${commit}, ${checkout.tag ? `at tag ${show(checkout.tag)}` : "at no tag"}, ${checkout.clean === true ? "clean" : checkout.clean === false ? "with changes not committed" : "its state could not be read"}` : "not a git checkout with a commit"}.`);
  lines.push(`  1. ${STEP_WORDS[1]}: ${show(runsWhy)}.${versionless.length > 0 ? ` With no version: ${versionless.map((program) => plain(redacted(program))).join(", ")}.` : ""}`);
  lines.push(`  2. ${STEP_WORDS[2]}: ${noFile ? "tried: a release unit is saved with no file that can be read" : order.offered ? "can be offered: the checkout is clean and exactly at a tag" : `not offered: ${order.why_not}`}.`);
  lines.push(`  3. ${STEP_WORDS[3]}: the lockfiles at ${commit ? `commit ${commit}` : "a commit"}, only when neither of the first two gives the program.`);
  lines.push("");
  if (order.next === 1) lines.push("Next: step 1. Ask where the stack runs (F1), save the deployment target and probe it. When the person says it runs nowhere yet, run this again with --nothing-runs.");
  else if (order.next === 2) lines.push(`Next: step 2, because ${order.wanted}.`, `  Run: node scripts/release-artifact.mjs <repository> --status${name ? `, and give --target ${plain(name)} when you take the file, so the release joins this deployment target as its own unit` : ""}. It gives the release page's address and says what to ask the person.`);
  else if (order.next === 3) {
    lines.push(`Next: step 3, because ${order.wanted} and ${noFile ? "the release unit has no file that can be read" : "a release artifact is not offered"}.`);
    for (const entry of workspaces) {
      lines.push(`  ${entry.folder === "." ? "The repository's root" : show(entry.folder)} is a workspace: its lockfile holds several apps. Ask the person which folders in it are the applications of the stack, and save one unit for each:`,
        `  ${JSON.stringify(redacted({ name: "<the app's name>", kind: "application", where: { source: true }, folder: "<the app's folder>", commit: source.commit, lockfile: entry.lockfile ?? "<its pnpm-lock.yaml or package-lock.json>" }))}`);
    }
    if (doubted.length > 0) lines.push(`  Left out of the draft, because the folder names tests or build tooling: ${doubted.map((entry) => show(entry.folder)).join(", ")}. Add a unit for one only when the person says it is an application of the stack.`);
    if (source.units.length === 0 && workspaces.length > 0) lines.push(`  Save them as a deployment target named ${show(source.name)}, environment ${source.environment}. Then probe, collect and build it as any deployment target. The summary says in one line that the program itself is not listed.`);
    else if (source.units.length === 0) {
      lines.push(folders === null ? "  The commit's files could not be listed, so the source was not read." : `  The source step reads the lockfiles of npm and pnpm (package-lock.json, pnpm-lock.yaml), and this commit has none${doubted.length > 0 ? " that is an application's" : ""}: the source gives nothing the skill can collect today.`,
        "  Tell the person. A release artifact can still give the program: commit or remove the changes, check out the release's tag, and run this again.");
    } else {
      lines.push(`  Save this draft (scripts/answers.mjs save): the source as a deployment target of its own, one application unit for each folder with a lockfile at commit ${commit}. The person may change the names.`,
        JSON.stringify({ instance: { name: out.source.name, environment: out.source.environment, units: out.source.units } }, null, 2));
      if (both.length > 0) lines.push(`  Both lockfiles are in ${both.map(show).join(", ")}: ask which one built the app, and save it as that unit's lockfile.`);
      if (source.more_folders) lines.push(`  ${source.more_folders} more folders have a lockfile: ask the person which of them are applications of this stack.`);
      lines.push("  Then probe, collect and build it as any deployment target. The summary says in one line that the program itself is not listed.");
    }
  } else if (order.wanted && runs !== false && !has.includes(2) && noFile) lines.push(`Nothing more to collect now. ${order.wanted[0].toUpperCase()}${order.wanted.slice(1)}, and the release unit saved for it has no file that can be read. When the person has the release file, take it: node scripts/release-artifact.mjs <repository> --status.`);
  else if (order.wanted && runs !== false && !has.includes(2)) lines.push(`Nothing more to collect now. ${order.wanted[0].toUpperCase()}${order.wanted.slice(1)}, and a release artifact would give it, but it is not offered: ${order.why_not}. Tell the person: at a clean checkout of the release's tag, run this again.`);
  else if (order.wanted && !checkout.git) lines.push(`Nothing can be collected from this folder, although ${order.wanted}: it is not a git checkout with a commit, and both a release artifact and the source are read at one. Run the skill in a checkout of the stack.`);
  else lines.push(order.wanted ? `Nothing more to collect: a unit of this deployment target already comes from ${has.includes(2) ? STEP_WORDS[2] : STEP_WORDS[3]}.` : "Nothing more to collect: what runs gives the stack.");
  console.log(lines.join("\n"));
}

main(targetArgs(process.argv.slice(2), USAGE));
