#!/usr/bin/env node
/**
 * The saved answers (skill design §5.4, §5.5):
 * `<repository>/.deployed-stack-sbom/stack.json`, one entry for each app
 * instance, so that a later run asks nothing.
 *
 *   node scripts/answers.mjs show <repository> [--json]
 *   node scripts/answers.mjs save <repository> --from <draft.json> [--expect <hash>] [--json]
 *   node scripts/answers.mjs link <repository> --target <name> --unit <unit> --detected <key> [--json]
 *   node scripts/answers.mjs not-mine <repository> --detected <key> [--json]
 *
 * `save` reads a draft of one target's answers, checks every value
 * against the fixed lists below, and writes it into stack.json. It keeps the
 * `bom-ref` of the instance and of each unit from the last save, so the next
 * file has the same identities and the upload's diff stays true (design §6,
 * §11 item 4). It writes nothing else, and nothing outside
 * `.deployed-stack-sbom/`.
 *
 * `link` saves that one unit of a saved target came from a unit
 * `detect.mjs` found, once the person says so: the next `detect` says it as
 * linked, with no guess. `not-mine` saves that a detected unit is not the
 * person's, so it is not offered again (amendment 2026-12-04, §10.2). Both
 * save the detected unit's key only, never a path.
 *
 * `--expect` is for a script that read the instance and saves later: the
 * save is refused when the saved instance is no longer the one it read
 * (session.mjs instanceHash), so it never writes over a newer answer.
 *
 * No secret, no address (design §5.5): a value the privacy check flags is
 * refused, and an ssh alias must be a name from the person's ~/.ssh/config.
 * A host may be named `[user@]host` instead (owner, 2026-11-29).
 * The person may commit the file.
 *
 * Exit: 0 shown or saved; 1 no answers saved, saved answers that are not
 * valid, or the draft or the key refused; 2 a usage or read error.
 */

import { existsSync, lstatSync, readFileSync } from "node:fs";
import { takeLock, writeInside } from "./files.mjs";
import path from "node:path";
import { AWS_ECS_KEYS } from "./aws-ecs.mjs";
import { fail, plain, redacted, targetArgs } from "./cli.mjs";
import { UNIT_QUESTIONS, UNIT_REFINEMENTS } from "./questions.mjs";
import { currentProbe, instanceHash } from "./session.mjs";
import { unsettledOf } from "./capability.mjs";
import { DETECTED_KEY, TARGET_TYPES, UNIT_KIND_OF, fileProblems, isObject, refProblems, savedProblems, stripRefs, targetKeys, targetOf, targetProblems, validate } from "./stack.mjs";

const USAGE = [
  "Usage: node scripts/answers.mjs show <repository> [--json]",
  "       node scripts/answers.mjs save <repository> --from <draft.json> [--expect <hash>] [--json]",
  "       node scripts/answers.mjs link <repository> --target <name> --unit <unit> --detected <key> [--json]",
  "       node scripts/answers.mjs not-mine <repository> --detected <key> [--json]",
].join("\n");
const VERSION = 1;
const FOLDER = ".deployed-stack-sbom";
const FILE = "stack.json";

/** `Shop.example.com` → `shop.example.com`; `my app` → `my-app`. A readable, stable part of a `bom-ref`. */
const slug = (name) => name.toLowerCase().replace(/[^a-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "") || "unnamed";

/** The questions still open for an instance, in the order the skill asks them (references/questions.md). */
function openQuestions(instance) {
  const open = [];
  if (!instance.environment_asked && !instance.environment) open.push("environment (optional)");
  if (!instance.data_kinds_asked && !instance.data_kinds) open.push("data kinds (optional)");
  const named = Array.isArray(instance.data_kinds) && instance.data_kinds.some((entry) => entry?.kind !== "none");
  if (named && typeof instance.data_kinds_in_file !== "boolean") open.push("data kinds: may the file name them");
  for (const unit of instance.units) {
    // An application on a host is read from its folder there (TA3); the repository's folder and a commit only compare.
    // Saved before TA3, with both, it is still read from the repository at that commit.
    const onHost = unit.kind === "application" && typeof unit.where?.host === "string";
    const fromRepository = typeof unit.folder === "string" && typeof unit.commit === "string";
    // A release file (route K) is its own answer: its tag and its file's name.
    const questions = unit.where?.release ? [] : onHost ? (unit.host_folder || fromRepository ? [] : ["host_folder"]) : UNIT_QUESTIONS[unit.kind] ?? [];
    for (const question of questions) {
      if (unit[question] === undefined || unit[question] === null) open.push(`${unit.name}: ${question.replaceAll("_", " ")}`);
    }
    // Decision 35: asked of a host that is this machine, before its own packages are collected. Saved before the question: open, and collected as before.
    if (unit.kind === "host" && unit.where?.here === true && typeof unit.server !== "boolean") open.push(`${unit.name}: server (is this machine the server the stack runs on? On a Mac, save false without asking)`);
  }
  if (!instance.asset) open.push("asset: new, or an update of which one");
  return open;
}

/** What could still refine an instance, counted, never listed unit by unit: "exposure of 3 parts". */
function refinements(instance) {
  const counts = new Map();
  for (const unit of instance.units) {
    for (const question of UNIT_REFINEMENTS[unit.kind] ?? []) {
      if (unit[question] === undefined || unit[question] === null) counts.set(question, (counts.get(question) ?? 0) + 1);
    }
  }
  return [...counts].map(([question, count]) => `${question.replace("_", " ")} of ${count} part${count === 1 ? "" : "s"}`);
}

function readStack(file) {
  if (!existsSync(file)) return null;
  let stack;
  try {
    stack = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    fail(`${plain(redacted(file))} is not JSON. Fix it or move it away; it was not changed.`);
  }
  if (!isObject(stack) || stack.version !== VERSION || !Array.isArray(stack.instances)) fail(`${plain(redacted(file))} is not a saved-answers file of version ${VERSION}; it was not changed.`);
  const problems = fileProblems(stack);
  if (problems.length > 0) fail(`${plain(redacted(file))} is not valid: ${redacted(problems).map(plain).join("; ")}. Fix it by hand; it was not changed.`);
  return stack;
}

/** The instance fields a draft may leave out to keep the saved answer; a unit's, by unit name. An explicit null clears one. */
const INSTANCE_FIELDS = ["address", "environment", "environment_asked", "application_label", "data_kinds", "data_kinds_asked", "data_kinds_in_file", "asset", "stop_before_upload", "standard_export"];
const UNIT_FIELDS = ["where", "exposure", "image_source", "approved_commands", "compose_project", "compose_service", "folder", "host_folder", "dockerfile", "commit", "lockfile", "dev_shipped", "detected", "not_covered", "server"];

/**
 * The draft with what it leaves out taken from the saved instance of the same
 * name, so a later draft that names only the new answers does not clear the
 * old ones (Codex, K2 round 4). The units listed are the draft's: a unit left
 * out is removed. The result is checked whole, saved answers included.
 */
function filled(draft, stack) {
  if (!isObject(draft) || !isObject(draft.instance) || !stack) return draft;
  const instance = draft.instance;
  const previous = stack.instances.find((entry) => isObject(entry) && entry.name === instance.name);
  if (!previous) return draft;
  const out = { ...instance };
  for (const field of INSTANCE_FIELDS) if (out[field] === undefined && previous[field] !== undefined) out[field] = previous[field];
  if (Array.isArray(out.units)) {
    const savedUnits = Array.isArray(previous.units) ? previous.units.filter(isObject) : [];
    out.units = out.units.map((unit) => {
      const old = isObject(unit) ? savedUnits.find((entry) => entry.name === unit.name && entry.kind === unit.kind) : null;
      if (!old) return unit;
      const next = { ...unit };
      for (const field of UNIT_FIELDS) if (next[field] === undefined && old[field] !== undefined) next[field] = old[field];
      // A decline belongs to the place it was given for: a unit moved to another host or task keeps none (Codex, saved decline round 1).
      if (unit.not_covered === undefined && canonical(next.where ?? null) !== canonical(old.where ?? null)) delete next.not_covered;
      // The server answer is of this machine: a host moved to ssh, or with no place, keeps none (Antigravity, RK2).
      if (unit.server === undefined && !(isObject(next.where) && next.where.here === true)) delete next.server;
      return next;
    });
  }
  return { ...draft, instance: out };
}

/** A value as one text whatever its keys' order, so two equal places compare equal. */
const canonical = (value) => (Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : isObject(value) ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}` : JSON.stringify(value ?? null));

/**
 * The units as a target sees them: each one's name, kind and place. A save
 * that keeps them (an approval hash, a commit, an asset id, a link) is not a
 * change of units (TA1 rule 3; review checklist, finding 12).
 */
const unitsShape = (units) => (Array.isArray(units) ? units : []).filter(isObject).map((unit) => canonical([unit.name, unit.kind, unit.where ?? null])).sort().join("\n");

/**
 * The one-target rule (TA1 rule 3, target design §7): a new draft, or one
 * that changes its units, must be on one deployment target, and on a target
 * no other saved one is on. A saved one that spans targets, saved before the
 * rule, still loads, runs and saves what keeps its units.
 */
function targetRefusals(instance, stack) {
  const instances = stack?.instances ?? [];
  const previous = instances.find((entry) => isObject(entry) && entry.name === instance.name);
  if (previous && unitsShape(previous.units) === unitsShape(instance.units)) return [];
  const problems = targetProblems(instance);
  if (problems.length > 0) return problems;
  const target = targetOf(instance);
  if (!target.type || !target.known) return [];
  const twin = instances.find((entry) => entry !== previous && isObject(entry) && Array.isArray(entry.units) && targetKeys(entry).includes(target.key));
  return twin ? [`${target.label} is already the deployment target ${twin.name}: update that one (a draft named ${twin.name}) instead of saving a second deployment target for it`] : [];
}

/**
 * Decision 35: a host that is this machine is saved, the first time, with
 * the person's answer to "is this machine the server the stack runs on?".
 * Its own packages are collected only on a yes. One saved before the
 * question keeps none, and is collected as before.
 */
function serverRefusals(instance, stack) {
  const previous = (stack?.instances ?? []).find((entry) => isObject(entry) && entry.name === instance.name);
  const before = (unit) => (Array.isArray(previous?.units) ? previous.units : []).some((old) => isObject(old) && old.name === unit.name && old.kind === "host" && old.where?.here === true);
  return instance.units.filter((unit) => unit.kind === "host" && unit.where?.here === true && typeof unit.server !== "boolean" && !before(unit))
    .map((unit) => `${unit.name} is this machine: ask "Is this machine the server this stack runs on?" and save the answer as its server, true or false. Its own packages are collected only on a yes. On a Mac, do not ask: save false`);
}

/**
 * The draft merged into the saved answers. The instance with the same name is
 * replaced; its `bom_ref` and each unit's, by unit name, are kept. A new one gets `instance:<name>` and `unit:<name>`, as our
 * own builder writes them, unique inside the file.
 */
function merge(stack, instance) {
  const instances = stack?.instances ?? [];
  const previous = instances.find((entry) => entry?.name === instance.name);
  const taken = new Set(instances.filter((entry) => entry !== previous).map((entry) => entry?.bom_ref));
  const unique = (base, used) => {
    let candidate = base;
    for (let n = 2; used.has(candidate); n += 1) candidate = `${base}-${n}`;
    used.add(candidate);
    return candidate;
  };
  // A saved ref is kept only when it is still one the script could have given: a hand-edited
  // file can hold a broken or a repeated one, and a save is how it is repaired (Codex, K2 round 3).
  const keptRef = typeof previous?.bom_ref === "string" && previous.bom_ref.startsWith("instance:") && !taken.has(previous.bom_ref) ? previous.bom_ref : null;
  const bomRef = keptRef ? (taken.add(keptRef), keptRef) : unique(`instance:${slug(instance.name)}`, taken);
  // Every unit that keeps its ref takes it first, so a new unit whose name
  // reads the same (`API!` beside `api`) cannot take it (Codex, K2 round 1).
  const savedUnits = Array.isArray(previous?.units) ? previous.units : [];
  const savedRefs = savedUnits.map((old) => old?.bom_ref);
  const sound = (ref) => typeof ref === "string" && ref.startsWith("unit:") && savedRefs.filter((other) => other === ref).length === 1;
  const kept = new Map(instance.units.map((unit) => [unit.name, savedUnits.find((old) => old?.name === unit.name)?.bom_ref]).filter(([, ref]) => sound(ref)));
  const unitRefs = new Set(kept.values());
  const units = instance.units.map((unit) => ({
    name: unit.name,
    kind: unit.kind,
    bom_ref: kept.get(unit.name) ?? unique(`unit:${slug(unit.name)}`, unitRefs),
    where: unit.where ?? null,
    exposure: unit.exposure ?? null,
    // The detected unit it came from (amendment 2026-12-04 §10.2); a host the person adds has none.
    detected: unit.detected ?? null,
    // `compose_service` only when set: a file saved before it keeps its shape, and its keys (TA1 rule 1).
    ...(unit.kind === "container" && unit.compose_service ? { compose_service: unit.compose_service } : {}),
    // The person's saved decline, only when set (owner, 2026-12-12; TA1 rule 1): collect.mjs takes it as --not-covered, and says each.
    ...(Array.isArray(unit.not_covered) && unit.not_covered.length > 0 ? { not_covered: unit.not_covered } : {}),
    ...(unit.kind === "container" ? { image_source: unit.image_source ?? null, compose_project: unit.compose_project ?? null, dockerfile: unit.dockerfile ?? null, lockfile: unit.lockfile ?? null, folder: unit.folder ?? null, dev_shipped: unit.dev_shipped ?? null } : {}),
    // A container on ECS keeps the approved list's hash, as a host does: the skill reaches it with the person's AWS profile (amendment 2026-12-04 §3.4).
    ...(unit.kind === "container" && unit.where?.aws_ecs ? { approved_commands: unit.approved_commands ?? null } : {}),
    ...(unit.kind === "host" ? { approved_commands: unit.approved_commands ?? null } : {}),
    // Only when answered, and only where it is asked (decision 35): answers saved before the question keep their keys.
    ...(unit.kind === "host" && unit.where?.here === true && typeof unit.server === "boolean" ? { server: unit.server } : {}),
    ...(unit.kind === "application" ? { folder: unit.folder ?? null, commit: unit.commit ?? null, lockfile: unit.lockfile ?? null, dev_shipped: unit.dev_shipped ?? null } : {}),
    // Only when set, as `compose_service`: answers saved before TA3 keep their keys, so their probe and build stay current (Antigravity, TA2/TA3 round).
    ...(unit.kind === "application" && typeof unit.where?.host === "string" && unit.host_folder ? { host_folder: unit.host_folder } : {}),
  }));
  const saved = {
    name: instance.name,
    address: instance.address ?? null,
    bom_ref: bomRef,
    environment: instance.environment ?? null,
    environment_asked: instance.environment_asked ?? instance.environment !== undefined,
    // Never asked: saved only when the person offers it (target-as-asset design §5.1, decision 4); only when set, so
    // answers saved before TA2 keep their keys (Antigravity, TA2/TA3 round). One line, as AppSec Watch's reader keeps
    // it, so the saved answer and the asset say the same (Codex, TA2 round 2).
    ...(typeof instance.application_label === "string" ? { application_label: instance.application_label.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim() } : {}),
    data_kinds: instance.data_kinds ?? null,
    data_kinds_asked: instance.data_kinds_asked ?? instance.data_kinds !== undefined,
    // Null until the person answers: the file names the data kinds only on a yes (design §5.4, question 9).
    data_kinds_in_file: instance.data_kinds_in_file ?? null,
    asset: instance.asset ?? null,
    stop_before_upload: instance.stop_before_upload ?? true,
    // Question 11: true when the person chose Grype or the files (export design §2).
    standard_export: instance.standard_export ?? false,
    units,
  };
  // The file's own `not_mine` is kept: a save of one app instance never forgets what the person said is not theirs.
  // A unit the draft links leaves it: the link is the person's newer word, as with `link` (Codex, K14b round 4).
  const linkedNow = new Set(units.map((unit) => unit.detected).filter(Boolean));
  const notMine = stack?.not_mine === undefined ? {} : { not_mine: stack.not_mine.filter((key) => !linkedNow.has(key)) };
  return { version: VERSION, ...notMine, instances: [...instances.filter((entry) => entry !== previous), saved].sort((a, b) => String(a?.name).localeCompare(String(b?.name))), saved };
}

/**
 * A decline the person gives now is checked as `collect.mjs --not-covered`
 * checks it (owner, 2026-12-12): against the current probe, so it names one
 * thing the probe leaves to decline, never a container that is not there yet
 * (Codex, saved decline round 1). One saved before, on the same place, is kept
 * unchecked: `collect.mjs` says it as stale when the probe no longer leaves it.
 */
function newDeclines(root, saved, stack) {
  const previous = (stack?.instances ?? []).find((entry) => isObject(entry) && entry.name === saved.name);
  const before = (unit) => {
    const old = (Array.isArray(previous?.units) ? previous.units : []).find((entry) => isObject(entry) && entry.name === unit.name && entry.kind === unit.kind);
    return old && Array.isArray(old.not_covered) && canonical(old.where ?? null) === canonical(unit.where ?? null) ? old.not_covered : [];
  };
  const added = saved.units.flatMap((unit) => (Array.isArray(unit.not_covered) ? unit.not_covered.filter((name) => !before(unit).includes(name)) : []));
  if (added.length === 0) return [];
  const { plan, problem } = currentProbe(root, saved);
  if (problem) return [`not_covered is checked against the current probe, as --not-covered is: ${problem}`];
  const unsettled = unsettledOf(plan);
  return added.flatMap((name) => {
    const entries = unsettled.filter((entry) => entry.name === name);
    if (entries.length === 0) return [`not_covered: "${name}" names nothing the probe left to decline`];
    if (entries.length > 1) return [`not_covered: "${name}" names more than one thing the probe left: rename a unit so each has its own name, save, and probe again`];
    return entries[0].declinable ? [] : [`not_covered: "${name}" is not one to decline: ${entries[0].line}`];
  });
}

/** A container on ECS, as `show` names it: its target, profile and region. */
const ecsWhere = (ecs) => `on ECS, ${ecs.stack ? `stack ${ecs.stack}` : ecs.service ? `service ${ecs.service} of cluster ${ecs.cluster}` : `schedule ${ecs.schedule}`}${ecs.container ? `, container ${ecs.container}` : ""}, profile ${ecs.profile} in ${ecs.region}`;

/** The target a saved one is on, for `show --json`: its type and label, or each target it spans. */
function targetSummary(instance) {
  const target = targetOf(instance);
  const each = (entry) => ({ type: entry.type, label: entry.label, units: entry.units });
  return target.type ? { ...each(target), unplaced: target.unplaced } : { type: null, spans: target.spans.map(each), unplaced: target.unplaced };
}

/** The target a saved one is on, said once (TA1 rule 3): a type, or that it spans targets and still runs. */
function targetLine(instance) {
  const target = targetOf(instance);
  if (target.type) return `On one deployment target: ${TARGET_TYPES[target.type]}, ${plain(target.label)}${target.unplaced.length > 0 ? `; where ${target.unplaced.map(plain).join(", ")} run${target.unplaced.length === 1 ? "s" : ""} is not answered yet` : ""}`;
  if (target.spans.length > 1) return `Spans ${target.spans.length} deployment targets (${target.spans.map((entry) => `${TARGET_TYPES[entry.type]}, ${plain(entry.label)}: ${entry.units.map(plain).join(", ")}`).join("; ")}). Saved before a deployment target was one place; it still loads and runs. A save that changes its units must put them on one deployment target.`;
  return "Where it runs is not answered yet";
}

function describe(instance) {
  const lines = [`Deployment target: ${plain(instance.name)}${instance.address ? ` (${plain(instance.address)})` : ""}  bom-ref ${plain(instance.bom_ref)}`];
  lines.push(`  ${targetLine(instance)}`);
  lines.push(`  Environment: ${instance.environment ?? (instance.environment_asked ? "not given" : "not asked")}`);
  if (instance.application_label) lines.push(`  Application: ${plain(instance.application_label)}`);
  const kinds = instance.data_kinds?.map((entry) => (entry.where ? `${entry.kind} (${entry.where})` : entry.kind)).join(", ");
  const inFile = instance.data_kinds_in_file === true ? ", written in the file" : instance.data_kinds_in_file === false ? ", kept here only" : ", in the file or not: not asked";
  lines.push(`  Data kinds: ${kinds ?? (instance.data_kinds_asked ? "not given" : "not asked")}${kinds ? inFile : ""}`);
  lines.push(`  Asset: ${instance.asset ? (instance.asset.new ? `new, "${plain(instance.asset.label)}"` : `update ${plain(instance.asset.id)}${instance.asset.watch_url ? ` at ${plain(instance.asset.watch_url)}` : ", address not saved"}`) : "not asked"}`);
  lines.push(`  Stop before upload: ${instance.stop_before_upload ? "yes" : "no"}`);
  lines.push(`  Standard copy after each build: ${instance.standard_export === true ? "yes" : "no"}`);
  for (const unit of instance.units) {
    const where = unit.where ? (unit.where.here ? "this machine" : unit.where.ssh_alias ? `ssh ${unit.where.ssh_alias}` : unit.where.ssh_host ? `ssh ${unit.where.ssh_host}` : unit.where.host ? `on ${unit.where.host}` : unit.where.aws_ecs ? ecsWhere(unit.where.aws_ecs) : unit.where.source ? "the source of this checkout, which nothing runs"
      : unit.where.release ? `the release ${unit.where.release.tag}, ${unit.where.release.file ? `its file ${unit.where.release.file}` : "no file given"}, which nothing runs` : unit.where.platform) : "where not asked";
    const facts = [unit.kind, where, `exposure ${unit.exposure ?? "not asked"}`];
    if (unit.kind === "host" && unit.where?.here === true && typeof unit.server === "boolean") facts.push(unit.server ? "the stack's server: its own packages are collected" : "not the stack's server: its own packages are left out");
    if (unit.kind === "container") facts.push(`image ${unit.image_source === "own" ? "you build" : unit.image_source === "published" ? "you pull" : "source not asked"}`);
    if (unit.detected) facts.push(`found as ${unit.detected}`);
    if (Array.isArray(unit.not_covered)) facts.push(`saved as not covered: ${unit.not_covered.join(", ")}`);
    lines.push(`  - ${plain(unit.name)}: ${facts.map(plain).join(", ")}  (${plain(unit.bom_ref)})`);
  }
  const open = openQuestions(instance);
  lines.push(open.length > 0 ? `  Still to ask: ${open.map(plain).join("; ")}` : "  Nothing left to ask.");
  const refine = refinements(instance);
  if (refine.length > 0) lines.push(`  Not set (the fast track leaves them; the full flow asks each once for the stack, the fast track only if the person asks): ${refine.join("; ")}`);
  return lines.join("\n");
}

/**
 * A saved instance with its known fields only: a hand-edited file can add any
 * key, and a key is text the agent would read too (Codex, K2 round 4).
 */
function known(instance) {
  if (!isObject(instance)) return {};
  const pick = (value, keys) => (isObject(value) ? Object.fromEntries(keys.filter((key) => value[key] !== undefined).map((key) => [key, value[key]])) : value);
  const out = pick(instance, ["name", "bom_ref", ...INSTANCE_FIELDS, "units"]);
  if (Array.isArray(out.data_kinds)) out.data_kinds = out.data_kinds.map((entry) => pick(entry, ["kind", "where"]));
  if (isObject(out.asset)) out.asset = pick(out.asset, ["new", "label", "id", "watch_url"]);
  if (Array.isArray(out.units)) {
    out.units = out.units.map((unit) => {
      const kept = pick(unit, ["name", "kind", "bom_ref", ...UNIT_FIELDS]);
      if (isObject(kept?.where)) kept.where = pick(kept.where, ["here", "ssh_alias", "ssh_host", "host", "platform", "aws_ecs", "source", "release"]);
      // A container on ECS: its target's known fields only (Codex, K16 round 2).
      if (isObject(kept?.where?.aws_ecs)) kept.where.aws_ecs = pick(kept.where.aws_ecs, AWS_ECS_KEYS);
      if (isObject(kept?.where?.release)) kept.where.release = pick(kept.where.release, ["tag", "file"]);
      return kept;
    });
  }
  return out;
}

/** A saved instance for `show`: its summary, or what is wrong with it. */
function describeShown(instance) {
  if (instance.problems.length > 0) {
    return [`Deployment target: ${plain(instance.name ?? "unnamed")}: the saved answers are not valid. Fix them by saving a new draft:`, ...instance.problems.map((problem) => `  - ${plain(problem)}`)].join("\n");
  }
  return describe(instance);
}

/** The lock on stack.json, waited for up to 30 seconds. */
function takeLockOrFail(root) {
  let release;
  try {
    release = takeLock(root, FILE, { waitMs: 30_000 });
  } catch (error) {
    fail(plain(redacted(String(error instanceof Error ? error.message : error))));
  }
  if (!release) fail(`Another run is saving ${FOLDER}/${FILE}; nothing was saved. Try again when it ends.`);
  return release;
}

/**
 * `link` and `not-mine`: one detected unit's key saved where it belongs,
 * under the lock, read and written whole (as `save`), and the file checked
 * as every reader checks it before it is written (Codex, K14 round 4). A key
 * is checked before the lock: a refusal writes nothing.
 */
function saveKey(root, file, command, options, json) {
  const value = (flag) => {
    const at = options.indexOf(flag);
    return at === -1 ? null : options[at + 1] ?? null;
  };
  const key = value("--detected");
  const name = command === "link" ? value("--instance") : null;
  const unitName = command === "link" ? value("--unit") : null;
  if (!key || options.length !== (command === "link" ? 6 : 2) || (command === "link" && (!name || !unitName))) fail(USAGE);
  const refuse = (problem) => {
    console.log(json ? JSON.stringify({ saved: false, problems: redacted([problem]) }, null, 2) : `Nothing was saved: ${plain(redacted(problem))}`);
    process.exitCode = 1;
  };
  if (!DETECTED_KEY.test(key)) return refuse("the key is not a detected unit's key as detect.mjs prints it (kind:16 hex digits)");
  takeLockOrFail(root);
  const stack = readStack(file) ?? { version: VERSION, instances: [] };
  const linked = stack.instances.flatMap((entry) => (isObject(entry) && Array.isArray(entry.units) ? entry.units.filter((unit) => isObject(unit) && unit.detected === key).map((unit) => `unit ${unit.name} of deployment target ${entry.name}`) : []));
  let next;
  let replaced = null;
  if (command === "link") {
    const index = stack.instances.findIndex((entry) => isObject(entry) && entry.name === name);
    if (index === -1) return refuse(`no saved deployment target is named ${name}`);
    if (savedProblems(stack.instances, index).length > 0) return refuse(`the saved answers of deployment target ${name} are not valid: fix them with a save first`);
    const units = stack.instances[index].units;
    const at = units.findIndex((unit) => unit.name === unitName);
    if (at === -1) return refuse(`deployment target ${name} has no unit named ${unitName}`);
    const kind = UNIT_KIND_OF[key.split(":")[0]];
    if (units[at].kind !== kind) return refuse(`unit ${unitName} is a ${units[at].kind}; this detected unit can only be a ${kind}`);
    // One detected unit may be in two app instances (one image in staging and in production), never twice in one.
    const twin = units.find((unit, other) => other !== at && unit.detected === key);
    if (twin) return refuse(`unit ${twin.name} of deployment target ${name} is already linked to it`);
    replaced = units[at].detected && units[at].detected !== key ? units[at].detected : null;
    const instances = stack.instances.map((entry, other) => (other === index ? { ...entry, units: units.map((unit, i) => (i === at ? { ...unit, detected: key } : unit)) } : entry));
    // A link is the person's newer word: the key leaves not_mine.
    next = { version: VERSION, ...(stack.not_mine === undefined ? {} : { not_mine: stack.not_mine.filter((entry) => entry !== key) }), instances };
  } else {
    if (linked.length > 0) return refuse(`it is linked to ${linked.join(", ")}: it cannot also be not yours`);
    next = { version: VERSION, not_mine: [...new Set([...(stack.not_mine ?? []), key])].sort(), instances: stack.instances };
  }
  const problems = fileProblems(next);
  if (problems.length > 0) return refuse(problems[0]);
  try {
    writeInside(root, [FILE], `${JSON.stringify(next, null, 2)}\n`);
  } catch (error) {
    fail(plain(redacted(String(error instanceof Error ? error.message : error))));
  }
  const said = command === "link"
    ? `unit ${unitName} of deployment target ${name} is linked to the detected unit ${key}${replaced ? `, in place of ${replaced}` : ""}`
    : `the detected unit ${key} is saved as not yours: detect will not offer it again`;
  console.log(json ? JSON.stringify({ saved: true, file: redacted(file), key, ...(command === "link" ? { instance: redacted(name), unit: redacted(unitName), replaced } : { not_mine: true }) }, null, 2)
    : `Saved ${plain(path.relative(root, file))}: ${plain(redacted(said))}.`);
}

function repositoryFile(argument) {
  if (!argument) fail(USAGE);
  const root = path.resolve(argument);
  try {
    if (!lstatSync(root).isDirectory()) fail(`${plain(redacted(argument))} is not a folder.`);
  } catch {
    fail(`Cannot read ${plain(redacted(argument))}.`);
  }
  return { root, file: path.join(root, FOLDER, FILE) };
}

function main(argv) {
  const json = argv.includes("--json");
  const rest = targetArgs(argv.filter((arg) => arg !== "--json"), USAGE);
  const [command, repository, ...options] = rest;
  const { root, file } = repositoryFile(repository);

  if (command === "show") {
    if (options.length > 0) fail(USAGE);
    const stack = readStack(file);
    if (!stack || stack.instances.length === 0) {
      console.log(json ? JSON.stringify({ file: redacted(file), instances: [] }, null, 2) : `No saved answers in ${FOLDER}/${FILE}.`);
      process.exitCode = 1;
      return;
    }
    // The file can be edited by hand or come in a commit: checked again, and every string hidden that the privacy check flags (Codex, K2 round 1).
    const refs = refProblems(stack.instances);
    const instances = stack.instances.map((instance, index) => {
      const problems = [...validate({ instance: stripRefs(instance) }).problems, ...refs[index]];
      return redacted({ ...known(instance), target: problems.length === 0 ? targetSummary(instance) : null, open_questions: problems.length === 0 ? openQuestions(instance) : [], refinements: problems.length === 0 ? refinements(instance) : [], problems });
    });
    console.log(json ? JSON.stringify({ file: redacted(file), instances }, null, 2) : instances.map((instance) => describeShown(instance)).join("\n\n"));
    process.exitCode = instances.some((instance) => instance.problems.length > 0) ? 1 : 0;
    return;
  }

  if (command === "link" || command === "not-mine") return saveKey(root, file, command, options, json);

  if (command !== "save" || options[0] !== "--from" || !options[1]) fail(USAGE);
  if (!(options.length === 2 || (options.length === 4 && options[2] === "--expect" && /^[0-9a-f]{64}$/.test(options[3])))) fail(USAGE);
  const expect = options[3] ?? null;
  let draft;
  try {
    draft = JSON.parse(readFileSync(options[1], "utf8"));
  } catch (error) {
    fail(`Cannot read the draft ${plain(redacted(options[1]))}: ${plain(redacted(String(error instanceof Error ? error.message : error)))}`);
  }
  // A bom-ref in the draft is refused before the saved answers fill it in.
  const own = validate(draft).problems.filter((problem) => problem.includes("bom_ref"));
  const checked = (stack) => {
    if (own.length > 0) return { instance: null, problems: own };
    const result = validate(filled(draft, stack));
    if (!result.instance) return result;
    const refusals = [...targetRefusals(result.instance, stack), ...serverRefusals(result.instance, stack)];
    return refusals.length > 0 ? { instance: null, problems: refusals } : result;
  };
  const refuse = (problems) => {
    const shown = redacted(problems);
    console.log(json ? JSON.stringify({ saved: false, problems: shown }, null, 2) : ["The draft was not saved:", ...shown.map((problem) => `  - ${plain(problem)}`)].join("\n"));
    process.exitCode = 1;
  };
  // A refused draft takes no lock: the lock makes the folder, and a refusal writes nothing.
  const first = checked(readStack(file));
  if (!first.instance) return refuse(first.problems);
  // Then read, merged and written under one lock: two runs saving at once would lose one of the saves (K13).
  takeLockOrFail(root);
  const stack = readStack(file);
  if (expect) {
    const current = (stack?.instances ?? []).find((entry) => entry?.name === draft?.instance?.name);
    if (!current || instanceHash(current) !== expect) return refuse(["the saved answers of this deployment target changed after they were read: nothing was written over them"]);
  }
  const { instance, problems } = checked(stack);
  if (!instance) return refuse(problems);
  const { saved, ...next } = merge(stack, instance);
  const declineProblems = newDeclines(root, saved, stack);
  if (declineProblems.length > 0) return refuse(declineProblems);
  // Written whole, then renamed into place, through real folders only (files.mjs).
  try {
    writeInside(root, [FILE], `${JSON.stringify(next, null, 2)}\n`);
  } catch (error) {
    fail(plain(redacted(String(error instanceof Error ? error.message : error))));
  }
  const out = { saved: true, file: redacted(file), instance: { ...saved, open_questions: openQuestions(saved), refinements: refinements(saved) } };
  // A host name is the server's address: kept out of the SBOM file, but in stack.json, which a team may commit.
  const named = saved.units.some((unit) => unit?.where?.ssh_host);
  const note = named ? `\nNote: ${plain(path.relative(root, file))} holds a host's name (ssh_host). It never goes into the SBOM file; commit stack.json only if that name may be read there.` : "";
  console.log(json ? JSON.stringify(named ? { ...out, note: "stack.json holds a host's name (ssh_host)" } : out, null, 2) : `Saved ${plain(path.relative(root, file))}.\n${describe(saved)}${note}`);
}

main(process.argv.slice(2));
