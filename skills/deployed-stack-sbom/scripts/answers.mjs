#!/usr/bin/env node
/**
 * The saved answers (skill design §5.4, §5.5):
 * `<repository>/.deployed-stack-sbom/stack.json`, one entry for each app
 * instance, so that a later run asks nothing.
 *
 *   node scripts/answers.mjs show <repository> [--json]
 *   node scripts/answers.mjs save <repository> --from <draft.json> [--expect <hash>] [--json]
 *
 * `save` reads a draft of one app instance's answers, checks every value
 * against the fixed lists below, and writes it into stack.json. It keeps the
 * `bom-ref` of the instance and of each unit from the last save, so the next
 * file has the same identities and the upload's diff stays true (design §6,
 * §11 item 4). It writes nothing else, and nothing outside
 * `.deployed-stack-sbom/`.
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
 * valid, or the draft refused; 2 a usage or read error.
 */

import { existsSync, lstatSync, readFileSync } from "node:fs";
import { takeLock, writeInside } from "./files.mjs";
import path from "node:path";
import { privateKinds } from "./private-values.mjs";
import { UNIT_QUESTIONS, VALUES } from "./questions.mjs";
import { instanceHash, isWatchAddress } from "./session.mjs";

const USAGE = "Usage: node scripts/answers.mjs show <repository> [--json]\n       node scripts/answers.mjs save <repository> --from <draft.json> [--expect <hash>] [--json]";
const VERSION = 1;
const FOLDER = ".deployed-stack-sbom";
const FILE = "stack.json";

const plain = (value) => String(value).replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");
const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);

function fail(message) {
  console.error(message);
  process.exit(2);
}

/** `Shop.example.com` → `shop.example.com`; `my app` → `my-app`. A readable, stable part of a `bom-ref`. */
const slug = (name) => name.toLowerCase().replace(/[^a-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "") || "unnamed";

/**
 * An ssh alias, not an address: letters, digits, `-` and `_`, as a `Host`
 * line in ~/.ssh/config names it. A dot is refused, so a host name or an IP
 * address cannot pass for an alias (design §5.5: the alias never goes into
 * the file, an address would).
 */
const SSH_ALIAS = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

/**
 * A host named as ssh takes it, `[user@]host`, when the person has no alias
 * (owner, 2026-11-29): the key must then be in the ssh agent. The name has a
 * dot, so it is never an alias; nothing in it can start an ssh option. It is
 * kept in stack.json, never in the SBOM file; `save` says so.
 */
const SSH_HOST = /^(?:[a-z_][a-z0-9_.-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9_-]{0,62}(?:\.[A-Za-z0-9_-]{1,63})+$/;

/**
 * The keys each object of a draft may hold. A key is file text too: one
 * outside these lists is refused, never stored (Codex, K2 round 5). `bom_ref`
 * is listed so its own message says why it is refused.
 */
const KEYS = {
  draft: ["instance"],
  instance: ["name", "bom_ref", "address", "environment", "environment_asked", "data_kinds", "data_kinds_asked", "data_kinds_in_file", "asset", "stop_before_upload", "units"],
  data_kind: ["kind", "where"],
  unit: ["name", "kind", "bom_ref", "where", "exposure", "image_source", "approved_commands", "compose_project", "folder", "dockerfile", "commit", "lockfile", "dev_shipped"],
};
const ALL_KEYS = new Set([...Object.values(KEYS).flat(), "new", "label", "id", "watch_url", "here", "ssh_alias", "ssh_host", "host", "platform"]);

/** Checks one draft of one app instance. Returns the clean instance, or the problems. */
function validate(draft) {
  const problems = [];
  const need = (condition, message) => {
    if (!condition) problems.push(message);
    return condition;
  };
  const oneOf = (value, list, where) => value === null || value === undefined || need(list.includes(value), `${where} must be one of ${list.join(", ")}, or null`);
  const text = (value, where, max = 200) => need(typeof value === "string" && value.trim() !== "" && value.length <= max, `${where} must be text of at most ${max} characters`);

  if (!need(isObject(draft) && isObject(draft.instance), "the draft must be an object with an `instance`")) return { problems };
  const onlyKeys = (value, keys, where) => {
    if (isObject(value)) need(Object.keys(value).every((key) => keys.includes(key)), `${where} has a key that is not one of ${keys.join(", ")}`);
  };
  /** Exactly one of the shapes: each is the keys it must hold, all of them and no other. */
  const oneShape = (value, shapes) => isObject(value) && shapes.some((keys) => Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key)));
  onlyKeys(draft, KEYS.draft, "the draft");
  const instance = draft.instance;
  onlyKeys(instance, KEYS.instance, "instance");
  text(instance.name, "instance.name");
  // The script gives every bom-ref and keeps it: one written in a draft could take another instance's identity (Codex, K2 round 1).
  need(instance.bom_ref === undefined, "instance.bom_ref: leave it out; the script gives it and keeps it");
  if (instance.address !== undefined && instance.address !== null) text(instance.address, "instance.address", 300);
  oneOf(instance.environment, VALUES.environment, "instance.environment");
  if (instance.data_kinds !== undefined && instance.data_kinds !== null) {
    if (need(Array.isArray(instance.data_kinds), "instance.data_kinds must be a list, or null when refused")) {
      instance.data_kinds.forEach((entry, index) => {
        onlyKeys(entry, KEYS.data_kind, `instance.data_kinds[${index}]`);
        need(isObject(entry) && VALUES.data_kind.includes(entry.kind), `instance.data_kinds[${index}].kind must be one of ${VALUES.data_kind.join(", ")}`);
        if (isObject(entry) && entry.kind !== "none") need(VALUES.data_where.includes(entry.where), `instance.data_kinds[${index}].where must be one of ${VALUES.data_where.join(", ")}`);
        if (isObject(entry) && entry.kind === "none") need(entry.where === undefined, `instance.data_kinds[${index}]: \`none\` has no where`);
      });
      const kinds = instance.data_kinds.map((entry) => entry?.kind);
      need(!kinds.includes("none") || kinds.length === 1, "instance.data_kinds: `none` cannot be listed with another kind");
    }
  }
  if (instance.asset !== undefined && instance.asset !== null) {
    const asset = instance.asset;
    // An id is valid at one AppSec Watch address (K13); one saved before K13 has none.
    need(oneShape(asset, [["new", "label"], ["id"], ["id", "watch_url"]]) && ((asset.new === true && typeof asset.label === "string" && asset.label.trim() !== "")
      || (typeof asset.id === "string" && asset.id.trim() !== "" && (asset.watch_url === undefined || isWatchAddress(asset.watch_url)))),
      "instance.asset must be { \"new\": true, \"label\": … } or { \"id\": …, \"watch_url\": <the AppSec Watch address, https, no trailing slash> }, or null");
  }
  for (const flag of ["environment_asked", "data_kinds_asked", "stop_before_upload"]) {
    if (instance[flag] !== undefined) need(typeof instance[flag] === "boolean", `instance.${flag} must be true or false`);
  }
  if (instance.data_kinds_in_file !== undefined) need(instance.data_kinds_in_file === null || typeof instance.data_kinds_in_file === "boolean", "instance.data_kinds_in_file must be true, false, or null when not asked");

  const units = Array.isArray(instance.units) ? instance.units : [];
  need(Array.isArray(instance.units) && units.length > 0, "instance.units must list at least one unit");
  const names = new Set();
  units.forEach((unit, index) => {
    const where = `instance.units[${index}]`;
    if (!need(isObject(unit), `${where} must be an object`)) return;
    onlyKeys(unit, KEYS.unit, where);
    need(unit.bom_ref === undefined, `${where}.bom_ref: leave it out; the script gives it and keeps it`);
    if (text(unit.name, `${where}.name`, 100)) need(!names.has(unit.name), `${where}.name "${unit.name}" is listed twice`);
    names.add(unit.name);
    need(VALUES.kind.includes(unit.kind), `${where}.kind must be one of ${VALUES.kind.join(", ")}`);
    oneOf(unit.exposure, VALUES.exposure, `${where}.exposure`);
    // The hash of the probe and collection commands the person approved for this host (design §5.5, §5.8 item 4).
    if (unit.approved_commands !== undefined && unit.approved_commands !== null) {
      need(unit.kind === "host" && typeof unit.approved_commands === "string" && /^[0-9a-f]{64}$/.test(unit.approved_commands), `${where}.approved_commands is a host's approved list hash, as scripts/probe.mjs --dry-run prints it`);
    }
    // The repository folder an application is built from, as detect prints it (`.` for the root): the lockfile probe reads that one (Codex, K2b round 6).
    if (unit.folder !== undefined && unit.folder !== null) {
      // A container's `folder`: the app it bundles, in a workspace whose lockfile is at the root (Codex, K6 round 1).
      need((unit.kind === "application" || unit.kind === "container") && typeof unit.folder === "string" && (unit.folder === "." || /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[\w.@+-]+(?:\/[\w.@+-]+)*$/.test(unit.folder)), `${where}.folder is an application's folder inside the repository, as detect prints it`);
    }
    // The commit an application on a platform serves now (design §5.4, question 6): its lockfile is read at that commit.
    if (unit.commit !== undefined && unit.commit !== null) {
      need(unit.kind === "application" && typeof unit.commit === "string" && /^[0-9a-f]{7,40}$/.test(unit.commit), `${where}.commit is the live commit of an application, 7 to 40 lower-case hex digits`);
    }
    // Development dependencies the person says ship in the app (guide §6.5): npm names; their closures are added.
    if (unit.dev_shipped !== undefined && unit.dev_shipped !== null) {
      need((unit.kind === "application" || unit.kind === "container") && Array.isArray(unit.dev_shipped) && unit.dev_shipped.length <= 100
        && unit.dev_shipped.every((name) => typeof name === "string" && /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/.test(name)), `${where}.dev_shipped is a list of npm package names`);
    }
    // The lockfile of the app an image bundles (guide §6.7), inside the repository: read at the commit the image names.
    // An application's, when its folder has both kinds at the live commit (Codex, K6 round 5).
    if (unit.lockfile !== undefined && unit.lockfile !== null) {
      need((unit.kind === "container" || unit.kind === "application") && typeof unit.lockfile === "string" && /^(?:[\w.@+-]+\/)*(?:pnpm-lock\.yaml|package-lock\.json)$/.test(unit.lockfile) && !/(?:^|\/)\.\.(?:\/|$)/.test(unit.lockfile),
        `${where}.lockfile is the pnpm-lock.yaml or package-lock.json of the app, inside the repository`);
    }
    // The Dockerfile that builds an image the person builds, inside the repository: the image's base is read from it (guide §6.3 step 6).
    if (unit.dockerfile !== undefined && unit.dockerfile !== null) {
      need(unit.kind === "container" && typeof unit.dockerfile === "string" && /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[\w.@+-]+(?:\/[\w.@+-]+)*$/.test(unit.dockerfile), `${where}.dockerfile is the path of a Dockerfile inside the repository, as detect prints it`);
    }
    // The Compose project a container part runs in, when one host runs two (Codex, K2b round 4).
    if (unit.compose_project !== undefined && unit.compose_project !== null) {
      need(unit.kind === "container" && typeof unit.compose_project === "string" && /^[a-z0-9][a-z0-9_-]{0,62}$/.test(unit.compose_project), `${where}.compose_project is a container's Compose project name`);
    }
    if (unit.kind === "container") oneOf(unit.image_source, VALUES.image_source, `${where}.image_source`);
    else need(unit.image_source === undefined || unit.image_source === null, `${where}.image_source is asked of a container only`);
    if (unit.where !== undefined && unit.where !== null) {
      const place = unit.where;
      if (unit.kind === "host") {
        // One route only: a host is reached here or over ssh, never both (Codex, K2 round 5).
        need((oneShape(place, [["here"]]) && place.here === true) || (oneShape(place, [["ssh_alias"]]) && typeof place.ssh_alias === "string" && SSH_ALIAS.test(place.ssh_alias) && place.ssh_alias.toLowerCase() !== "localhost")
          || (oneShape(place, [["ssh_host"]]) && typeof place.ssh_host === "string" && SSH_HOST.test(place.ssh_host)),
          `${where}.where must be { "here": true }, { "ssh_alias": … }, an alias from ~/.ssh/config with no dot, or { "ssh_host": "[user@]host" }, a host name with a dot`);
      } else if (unit.kind === "container") {
        need(oneShape(place, [["host"]]) && typeof place.host === "string", `${where}.where must be { "host": <the name of a host unit> }`);
      } else if (unit.kind === "application") {
        need(oneShape(place, [["platform"]]) && typeof place.platform === "string" && place.platform.trim() !== "", `${where}.where must be { "platform": … }`);
      }
    }
  });
  for (const [index, unit] of units.entries()) {
    if (unit?.kind === "container" && isObject(unit.where) && typeof unit.where.host === "string") {
      need(units.some((other) => other?.kind === "host" && other.name === unit.where.host), `instance.units[${index}].where.host must name a host unit of this instance`);
    }
  }

  // No secret and no private address anywhere in the answers (design §5.5).
  const stack = [{ value: draft, at: "draft" }];
  while (stack.length > 0) {
    const { value, at } = stack.pop();
    if (typeof value === "string") {
      const kinds = privateKinds(value);
      need(kinds.length === 0, `${at} looks like ${kinds.join(", ")}: the saved answers hold no secret and no private address`);
    } else if (Array.isArray(value)) value.forEach((item, index) => stack.push({ value: item, at: `${at}[${index}]` }));
    else if (isObject(value)) {
      Object.entries(value).forEach(([key, inner], index) => {
        // A key outside the schema is named by its position: it is the file's text, not ours.
        const step = ALL_KEYS.has(key) ? `.${key}` : `[key #${index}]`;
        const kinds = privateKinds(key);
        need(kinds.length === 0, `${at}${step} is a key that looks like ${kinds.join(", ")}`);
        stack.push({ value: inner, at: `${at}${step}` });
      });
    }
  }
  return problems.length > 0 ? { problems } : { instance, problems };
}

/** The questions still open for an instance, in the order the skill asks them (references/questions.md). */
function openQuestions(instance) {
  const open = [];
  if (!instance.environment_asked && !instance.environment) open.push("environment (optional)");
  if (!instance.data_kinds_asked && !instance.data_kinds) open.push("data kinds (optional)");
  const named = Array.isArray(instance.data_kinds) && instance.data_kinds.some((entry) => entry?.kind !== "none");
  if (named && typeof instance.data_kinds_in_file !== "boolean") open.push("data kinds: may the file name them");
  for (const unit of instance.units) {
    for (const question of UNIT_QUESTIONS[unit.kind] ?? []) {
      if (unit[question] === undefined || unit[question] === null) open.push(`${unit.name}: ${question.replace("_", " ")}`);
    }
  }
  if (!instance.asset) open.push("asset: new, or an update of which one");
  return open;
}

function readStack(file) {
  if (!existsSync(file)) return null;
  let stack;
  try {
    stack = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    fail(`${plain(file)} is not JSON. Fix it or move it away; it was not changed.`);
  }
  if (!isObject(stack) || stack.version !== VERSION || !Array.isArray(stack.instances)) fail(`${plain(file)} is not a saved-answers file of version ${VERSION}; it was not changed.`);
  return stack;
}

/** The instance fields a draft may leave out to keep the saved answer; a unit's, by unit name. An explicit null clears one. */
const INSTANCE_FIELDS = ["address", "environment", "environment_asked", "data_kinds", "data_kinds_asked", "data_kinds_in_file", "asset", "stop_before_upload"];
const UNIT_FIELDS = ["where", "exposure", "image_source", "approved_commands", "compose_project", "folder", "dockerfile", "commit", "lockfile", "dev_shipped"];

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
      return next;
    });
  }
  return { ...draft, instance: out };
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
    ...(unit.kind === "container" ? { image_source: unit.image_source ?? null, compose_project: unit.compose_project ?? null, dockerfile: unit.dockerfile ?? null, lockfile: unit.lockfile ?? null, folder: unit.folder ?? null, dev_shipped: unit.dev_shipped ?? null } : {}),
    ...(unit.kind === "host" ? { approved_commands: unit.approved_commands ?? null } : {}),
    ...(unit.kind === "application" ? { folder: unit.folder ?? null, commit: unit.commit ?? null, lockfile: unit.lockfile ?? null, dev_shipped: unit.dev_shipped ?? null } : {}),
  }));
  const saved = {
    name: instance.name,
    address: instance.address ?? null,
    bom_ref: bomRef,
    environment: instance.environment ?? null,
    environment_asked: instance.environment_asked ?? instance.environment !== undefined,
    data_kinds: instance.data_kinds ?? null,
    data_kinds_asked: instance.data_kinds_asked ?? instance.data_kinds !== undefined,
    // Null until the person answers: the file names the data kinds only on a yes (design §5.4, question 9).
    data_kinds_in_file: instance.data_kinds_in_file ?? null,
    asset: instance.asset ?? null,
    stop_before_upload: instance.stop_before_upload ?? true,
    units,
  };
  return { version: VERSION, instances: [...instances.filter((entry) => entry !== previous), saved].sort((a, b) => String(a?.name).localeCompare(String(b?.name))), saved };
}

function describe(instance) {
  const lines = [`App instance: ${plain(instance.name)}${instance.address ? ` (${plain(instance.address)})` : ""}  bom-ref ${plain(instance.bom_ref)}`];
  lines.push(`  Environment: ${instance.environment ?? (instance.environment_asked ? "not given" : "not asked")}`);
  const kinds = instance.data_kinds?.map((entry) => (entry.where ? `${entry.kind} (${entry.where})` : entry.kind)).join(", ");
  const inFile = instance.data_kinds_in_file === true ? ", written in the file" : instance.data_kinds_in_file === false ? ", kept here only" : ", in the file or not: not asked";
  lines.push(`  Data kinds: ${kinds ?? (instance.data_kinds_asked ? "not given" : "not asked")}${kinds ? inFile : ""}`);
  lines.push(`  Asset: ${instance.asset ? (instance.asset.new ? `new, "${plain(instance.asset.label)}"` : `update ${plain(instance.asset.id)}${instance.asset.watch_url ? ` at ${plain(instance.asset.watch_url)}` : ", address not saved"}`) : "not asked"}`);
  lines.push(`  Stop before upload: ${instance.stop_before_upload ? "yes" : "no"}`);
  for (const unit of instance.units) {
    const where = unit.where ? (unit.where.here ? "this machine" : unit.where.ssh_alias ? `ssh ${unit.where.ssh_alias}` : unit.where.ssh_host ? `ssh ${unit.where.ssh_host}` : unit.where.host ? `on ${unit.where.host}` : unit.where.platform) : "where not asked";
    const facts = [unit.kind, where, `exposure ${unit.exposure ?? "not asked"}`];
    if (unit.kind === "container") facts.push(`image ${unit.image_source === "own" ? "you build" : unit.image_source === "published" ? "you pull" : "source not asked"}`);
    lines.push(`  - ${plain(unit.name)}: ${facts.map(plain).join(", ")}  (${plain(unit.bom_ref)})`);
  }
  const open = openQuestions(instance);
  lines.push(open.length > 0 ? `  Still to ask: ${open.map(plain).join("; ")}` : "  Nothing left to ask.");
  return lines.join("\n");
}

/**
 * The saved refs, checked: the script gives them, so a hand-edited file is
 * the only way one goes wrong (Codex, K2 round 2). Each instance's is
 * `instance:…` and unique in the file; each unit's is `unit:…` and unique in
 * its instance. One list of problems for each instance.
 */
function refProblems(instances) {
  const seen = new Map();
  return instances.map((instance) => {
    const problems = [];
    const ref = isObject(instance) ? instance.bom_ref : undefined;
    if (typeof ref !== "string" || !ref.startsWith("instance:")) problems.push("bom_ref must be the instance:… the script gave");
    else if (seen.has(ref)) problems.push(`bom_ref is the same as another instance's`);
    seen.set(ref, true);
    const units = isObject(instance) && Array.isArray(instance.units) ? instance.units : [];
    const unitRefs = new Set();
    units.forEach((unit, index) => {
      const unitRef = isObject(unit) ? unit.bom_ref : undefined;
      if (typeof unitRef !== "string" || !unitRef.startsWith("unit:")) problems.push(`units[${index}].bom_ref must be the unit:… the script gave`);
      else if (unitRefs.has(unitRef)) problems.push(`units[${index}].bom_ref is the same as another unit's`);
      unitRefs.add(unitRef);
    });
    return problems;
  });
}

/** A saved instance as a draft: without the refs the script gave, so `validate` checks the rest. */
function stripRefs(instance) {
  if (!isObject(instance)) return instance;
  const { bom_ref: _ref, ...rest } = instance;
  return { ...rest, units: Array.isArray(rest.units) ? rest.units.map((unit) => (isObject(unit) ? (({ bom_ref: _unit, ...other }) => other)(unit) : unit)) : rest.units };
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
      if (isObject(kept?.where)) kept.where = pick(kept.where, ["here", "ssh_alias", "ssh_host", "host", "platform"]);
      return kept;
    });
  }
  return out;
}

/** Every string, with a value the privacy check flags replaced by its kinds. */
function redacted(value) {
  if (typeof value === "string") {
    const kinds = privateKinds(value);
    return kinds.length > 0 ? `[hidden: ${kinds.join(", ")}]` : value;
  }
  if (Array.isArray(value)) return value.map(redacted);
  if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, redacted(inner)]));
  return value;
}

/** A saved instance for `show`: its summary, or what is wrong with it. */
function describeShown(instance) {
  if (instance.problems.length > 0) {
    return [`App instance: ${plain(instance.name ?? "unnamed")}: the saved answers are not valid. Fix them by saving a new draft:`, ...instance.problems.map((problem) => `  - ${plain(problem)}`)].join("\n");
  }
  return describe(instance);
}

/** The lock on stack.json, waited for up to 30 seconds. */
function takeLockOrFail(root) {
  let release;
  try {
    release = takeLock(root, FILE, { waitMs: 30_000 });
  } catch (error) {
    fail(plain(error instanceof Error ? error.message : error));
  }
  if (!release) fail(`Another run is saving ${FOLDER}/${FILE}; nothing was saved. Try again when it ends.`);
  return release;
}

function repositoryFile(argument) {
  if (!argument) fail(USAGE);
  const root = path.resolve(argument);
  try {
    if (!lstatSync(root).isDirectory()) fail(`${plain(argument)} is not a folder.`);
  } catch {
    fail(`Cannot read ${plain(argument)}.`);
  }
  return { root, file: path.join(root, FOLDER, FILE) };
}

function main(argv) {
  const json = argv.includes("--json");
  const rest = argv.filter((arg) => arg !== "--json");
  const [command, repository, ...options] = rest;
  const { root, file } = repositoryFile(repository);

  if (command === "show") {
    if (options.length > 0) fail(USAGE);
    const stack = readStack(file);
    if (!stack || stack.instances.length === 0) {
      console.log(json ? JSON.stringify({ file, instances: [] }, null, 2) : `No saved answers in ${FOLDER}/${FILE}.`);
      process.exitCode = 1;
      return;
    }
    // The file can be edited by hand or come in a commit: checked again, and every string hidden that the privacy check flags (Codex, K2 round 1).
    const refs = refProblems(stack.instances);
    const instances = stack.instances.map((instance, index) => {
      const problems = [...validate({ instance: stripRefs(instance) }).problems, ...refs[index]];
      return redacted({ ...known(instance), open_questions: problems.length === 0 ? openQuestions(instance) : [], problems });
    });
    console.log(json ? JSON.stringify({ file, instances }, null, 2) : instances.map((instance) => describeShown(instance)).join("\n\n"));
    process.exitCode = instances.some((instance) => instance.problems.length > 0) ? 1 : 0;
    return;
  }

  if (command !== "save" || options[0] !== "--from" || !options[1]) fail(USAGE);
  if (!(options.length === 2 || (options.length === 4 && options[2] === "--expect" && /^[0-9a-f]{64}$/.test(options[3])))) fail(USAGE);
  const expect = options[3] ?? null;
  let draft;
  try {
    draft = JSON.parse(readFileSync(options[1], "utf8"));
  } catch (error) {
    fail(`Cannot read the draft ${plain(options[1])}: ${plain(error instanceof Error ? error.message : error)}`);
  }
  // A bom-ref in the draft is refused before the saved answers fill it in.
  const own = validate(draft).problems.filter((problem) => problem.includes("bom_ref"));
  const checked = (stack) => (own.length > 0 ? { instance: null, problems: own } : validate(filled(draft, stack)));
  const refuse = (problems) => {
    const shown = redacted(problems);
    console.log(json ? JSON.stringify({ saved: false, problems: shown }, null, 2) : ["The draft was not saved:", ...shown.map((problem) => `  - ${plain(problem)}`)].join("\n"));
    process.exitCode = 1;
  };
  // A refused draft takes no lock: the lock makes the folder, and a refusal writes nothing.
  const first = checked(readStack(file));
  if (!first.instance) return refuse(first.problems);
  // Then read, merged and written under one lock: two runs saving at once would lose one of the saves (K13).
  const release = takeLockOrFail(root);
  process.on("exit", release);
  const stack = readStack(file);
  if (expect) {
    const current = (stack?.instances ?? []).find((entry) => entry?.name === draft?.instance?.name);
    if (!current || instanceHash(current) !== expect) return refuse(["the saved answers of this app instance changed after they were read: nothing was written over them"]);
  }
  const { instance, problems } = checked(stack);
  if (!instance) return refuse(problems);
  const { saved, ...next } = merge(stack, instance);
  // Written whole, then renamed into place, through real folders only (files.mjs).
  try {
    writeInside(root, [FILE], `${JSON.stringify(next, null, 2)}\n`);
  } catch (error) {
    fail(plain(error instanceof Error ? error.message : error));
  }
  const out = { saved: true, file, instance: { ...saved, open_questions: openQuestions(saved) } };
  // A host name is the server's address: kept out of the SBOM file, but in stack.json, which a team may commit.
  const named = saved.units.some((unit) => unit?.where?.ssh_host);
  const note = named ? `\nNote: ${plain(path.relative(root, file))} holds a host's name (ssh_host). It never goes into the SBOM file; commit stack.json only if that name may be read there.` : "";
  console.log(json ? JSON.stringify(named ? { ...out, note: "stack.json holds a host's name (ssh_host)" } : out, null, 2) : `Saved ${plain(path.relative(root, file))}.\n${describe(saved)}${note}`);
}

main(process.argv.slice(2));
