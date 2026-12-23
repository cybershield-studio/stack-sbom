#!/usr/bin/env node
/**
 * Make one asset inventory of an app instance from what `collect.mjs` saved
 * (skill design §5.1 step 5; guide §6.6, the merge, and §4.1, §4.4, the
 * properties).
 *
 *   node scripts/build.mjs <repository> --target <name> [--json]
 *
 * The root is the app instance, with its saved `bom-ref`. Each saved part is
 * one unit, with its saved `bom-ref`, so a second run gives the same
 * identities (design §11 item 4):
 *
 * - a collected container: Syft's components, `file` entries left out, every
 *   `bom-ref` and edge prefixed with the unit, and its facts as properties:
 *   `exposure`, `evidence` (`running`: read by the digest that runs;
 *   `deployed`: on ECS, the digest ECS will start next, when no task runs),
 *   `image_source` (the person's answer), `image_ref` (a published image,
 *   with its tag, never a private registry), `image_base` (an image the person
 *   builds: the final FROM of its Dockerfile at the commit the image's
 *   revision label names) and `start_command`;
 * - a part not collected: a unit with no packages and
 *   `cybershield:not_collected` of `<code> <reason>` (guide §4.4).
 *
 * The root carries `environment`, when the person gave one,
 * `application_label`, when they offered one, and `data_kinds` only when the
 * person said the file may name them.
 *
 * Writes `<repository>/.stack-sbom/out/<instance>.cdx.json`. Then run
 * `check.mjs` and `privacy.mjs` on it, as for any file.
 *
 * Exit: 0 written, 1 nothing collected (no file: the gap report is the
 * output), 2 a usage error or no current collection.
 */

import { createHash, randomUUID } from "node:crypto";
import { readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { clipStep, originLayer, splitLayers, stepLine } from "./layers.mjs";
import { osComponent, purlOf } from "./host-packages.mjs";
import { FOLDER, SKILL_NAME, skillRelease, answersKey, declinesKey, partsKey, writeInside } from "./files.mjs";
import { privateKinds } from "./private-values.mjs";
import { npmPurl, pairOf } from "./lockfile.mjs";
import { checkable, toolOf } from "./reader.mjs";
import { STEP_WORDS, stepOf } from "./stack.mjs";
import { baseAtRevision, fail, loadInstance, onlyArgument, plain, recordName, redacted, run } from "./session.mjs";
import { counted, targetArgs } from "./cli.mjs";

const USAGE = "Usage: node scripts/build.mjs <repository> --target <name> [--without-lockfile] [--json]";
/** The fields of a Syft component the reader or a person needs (as the builder keeps them). */
const KEPT_FIELDS = ["type", "name", "version", "purl", "cpe", "licenses"];
const KEPT_SYFT = new Set(["syft:package:type", "syft:package:foundBy"]);
const LOCATION_PATH = /^syft:location:\d+:path$/;
/** A unit fact longer than this is ignored by the reader (guide §4.1): it is left out. */
const FACT_CHARS = 300;
const UNIT_TYPE = { host: "platform", container: "container", application: "application" };
/** Guide §6.5: a development dependency compiled into the app ships; no file says which, so the person names them. */
const DEV_NOTE = "development dependencies are left out: name any the build compiles into the app as dev_shipped (references/questions.md)";
const PLATFORM_NOTE = "the platform's OS and CPU are not known, so packages the lockfile has for every platform are kept (guide §6.5 step 3)";
/** Source run on a host (amendment 2026-12-04 §11.4): what the lockfile cannot say. The lockfile is not read for the host's OS and CPU either (Codex, K17 round 3). */
const HOST_PLATFORM_NOTE = "the host's OS and CPU are not used to choose the lockfile's packages, so packages it has for every platform are kept (guide §6.5 step 3)";
/** Read from the application's folder on its host (target-as-asset design §3.7, TA3): what that lockfile cannot say either. */
const HOST_FOLDER_NOTE = "read from the lockfile in the application's folder on the host: packages installed there without it (an unpinned requirements file, an npm install with no lockfile) are not seen";

/** What the comparison with the repository's lockfile found (decision 5), in one line. */
function comparedNote(compared) {
  if (!compared) return "not compared with the repository: save the commit the host runs and the app's folder in the repository to compare";
  const commit = String(compared.commit).slice(0, 7);
  if (compared.error) return `not compared with the repository at ${commit}: ${compared.error}`;
  if (compared.only_host === 0 && compared.only_repository === 0) return `the same packages as the repository's lockfile at ${commit}`;
  return `differs from the repository's lockfile at ${commit}: ${counted(compared.only_host, "package")} only on the host, ${counted(compared.only_repository, "package")} only in the repository; the host's is used`;
}

/** The source of this checkout (decision 32, step 3): what a lockfile at a commit cannot say. */
const SOURCE_NOTE = "read from the lockfile at a commit of this checkout: nothing ran it, so this is what the source declares, not what a server holds";
/** A source unit whose checkout is at another commit now: the file is of the saved one. */
const MOVED_NOTE = "the checkout is at another commit now: this is the source at the saved commit. To read it as it is now, run scripts/steps.mjs again and save the unit's new commit";
/** The one line of a file made from the source alone (amendment 2026-12-20 §2, step 3). */
const PROGRAM_NOT_LISTED = "The program itself is not listed: of the stack, this file holds only what its source declares (its lockfiles). Nothing of the stack ran, and no release artifact was read.";

const HOST_APP_NOTES = [
  "read from the lockfile at the commit you gave: packages installed on the host without it (an unpinned requirements file, an npm install with no lockfile) are not seen",
  "a language runtime installed outside the host's package manager (Node.js from nvm, Python from pyenv) is in no unit: name it to us if it matters",
];

const prop = (name, value) => ({ name: `cybershield:${name}`, value: String(value) });

/** One argument as a shell would read it back: Python's `shlex.quote`. */
function shellQuote(word) {
  if (word === "") return "''";
  return /^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, `'"'"'`)}'`;
}

/** `Entrypoint` and `Cmd` as one line (guide §6.3 step 4), or null. */
function startCommand(entrypoint, cmd) {
  if (!Array.isArray(entrypoint) || !Array.isArray(cmd)) return null;
  const words = [...entrypoint, ...cmd];
  const line = words.map(shellQuote).join(" ");
  return words.length > 0 && line.length <= FACT_CHARS ? line : null;
}

/**
 * A repository URL as host/owner/repo: `git@github.com:o/r.git`,
 * `https://user@github.com/o/r.git` and `https://github.com/o/r/` are one
 * (`repo_id` in the retired builder (app_stack/inventory/build-stack-inventory.py, last in 6c3c299), rule for rule).
 */
function repoId(url) {
  let text = String(url).trim().replace(/^git@([^:]+):/, "$1/");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text) && !/^(https?|ssh|git):\/\//i.test(text)) return text;
  text = text.replace(/^(https?|ssh|git):\/\//i, "").replace(/^[^@/]+@/, "");
  return text.replace(/(\.git)?\/*$/, "");
}

/**
 * The person's answer, checked against the image that runs now (design §5.9,
 * guide §6.3 step 5): its source label naming this repository says `own`,
 * naming another says `published`. A label that disagrees with the answer
 * leaves the property out, to ask again (Codex, K3 round 4). No label, or no
 * remote to compare with: the answer stands.
 */
function checkedSource(unit, collected, remote) {
  if (!unit.image_source || !collected.source || !remote) return { source: unit.image_source ?? null };
  const labelled = repoId(collected.source) === repoId(remote) ? "own" : "published";
  return labelled === unit.image_source ? { source: unit.image_source } : { source: null, why: `the image's source label says ${labelled}, the saved answer ${unit.image_source}: ask again who builds it` };
}

/** The base of an image the person builds, or null with the reason (guide §6.3 step 6). */
function imageBase(root, unit, collected) {
  if (unit.image_source !== "own") return { base: null };
  // A base named through an ARG is left out, as the builder does: the build may have set another value than the default.
  const { base, why: unread, dockerfile } = baseAtRevision(root, unit, collected.revision);
  if (unread) return { base: null, why: unread, dockerfile };
  if (base.toLowerCase() === "scratch") return { base: null, why: "the image is built from scratch", dockerfile };
  if (base.length > FACT_CHARS || privateKinds(base).length > 0) return { base: null, why: "the base is in a private registry", dockerfile };
  return { base, dockerfile };
}

/**
 * The layer facts of an image the person builds (guide §6.3 step 7): written
 * only when every check passes, else none of them. A step's text is left out
 * when the privacy check flags it (a token in a RUN line); its layer stays.
 */
function layerFacts(layers, dockerfile, folder) {
  if (layers.why) return { why: layers.why };
  if (layers.onbuild !== false) return { why: "the base image has ONBUILD steps: they add layers of yours on the base side" };
  if (typeof dockerfile !== "string") return { why: "the Dockerfile at the commit the image names could not be read" };
  let image;
  try {
    image = JSON.parse(readFileSync(path.join(folder, layers.file), "utf8"));
  } catch {
    return { why: "the image's history or layers could not be read" };
  }
  if (!Array.isArray(layers.base_layers)) return { why: "the base image's layers were not read: collect again" };
  const split = splitLayers(image, dockerfile, { layers: layers.base_layers });
  if (split.why) return { why: split.why };
  const properties = split.base.map((id) => prop("base_layer", id));
  let hidden = 0;
  for (const layer of split.own) {
    // The whole step is checked for private values, then clipped: a value cut in half would pass the check.
    const step = stepLine(layer.created_by);
    const shown = step && privateKinds(step).length === 0 ? clipStep(step) : null;
    if (step && !shown) hidden += 1;
    properties.push(prop("own_layer", shown ? `${layer.id} ${shown}` : layer.id));
  }
  const ids = [...split.base, ...split.own.map((layer) => layer.id)];
  return {
    properties,
    order: new Map(ids.map((id, index) => [id, index])),
    base: new Set(split.base),
    notes: hidden > 0 ? [`${hidden} step${hidden === 1 ? "" : "s"} of the Dockerfile left unnamed: ${hidden === 1 ? "it holds" : "they hold"} something that looks like a secret or a private address`] : [],
  };
}

/** A collected container as a unit: Syft's components, prefixed, and the unit's facts. */
function containerUnit(root, unit, collected, folder, remote) {
  const document = JSON.parse(readFileSync(path.join(folder, collected.file), "utf8"));
  const prefix = unit.bom_ref.replace(/^unit:/, "");
  const refs = new Map();
  // Syft's edges from the scanned image itself are the unit's (guide §6.6 step 6; Codex, K3 round 1).
  const scanned = document.metadata?.component?.["bom-ref"];
  if (typeof scanned === "string") refs.set(scanned, unit.bom_ref);
  const components = [];
  const located = new Map();
  for (const component of Array.isArray(document.components) ? document.components : []) {
    if (!component || typeof component !== "object" || component.type === "file") continue;
    const kept = { "bom-ref": `${prefix}:${component["bom-ref"] ?? components.length}` };
    if (typeof component["bom-ref"] === "string") refs.set(component["bom-ref"], kept["bom-ref"]);
    for (const field of KEPT_FIELDS) if (component[field] !== undefined) kept[field] = component[field];
    // Each location's layer, for the layer facts below (guide §6.3 step 7.4); not kept in the file.
    if (Array.isArray(component.properties)) located.set(kept["bom-ref"], component.properties);
    const properties = (Array.isArray(component.properties) ? component.properties : []).filter((entry) => entry && typeof entry.name === "string" && (KEPT_SYFT.has(entry.name) || LOCATION_PATH.test(entry.name)));
    if (properties.length > 0) kept.properties = properties;
    components.push(kept);
  }
  const edges = [];
  for (const entry of Array.isArray(document.dependencies) ? document.dependencies : []) {
    const from = refs.get(entry?.ref);
    const to = (Array.isArray(entry?.dependsOn) ? entry.dependsOn : []).map((ref) => refs.get(ref)).filter(Boolean);
    if (from && to.length > 0) edges.push({ ref: from, dependsOn: to });
  }
  const notes = [];
  const properties = [];
  if (unit.exposure) properties.push(prop("exposure", unit.exposure));
  // Route J gives `deployed` when no task ran: what ECS will start next (amendment 2026-12-04 §3.6, decision 24).
  const evidence = collected.evidence === "deployed" ? "deployed" : "running";
  properties.push(prop("evidence", evidence));
  if (evidence === "deployed") notes.push("read from what ECS will start next: no task of it ran when it was collected");
  const { source, why: sourceWhy } = checkedSource(unit, collected, remote);
  if (source) properties.push(prop("image_source", source));
  else if (sourceWhy) notes.push(`image_source left out: ${sourceWhy}`);
  const configured = collected.configured ?? "";
  // Only a reference the newest image check can read: a tag, on a public registry (lib/appsec/newest-image.ts `checkable`).
  // Any other host may be private, and names nothing the check can use (Codex, K3 round 1).
  if (source === "published") {
    if (configured && checkable(configured) && privateKinds(configured).length === 0) properties.push(prop("image_ref", configured));
    else notes.push("image_ref left out: the image was started by digest alone, or from a registry the newest image check does not read");
  }
  const { base, why, dockerfile } = source === "own" ? imageBase(root, unit, collected) : { base: null };
  if (base) properties.push(prop("image_base", base));
  else if (why) notes.push(`image_base left out: ${why}`);
  // A collection made before the layer facts were read has none of their inputs (Codex, K10 round 5).
  if (source === "own" && !collected.layers) notes.push("the layer facts left out: this collection has no image history: collect again");
  if (source === "own" && collected.layers) {
    const facts = layerFacts(collected.layers, dockerfile, folder);
    if (facts.why) notes.push(`the layer facts left out: ${facts.why}`);
    else {
      properties.push(...facts.properties);
      notes.push(...facts.notes);
      // The layer that added each package: base or a step of the person's (guide §4.1 origin_layer).
      for (const component of components) {
        const layer = originLayer(located.get(component["bom-ref"]), facts.order, facts.base);
        if (layer) (component.properties ??= []).push(prop("origin_layer", layer));
      }
    }
  }
  // A start command can carry a secret typed on the command line: one the privacy check flags is left out (guide §7; Codex, K3 round 1).
  const start = startCommand(collected.entrypoint, collected.cmd);
  if (start && privateKinds(start).length === 0) properties.push(prop("start_command", start));
  else if (start) notes.push("start_command left out: it holds something that looks like a secret or a private address");
  else if (collected.start_unknown) notes.push("start_command left out: the schedule has an input, which can change the command, and the skill does not read it");
  // A bundled JavaScript app compiles its npm packages into its own files, where an image scan does not see them (guide §6.7):
  // the lockfile's closure at the commit the image names, the app's own copies in the image kept, not added twice.
  if (collected.lock_file) {
    const lock = JSON.parse(readFileSync(path.join(folder, collected.lock_file), "utf8"));
    const present = new Map(components.filter(appCopy).map((component) => [`${component.name}@${component.version}`, component["bom-ref"]]));
    const added = lockComponents(prefix, lock, present);
    components.push(...added.components);
    edges.push(...added.edges);
    if (added.direct.length > 0) edges.push({ ref: unit.bom_ref, dependsOn: added.direct });
    if (!(Array.isArray(unit.dev_shipped) && unit.dev_shipped.length > 0)) notes.push(DEV_NOTE);
  } else if (collected.lock_error) {
    notes.push(`its lockfile was not added: ${collected.lock_error}`);
  } else if (components.some((component) => /^pkg:(?:npm\/|generic\/node@)/.test(component.purl ?? ""))) {
    notes.push("if this image bundles a JavaScript app, most of its npm packages are not in the scan: save the app's lockfile for this part (references/questions.md) and collect again (guide §6.7)");
  }
  // An image built here is named by its own id. No version is taken from the checkout's tag (decision 34).
  if (collected.image_id) notes.push("read from the image Docker holds on this machine: it was built here and has no registry digest, so its id names it");
  const digest = collected.image_id ?? String(collected.digest ?? "").split("@").pop();
  // From Syft's own components: the file keeps few of their properties.
  return { unit: { "bom-ref": unit.bom_ref, type: "container", name: unit.name, ...(digest ? { version: digest } : {}), properties, components }, edges, notes, programs: programsNoVersion(document.components) };
}

/**
 * A lockfile's packages as components, with `cybershield:source` of
 * `lockfile@<commit>` (guide §4.1), or `lockfile` for one read on a host that
 * is not the repository's at a commit (TA3), and their edges; a pair already in
 * `present` (the image scan has the app's copy) is not added again, and its
 * edges point at that component (guide §6.7 step 3).
 */
function lockComponents(prefix, lock, present = new Map()) {
  const refs = new Map(present);
  const components = [];
  // Where the packages come from (unit tree plan §15.2): the lockfile's path in the repository, or its name alone
  // when it was read on a host, whose folders are the host's own. Never an absolute path.
  const lockfile = lockfilePath(lock.lockfile);
  for (const pair of Object.keys(lock.edges).sort()) {
    if (present.has(pair)) continue;
    const [name, version] = pairOf(pair);
    const ref = `${prefix}:lock:${pair}`;
    refs.set(pair, ref);
    const properties = [prop("source", lock.commit ? `lockfile@${lock.commit}` : "lockfile"), ...(lockfile ? [prop("lockfile", lockfile)] : [])];
    components.push({ "bom-ref": ref, type: "library", name, version, purl: npmPurl(pair), properties });
  }
  const edges = [];
  for (const [pair, children] of Object.entries(lock.edges)) {
    const to = children.map((child) => refs.get(child)).filter(Boolean);
    if (refs.has(pair) && to.length > 0) edges.push({ ref: refs.get(pair), dependsOn: to });
  }
  return { components, edges, direct: lock.direct.map((pair) => refs.get(pair)).filter(Boolean) };
}

/**
 * A saved lockfile path as the file may carry it (guide §4.1 `cybershield:lockfile`): relative, inside the
 * repository, at most 300 characters. Anything else, or a closure saved before the path was kept, gives null.
 */
function lockfilePath(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 300) return null;
  if (value !== value.trim() || /[\u0000-\u001f\u007f]/.test(value)) return null;
  if (value.startsWith("/") || /^[A-Za-z]:/.test(value) || value.includes("\\")) return null;
  if (value.split("/").some((part) => part === "" || part === "." || part === "..")) return null;
  return value;
}

/** An npm component of the image that is the app's copy: one location in a node_modules tree that is no package manager's own (guide §6.7 step 3). */
function appCopy(component) {
  if (!String(component.purl ?? "").startsWith("pkg:npm/")) return false;
  const paths = (component.properties ?? []).filter((entry) => LOCATION_PATH.test(entry.name) && typeof entry.value === "string").map((entry) => entry.value);
  return paths.some((location) => location.includes("/node_modules/") && toolOf(location) === null);
}

/** A release file (decision 31): what its unit is, and is not. */
const RELEASE_NOTE = "read from a release file you named, not from anything that runs: its matches say what deploying this release would bring";
const UNVERIFIED_NOTE = "NOT VERIFIED: no checksum file of the release was given, so the file may not be the one the project published";

/**
 * A collected release file as a unit (route K): Syft's components,
 * prefixed, with evidence `release` and the tag as its version. A release
 * unit and a running unit of the same program stay two units (decision 34).
 */
function releaseUnit(unit, collected, folder) {
  const document = JSON.parse(readFileSync(path.join(folder, collected.file), "utf8"));
  const prefix = unit.bom_ref.replace(/^unit:/, "");
  const refs = new Map();
  const scanned = document.metadata?.component?.["bom-ref"];
  if (typeof scanned === "string") refs.set(scanned, unit.bom_ref);
  const components = [];
  for (const component of Array.isArray(document.components) ? document.components : []) {
    if (!component || typeof component !== "object" || component.type === "file") continue;
    const kept = { "bom-ref": `${prefix}:${component["bom-ref"] ?? components.length}` };
    if (typeof component["bom-ref"] === "string") refs.set(component["bom-ref"], kept["bom-ref"]);
    for (const field of KEPT_FIELDS) if (component[field] !== undefined) kept[field] = component[field];
    const properties = (Array.isArray(component.properties) ? component.properties : []).filter((entry) => entry && typeof entry.name === "string" && (KEPT_SYFT.has(entry.name) || LOCATION_PATH.test(entry.name)));
    if (properties.length > 0) kept.properties = properties;
    components.push(kept);
  }
  const edges = [];
  for (const entry of Array.isArray(document.dependencies) ? document.dependencies : []) {
    const from = refs.get(entry?.ref);
    const to = (Array.isArray(entry?.dependsOn) ? entry.dependsOn : []).map((ref) => refs.get(ref)).filter(Boolean);
    if (from && to.length > 0) edges.push({ ref: from, dependsOn: to });
  }
  const properties = [];
  if (unit.exposure) properties.push(prop("exposure", unit.exposure));
  properties.push(prop("evidence", "release"));
  const release = collected.release ?? {};
  const notes = [RELEASE_NOTE, ...(release.verified === true ? [`the file's SHA-256 is the one the release's checksum file gives (${String(release.sha256).slice(0, 12)}…)`] : [UNVERIFIED_NOTE])];
  return { unit: { "bom-ref": unit.bom_ref, type: "application", name: unit.name, version: unit.where.release.tag, properties, components }, edges, notes, programs: programsNoVersion(document.components) };
}

/**
 * The programs of a unit that Syft found in a file and that say no version
 * of their own (decision 33): a Go program built with no tag, as an image
 * built from a checkout is. By name, each once. The reader counts them as
 * "version unknown, not compared"; the summary names them, and offers a
 * release artifact, which gives the version.
 */
function programsNoVersion(components) {
  const names = new Set();
  for (const component of Array.isArray(components) ? components : []) {
    if (!component || typeof component !== "object") continue;
    const property = (name) => (component.properties ?? []).find((entry) => entry.name === name)?.value ?? "";
    const by = property("syft:package:foundBy");
    if (!/binary/.test(by) || typeof component.name !== "string") continue;
    // In a Go program, only its own module: Syft marks each entry with the program's main module, and a dependency
    // with no version is not the stack's program (Codex, RK4 round 3).
    if (/^go-module-binary/.test(by) && property("syft:metadata:mainModule") !== component.name) continue;
    const purl = String(component.purl ?? "");
    const versioned = purl.slice(purl.indexOf("/")).split(/[?#]/)[0].includes("@");
    // Syft's own word too: a program it gives a version, with a purl that has none, is not one of unknown version (Codex, RK4 round 4).
    const said = typeof component.version === "string" ? component.version.trim() : "";
    if (!versioned && (said === "" || /^(unknown|\(devel\))$/i.test(said))) names.add(component.name);
  }
  return [...names].sort();
}

/** One plain word for `cybershield:platform` (guide §4.1): `Vercel` → `vercel`; anything else is left out. */
const platformWord = (platform) => {
  const word = String(platform ?? "").trim().toLowerCase();
  return /^[a-z0-9][a-z0-9.-]{0,39}$/.test(word) ? word : null;
};

/** A collected application (route A): the production closure of its lockfile at the live commit. */
function applicationUnit(unit, collected, folder) {
  const lock = JSON.parse(readFileSync(path.join(folder, collected.file), "utf8"));
  const prefix = unit.bom_ref.replace(/^unit:/, "");
  const { components, edges, direct } = lockComponents(prefix, lock);
  const properties = [];
  if (unit.exposure) properties.push(prop("exposure", unit.exposure));
  // `declared`: read from a declaration, the lockfile, not from what runs (guide §4.4).
  properties.push(prop("evidence", "declared"));
  const platform = platformWord(unit.where?.platform);
  if (platform) properties.push(prop("platform", platform));
  return { unit: { "bom-ref": unit.bom_ref, type: "application", name: unit.name, ...(lock.commit ? { version: lock.commit } : {}), properties, components }, edges: [...edges, ...(direct.length > 0 ? [{ ref: unit.bom_ref, dependsOn: direct }] : [])] };
}

/** A collected host as a unit: its packages under one operating-system component, and its facts (guide §6.4). */
function hostUnit(unit, collected, folder) {
  const facts = JSON.parse(readFileSync(path.join(folder, collected.file), "utf8"));
  const prefix = unit.bom_ref.replace(/^unit:/, "");
  const used = new Set();
  const packages = facts.packages.map((pkg) => {
    // One ref per package, version and architecture: rpm lists a name once for each architecture, and a kernel once
    // for each installed version, in no fixed order. The version keeps each ref the same on every run (Codex, K4 round 4).
    const base = `${prefix}:${pkg.type}:${pkg.name}@${pkg.version}:${pkg.arch ?? ""}`;
    let ref = base;
    for (let n = 2; used.has(ref); n += 1) ref = `${base}#${n}`;
    used.add(ref);
    return { "bom-ref": ref, type: "library", name: pkg.name, version: pkg.version, purl: purlOf(pkg, facts.os) };
  });
  const os = osComponent(facts.os);
  // Guide §6.4: a host unit's exposure is `host`, whatever was answered: its packages are the host's own (Codex, K4 round 5).
  const properties = [prop("exposure", "host"), prop("evidence", "running")];
  if (facts.host_facts.os_release_lock) properties.push(prop("os_release_lock", facts.host_facts.os_release_lock));
  if (facts.host_facts.auto_update) properties.push(prop("auto_update", facts.host_facts.auto_update));
  if (facts.kernel) properties.push(prop("running_kernel", facts.kernel));
  return { "bom-ref": unit.bom_ref, type: "platform", name: unit.name, properties, components: [{ "bom-ref": `${prefix}:os`, type: "operating-system", name: os.name, version: os.version, components: packages }] };
}

/**
 * The edges with one entry for each ref, its targets in first-seen order and
 * each once: CycloneDX lists a ref's dependencies once, and a tool that reads
 * a second entry for the same ref may keep only one of them. A bundled app
 * gives the unit two (Syft's root edges and the lockfile's direct ones), and
 * an app copy the scan found gets the lockfile's edges beside Syft's.
 */
function mergedEdges(edges) {
  const merged = new Map();
  for (const { ref, dependsOn } of edges) {
    const targets = merged.get(ref) ?? new Set();
    for (const target of dependsOn) targets.add(target);
    merged.set(ref, targets);
  }
  return [...merged].map(([ref, targets]) => ({ ref, dependsOn: [...targets] }));
}

function notCollectedUnit(unit, entry) {
  const properties = [];
  const exposure = unit.kind === "host" ? "host" : unit.exposure;
  if (exposure) properties.push(prop("exposure", exposure));
  properties.push(prop("not_collected", `${entry.code} ${entry.reason}`));
  return { "bom-ref": unit.bom_ref, type: UNIT_TYPE[unit.kind] ?? "application", name: unit.name, properties, components: [] };
}

function main(argv) {
  const json = argv.includes("--json");
  const withoutLockfile = argv.includes("--without-lockfile");
  const rest = argv.filter((arg) => arg !== "--json" && arg !== "--without-lockfile");
  const at = rest.indexOf("--instance");
  const name = at === -1 ? null : rest[at + 1];
  if (!name || name.startsWith("--")) fail(USAGE);
  rest.splice(at, 2);
  const root = path.resolve(onlyArgument(rest, USAGE));
  const instance = loadInstance(root, name);
  const folder = path.join(root, FOLDER, "parts", recordName(instance));
  let collection;
  try {
    collection = JSON.parse(readFileSync(path.join(folder, "collection.json"), "utf8"));
  } catch {
    fail("No collection for this deployment target: run scripts/collect.mjs first.");
  }
  if (collection.parts !== partsKey(instance)) fail("The parts changed since the last collection: run scripts/probe.mjs and scripts/collect.mjs again first.");
  // Made under the saved declines as they are now (Codex, saved decline round 2).
  if ((collection.declines ?? "[]") !== declinesKey(instance)) fail("The saved declines (not_covered) changed since the last collection: run scripts/probe.mjs and scripts/collect.mjs again first.");
  // The collection made after the latest probe, and no other: an older one would describe what ran then (Codex, K3 round 1).
  let probe = null;
  try {
    probe = JSON.parse(readFileSync(path.join(root, FOLDER, "probes", `${recordName(instance)}.json`), "utf8"));
  } catch {
    probe = null;
  }
  if (!probe || collection.probe_at !== probe.at || typeof collection.at !== "string") fail("The collection is not the one made after the latest probe: run scripts/collect.mjs again first.");
  // A saved lockfile that was not added leaves the app's packages out: a file without them only on the person's word (Codex, K6 round 4).
  const lockless = instance.units.filter((unit) => collection.units?.[unit.name]?.status === "collected" && collection.units[unit.name].lock_error);
  if (lockless.length > 0 && !withoutLockfile) {
    // The last run's file goes too: it would pass for this run's (Codex, K6 round 5).
    rmSync(path.join(root, FOLDER, "out", `${recordName(instance)}.cdx.json`), { force: true });
    rmSync(path.join(root, FOLDER, "out", `${recordName(instance)}.build.json`), { force: true });
    fail([
      "No file written: the lockfile of these parts was not added, so the packages their app bundles would be missing:",
      ...lockless.map((unit) => `  - ${plain(redacted(unit.name))}: ${plain(redacted(collection.units[unit.name].lock_error))}`),
      "Fix that and run scripts/collect.mjs again. Or, if the person says to write the file without those packages, build with --without-lockfile.",
    ].join("\n"));
  }

  const remoteRead = run("git", ["-C", root, "config", "--get", "remote.origin.url"]);
  const remote = remoteRead.status === 0 ? remoteRead.stdout.trim() || null : null;
  const units = [];
  // A unit left out (a machine that is not the stack's server) is not in the file: neither a unit nor an edge to one.
  const inFile = instance.units.filter((unit) => collection.units?.[unit.name]?.status !== "left out");
  const dependencies = [{ ref: instance.bom_ref, dependsOn: inFile.map((unit) => unit.bom_ref) }];
  const summary = [];
  for (const unit of instance.units) {
    const entry = collection.units?.[unit.name] ?? { status: "not collected", code: "no_route", reason: "the collection has no result for it" };
    if (entry.status === "left out") {
      summary.push({ unit: unit.name, status: "left out", reason: entry.reason });
    } else if (entry.status === "collected" && unit.kind === "application" && unit.where?.release) {
      let release;
      try {
        release = releaseUnit(unit, entry, folder);
      } catch {
        fail(`The collected file of ${plain(unit.name)} cannot be read: run scripts/collect.mjs again.`);
      }
      units.push(release.unit);
      dependencies.push(...release.edges);
      const unknown = release.programs;
      summary.push({ unit: unit.name, status: "collected", step: stepOf(unit), packages: release.unit.components.filter((component) => typeof component.purl === "string").length, notes: release.notes, ...(unknown.length > 0 ? { version_unknown: unknown } : {}) });
    } else if (entry.status === "collected" && unit.kind === "application") {
      let app;
      try {
        app = applicationUnit(unit, entry, folder);
      } catch {
        fail(`The collected lockfile of ${plain(unit.name)} cannot be read: run scripts/collect.mjs again.`);
      }
      units.push(app.unit);
      dependencies.push(...app.edges);
      const onHost = typeof unit.where?.host === "string";
      const where = entry.from === "host" ? [HOST_PLATFORM_NOTE, HOST_FOLDER_NOTE, HOST_APP_NOTES[1], comparedNote(entry.compared)] : onHost ? [HOST_PLATFORM_NOTE, ...HOST_APP_NOTES] : stepOf(unit) === 3 ? [PLATFORM_NOTE, SOURCE_NOTE, ...(entry.checkout_moved ? [MOVED_NOTE] : [])] : [PLATFORM_NOTE];
      summary.push({ unit: unit.name, status: "collected", step: stepOf(unit), packages: app.unit.components.length, notes: [...(Array.isArray(unit.dev_shipped) && unit.dev_shipped.length > 0 ? [] : [DEV_NOTE]), ...where] });
    } else if (entry.status === "collected" && unit.kind === "host") {
      let host;
      try {
        host = hostUnit(unit, entry, folder);
      } catch {
        fail(`The collected packages of ${plain(unit.name)} cannot be read: run scripts/collect.mjs again.`);
      }
      units.push(host);
      summary.push({ unit: unit.name, status: "collected", step: stepOf(unit), packages: host.components[0].components.length, notes: [] });
    } else if (entry.status === "collected") {
      let built;
      try {
        built = containerUnit(root, unit, entry, folder, remote);
      } catch {
        fail(`The collected file of ${plain(unit.name)} cannot be read: run scripts/collect.mjs again.`);
      }
      units.push(built.unit);
      dependencies.push(...built.edges);
      const unknown = built.programs ?? [];
      summary.push({ unit: unit.name, status: "collected", step: stepOf(unit), packages: built.unit.components.filter((component) => typeof component.purl === "string").length, notes: built.notes, ...(unknown.length > 0 ? { version_unknown: unknown } : {}) });
    } else {
      units.push(notCollectedUnit(unit, entry));
      // The runtime note holds for every application on a host, collected or not (Codex, K17 round 2).
      summary.push({ unit: unit.name, status: "not collected", code: entry.code, reason: entry.reason, ...(unit.kind === "application" && typeof unit.where?.host === "string" ? { notes: [HOST_APP_NOTES[1]] } : {}) });
    }
  }

  // Nothing collected: no file, which the reader would refuse anyway; the gap report says why (design §5.15).
  if (!summary.some((entry) => entry.status === "collected" && entry.packages > 0)) {
    // The last run's file goes too: it would pass for this run's (Codex, K3 round 5).
    rmSync(path.join(root, FOLDER, "out", `${recordName(instance)}.cdx.json`), { force: true });
    rmSync(path.join(root, FOLDER, "out", `${recordName(instance)}.build.json`), { force: true });
    const shown = redacted(summary);
    // Each entry's notes too, as when a file is written (Codex, K17 round 4).
    // Nothing ran and nothing was a gap: the order of collection goes on (decision 32), and there is no gap to report.
    const gaps = shown.some((entry) => entry.status === "not collected");
    const next = gaps ? "Offer the gap report: node scripts/gap-report.mjs <repository> --target <name>" : "Nothing of the stack was there to collect. Next, by the order of collection: node scripts/steps.mjs <repository> --target <name>";
    console.log(json ? JSON.stringify({ file: null, units: shown }, null, 2) : ["No file written: no part was collected.", ...shown.flatMap((entry) => [`  - ${plain(entry.unit)}: ${entry.status === "collected" ? "no packages" : entry.status === "left out" ? `left out of the file: ${plain(entry.reason)}` : `not collected (${entry.code}): ${plain(entry.reason)}`}`, ...(entry.notes ?? []).map((note) => `      ${plain(note)}`)]), "", next].join("\n"));
    process.exitCode = 1;
    return;
  }
  const rootProperties = [];
  if (instance.environment) rootProperties.push(prop("environment", instance.environment));
  // The page fills the asset's application from it only while the asset has none (target-as-asset design §5.1).
  if (instance.application_label) rootProperties.push(prop("application_label", instance.application_label));
  // Only on the person's yes (design §5.4, question 9; guide §4.4).
  if (instance.data_kinds_in_file === true && Array.isArray(instance.data_kinds)) {
    for (const entry of instance.data_kinds) rootProperties.push(prop("data_kinds", entry.kind === "none" ? "none" : `${entry.kind}:${entry.where}`));
  }
  const release = skillRelease();
  const document = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      // When the parts were read, not when the file was written (guide §6.6 step 7).
      timestamp: collection.at,
      // The skill's own release, so a page that reads the file can say which one made it; nothing about the person or the stack.
      tools: { components: [{ type: "application", name: SKILL_NAME, ...(release ? { version: release } : {}) }, ...(collection.syft ? [{ type: "application", name: "syft", version: collection.syft }] : [])] },
      component: { "bom-ref": instance.bom_ref, type: "application", name: instance.address ?? instance.name, ...(rootProperties.length > 0 ? { properties: rootProperties } : {}) },
    },
    components: units,
    dependencies: mergedEdges(dependencies),
  };
  // The programs what runs gave with no version: `steps.mjs` reads them, and offers a release artifact (decision 32, step 2).
  const versionUnknown = [...new Set(summary.filter((entry) => entry.step === 1).flatMap((entry) => entry.version_unknown ?? []))].sort();
  // The file and, beside it, what it was built from: the collection's id and the file's hash, which upload.mjs checks (Codex, K5 round 1).
  const text = `${JSON.stringify(document, null, 2)}\n`;
  let target;
  try {
    target = writeInside(root, ["out", `${recordName(instance)}.cdx.json`], text);
    writeInside(root, ["out", `${recordName(instance)}.build.json`], `${JSON.stringify({ collection: collection.id, probe_at: collection.probe_at, answers: answersKey(instance), sha256: createHash("sha256").update(text).digest("hex"), ...(versionUnknown.length > 0 ? { version_unknown: versionUnknown } : {}) }, null, 2)}\n`);
  } catch (error) {
    fail(plain(error instanceof Error ? error.message : error));
  }
  const shown = redacted(summary);
  const relative = path.relative(root, target);
  // A file whose only read of the stack is its source says so in one line (amendment 2026-12-20 §2, step 3).
  // A server's own packages are not the stack: a host unit beside the source still leaves the program unlisted (Codex, RK2 round 1).
  const kindOf = new Map(instance.units.map((unit) => [unit.name, unit.kind]));
  const ofTheStack = summary.filter((entry) => entry.status === "collected" && entry.packages > 0 && kindOf.get(entry.unit) !== "host");
  const sourceOnly = ofTheStack.length > 0 && ofTheStack.every((entry) => entry.step === 3);
  // A machine that is not the stack's server (decisions 33 and 35): the environment is said, so a default is never silent.
  const notServer = summary.some((entry) => entry.status === "left out");
  const environment = notServer ? `Environment: ${instance.environment ?? "not set"}. This machine is not the stack's server${instance.environment === "development" ? ", so development is the default" : ""}; the person may change it (scripts/answers.mjs save).` : null;
  // Not when a release unit of this file already gives it.
  const offer = versionUnknown.length > 0 && !summary.some((entry) => entry.step === 2 && entry.status === "collected") ? `A release artifact can give ${versionUnknown.length === 1 ? "this program its version" : "these programs their versions"}, as a unit of its own: node scripts/steps.mjs <repository> --target <name>` : null;
  if (json) console.log(JSON.stringify({ file: relative, units: shown, ...(sourceOnly ? { program_not_listed: PROGRAM_NOT_LISTED } : {}), ...(versionUnknown.length > 0 ? { version_unknown: redacted(versionUnknown), ...(offer ? { offer: "release artifact" } : {}) } : {}), ...(notServer ? { environment: instance.environment ?? null } : {}) }, null, 2));
  else {
    const lines = [`Wrote ${plain(relative)}:`];
    for (const entry of shown) {
      lines.push(entry.status === "collected" ? `  - ${plain(entry.unit)}: ${counted(entry.packages, "package")}, from step ${entry.step}, ${STEP_WORDS[entry.step]}`
        : entry.status === "left out" ? `  - ${plain(entry.unit)}: left out of the file: ${plain(entry.reason)}`
        : `  - ${plain(entry.unit)}: not collected (${entry.code}): ${plain(entry.reason)}`);
      for (const note of entry.notes ?? []) lines.push(`      ${plain(note)}`);
      // By its module or package name: the page counts it as "Version unknown, not compared" (decision 33).
      for (const program of entry.version_unknown ?? []) lines.push(`      program ${plain(program)}: version unknown, not compared`);
    }
    if (sourceOnly) lines.push("", PROGRAM_NOT_LISTED);
    if (offer) lines.push("", offer);
    if (environment) lines.push("", environment);
    lines.push("", "Next: run scripts/check.mjs and scripts/privacy.mjs on this file.");
    console.log(lines.join("\n"));
  }
}

main(targetArgs(process.argv.slice(2), USAGE));
