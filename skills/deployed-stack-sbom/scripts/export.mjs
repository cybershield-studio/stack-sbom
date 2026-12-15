#!/usr/bin/env node
/**
 * The standard copy: one plain CycloneDX file for each unit, with no
 * CyberShield property and no private value (export design §3, §4). It is
 * what Grype and other tools read. The full file stays what AppSec Watch
 * reads; this copy is never uploaded.
 *
 *   node scripts/export.mjs <repository> --target <name> [--names keep|neutral] [--json]
 *   node scripts/export.mjs --file <inventory.cdx.json> --out <folder> [--names keep|neutral] [--json]
 *
 * The first form reads `.deployed-stack-sbom/out/<instance>.cdx.json` and
 * writes `.deployed-stack-sbom/export/<instance>/`. The second reads any
 * asset inventory and writes to the folder named (the comparison scripts).
 *
 * - An allow-list (`ALLOWED`): only the fields it names are written. A field
 *   added to the full file later is left out until someone adds it here.
 * - A package whose written fields the privacy check flags is left out and
 *   listed in `index.json` with its path and kind (design decision 20).
 * - The four checks run before anything is written: no property; the privacy
 *   check finds nothing; the reader finds the same packages in each unit of
 *   the full file and in its file; the index's counts are the reader's. A
 *   failed check writes nothing and removes the last export, so a stale copy
 *   is never picked up.
 *
 * Prints counts and unit names. Never a package's name, version or purl.
 *
 * Exit: 0 written and checked, 1 a check refused it, 2 a usage or read error.
 */

import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { MAX_BYTES, UNIT_KIND_LABEL, readAssetInventory, shrinkInventory, unitKind } from "./reader.mjs";
import { findPrivate, privateKinds } from "./private-values.mjs";
import { counted, fail, plain, redacted } from "./cli.mjs";
import { folderInside, writeInside } from "./files.mjs";
import { targetArgs } from "./cli.mjs";

const USAGE = [
  "Usage: node scripts/export.mjs <repository> --target <name> [--names keep|neutral] [--json]",
  "       node scripts/export.mjs --file <inventory.cdx.json> --out <folder> [--names keep|neutral] [--json]",
].join("\n");

/** What the export writes (design §3.1). Nothing else reaches a file. */
export const ALLOWED = {
  document: ["bomFormat", "specVersion", "serialNumber", "version", "metadata", "components"],
  metadata: ["timestamp", "tools", "component"],
  tool: ["type", "name", "version"],
  unit: ["type", "name", "version"],
  os: ["type", "name", "version"],
  package: ["bom-ref", "type", "name", "group", "version", "purl", "cpe", "licenses", "hashes"],
  license: ["id", "name"],
  hash: ["alg", "content"],
  qualifiers: ["arch", "distro", "upstream", "epoch"],
};

/**
 * Said every time the standard copy is made (export design §5), word for
 * word: the script prints them so the agent never words them itself. The
 * test holds them equal to the design's.
 */
export const STANDARD_COPY_SENTENCES = [
  "These files list every package and version you run. That list is still sensitive. Send it only to a tool you run or trust.",
  "A tool can pass the list on. Dependency-Track's outside analyzers (OSS Index, Snyk) send it to those companies when they are switched on.",
  "AppSec Watch cannot use these files as it uses the full file: the parts of your stack and their facts are not in them.",
];

/** A unit's version is written only when it is an image digest or a commit (design decision 6). */
const UNIT_VERSION = /^(?:sha256:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{64})$/;

const isRecord = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const text = (value) => (typeof value === "string" && value.trim() !== "" ? value : null);

/**
 * The purl with only the allowed qualifiers and no subpath. Only the part
 * after `?` is rewritten, its pairs kept in their order: a purl with no
 * subpath and no other qualifier comes out as it went in.
 */
export function cleanPurl(purl) {
  const hash = purl.indexOf("#");
  const body = hash === -1 ? purl : purl.slice(0, hash);
  const question = body.indexOf("?");
  if (question === -1) return body;
  const kept = body.slice(question + 1).split("&").filter((pair) => ALLOWED.qualifiers.includes(pair.split("=", 1)[0].toLowerCase()));
  return kept.length > 0 ? `${body.slice(0, question)}?${kept.join("&")}` : body.slice(0, question);
}

/** The value of one qualifier of a purl, decoded; null when absent. */
function qualifier(purl, key) {
  const body = purl.split("#", 1)[0];
  const question = body.indexOf("?");
  if (question === -1) return null;
  for (const pair of body.slice(question + 1).split("&")) {
    const equals = pair.indexOf("=");
    if (equals !== -1 && pair.slice(0, equals).toLowerCase() === key) {
      try {
        return decodeURIComponent(pair.slice(equals + 1));
      } catch {
        return pair.slice(equals + 1);
      }
    }
  }
  return null;
}

// ── Grype's distribution (moved from app_stack/compare/compare_grype.py) ──

const GRYPE_DISTRO = { amazonlinux: "amazonlinux", amzn: "amazonlinux", debian: "debian", ubuntu: "ubuntu", alpine: "alpine", rhel: "rhel", redhat: "rhel" };

/** Grype's release: Alpine and Ubuntu by major.minor (3.24, 22.04), Debian and Amazon Linux by major (13, 2023). */
const release = (distro, version) => {
  const parts = version.split(".");
  return distro === "alpine" || distro === "ubuntu" ? parts.slice(0, 2).join(".") : parts[0];
};

/** `--distro` for Grype: from a package's `distro` qualifier first (amzn-2023, debian-13.7), else the OS component. Null when neither names one Grype knows. */
export function grypeDistro(purls, os) {
  for (const purl of purls) {
    const match = /^([a-z]+)-(\d+(?:\.\d+)*)/.exec((qualifier(purl, "distro") ?? "").toLowerCase());
    if (match && Object.hasOwn(GRYPE_DISTRO, match[1])) {
      const name = GRYPE_DISTRO[match[1]];
      return `${name}:${release(name, match[2])}`;
    }
  }
  if (os) {
    const name = Object.hasOwn(GRYPE_DISTRO, (text(os.name) ?? "").toLowerCase()) ? GRYPE_DISTRO[os.name.toLowerCase()] : null;
    const match = /(\d+(?:\.\d+)*)/.exec(text(os.version) ?? "");
    if (name && match) return `${name}:${release(name, match[1])}`;
  }
  return null;
}

// ── The allow-list ─────────────────────────────────────────────────────────

function pick(value, keys) {
  const out = {};
  for (const key of keys) if (text(value?.[key]) !== null) out[key] = value[key];
  return out;
}

function licensesOf(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const entry of value) {
    if (!isRecord(entry)) continue;
    if (text(entry.expression) !== null) out.push({ expression: entry.expression });
    else if (isRecord(entry.license)) {
      const license = pick(entry.license, ALLOWED.license);
      if (Object.keys(license).length > 0) out.push({ license });
    }
  }
  return out;
}

function packageOf(component, ref) {
  const out = { "bom-ref": ref, ...pick(component, ["type", "name", "group", "version", "cpe"]) };
  if (text(component.purl) !== null) out.purl = cleanPurl(component.purl.trim());
  const licenses = licensesOf(component.licenses);
  if (licenses.length > 0) out.licenses = licenses;
  const hashes = Array.isArray(component.hashes) ? component.hashes.filter(isRecord).map((hash) => pick(hash, ALLOWED.hash)).filter((hash) => hash.alg && hash.content) : [];
  if (hashes.length > 0) out.hashes = hashes;
  // In the allow-list's order, so two runs write the same bytes.
  return Object.fromEntries(ALLOWED.package.filter((key) => key in out).map((key) => [key, out[key]]));
}

/** Every component under `list`, at any depth, in document order, with its path: the reader's unit rule (guide §3.2). */
function* walk(list, base) {
  if (!Array.isArray(list)) return;
  for (let index = 0; index < list.length; index += 1) {
    const component = list[index];
    if (!isRecord(component)) continue;
    const where = `${base}[${index}]`;
    yield { component, where };
    yield* walk(component.components, `${where}.components`);
  }
}

/** The units as the reader groups them: the root's loose packages first, then each top-level component with a `components` list. */
function rawUnits(document) {
  const top = Array.isArray(document.components) ? document.components : [];
  const root = { head: isRecord(document.metadata?.component) ? document.metadata.component : {}, where: "$.metadata.component", members: [], root: true };
  const units = [];
  top.forEach((component, index) => {
    if (!isRecord(component)) return;
    const where = `$.components[${index}]`;
    if (!Array.isArray(component.components)) root.members.push({ component, where });
    else units.push({ head: component, where, members: [{ component, where, self: true }, ...walk(component.components, `${where}.components`)], root: false });
  });
  return { root, units };
}

/** The reader's facts of a package that decide a match (design §4, check 3). */
const matchKey = (entry) => JSON.stringify([entry.type, entry.namespace, entry.name, entry.version, entry.arch, entry.distro, entry.upstream, entry.epoch]);

/** The reader's result on a text, shrunk first when over its size limit, as the upload does. */
function read(textIn) {
  let input = textIn;
  if (Buffer.byteLength(input, "utf8") > MAX_BYTES) {
    const shrunk = shrinkInventory(input);
    if (shrunk.status !== "shrunk") return { ok: false, problems: [{ title: "The file could not be made smaller to read", where: "", hint: "" }] };
    input = shrunk.text;
  }
  return readAssetInventory(input);
}

const sorted = (keys) => [...keys].sort();
const sameList = (a, b) => a.length === b.length && a.every((value, index) => value === b[index]);

/** A file name from a unit's name: letters, digits, dot, dash, underscore. */
const slug = (name) => name.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[_.]+|_+$/g, "") || "unit";

/**
 * @typedef {{ path: string, kind: string }} Place
 * @typedef {{ check: string, message: string, places?: Place[], problems?: { title: string }[] }} Refusal
 * @typedef {{ name: string, ref: string, kind: string, file: string | null, distro: string | null, packages: number, left_out: number, reason?: string }} IndexRow
 * @typedef {{ ok: true, files: { file: string, text: string }[], index: IndexRow[], leftOut: { unit: string, places: Place[] }[] }} Exported
 */

/**
 * The export of one asset inventory, in memory, checked (design §3, §4).
 * Writes nothing.
 * @param {string} inputText
 * @param {{ names?: "keep" | "neutral" }} [options]
 * @returns {Exported | { ok: false, refusal: Refusal }}
 */
export function exportInventory(inputText, { names = "keep" } = {}) {
  let document;
  try {
    document = JSON.parse(inputText.charCodeAt(0) === 0xfeff ? inputText.slice(1) : inputText);
  } catch {
    return { ok: false, refusal: { check: "read", message: "The file is not JSON." } };
  }
  const full = read(inputText);
  if (!full.ok) return { ok: false, refusal: { check: "read", message: "AppSec Watch's reader refuses the full file, so the export cannot be checked. Run scripts/check.mjs on it.", problems: full.problems } };

  const { root, units: tops } = rawUnits(document);
  const readerUnits = full.summary.units;
  const hasRoot = readerUnits.length === tops.length + 1;
  if (readerUnits.length !== tops.length + (hasRoot ? 1 : 0)) return { ok: false, refusal: { check: "read", message: "The units the export finds are not the reader's." } };
  const units = (hasRoot ? [root, ...tops] : tops).map((unit, index) => ({ ...unit, reader: readerUnits[index], at: index }));

  // The reader's packages of each unit in the full file, without the product it reads from `image_ref` (design §4).
  const expected = units.map(() => []);
  for (const entry of full.entries) if (entry.from_image === undefined) expected[entry.unit].push(entry);

  // Names (design §3.2).
  const flaggedNames = [];
  units.forEach((unit, index) => {
    unit.name = names === "neutral" ? `unit-${index + 1}` : unit.root ? "root" : text(unit.head.name) ?? `unit-${index + 1}`;
    if (names === "keep" && !unit.root && privateKinds(unit.name).length > 0) flaggedNames.push({ path: `${unit.where}.name`, kind: privateKinds(unit.name).join(", ") });
  });
  if (flaggedNames.length > 0) {
    return { ok: false, refusal: { check: "names", message: "A unit's name looks private, so it is not written. Run the export again with --names neutral: the units are then named unit-1, unit-2, and index.json, which stays on this machine, says which is which.", places: flaggedNames } };
  }

  const tools = Array.isArray(document.metadata?.tools?.components) ? document.metadata.tools.components.filter(isRecord).map((tool) => pick(tool, ALLOWED.tool)) : [];
  const used = new Set();
  const leftOut = [];
  const files = [];
  const index = [];
  for (const unit of units) {
    const os = unit.members.find(({ component, self }) => !self && component.type === "operating-system")?.component ?? null;
    const packages = [];
    const leftHere = [];
    for (const { component, where, self } of unit.members) {
      // The operating system is a package too when it carries a purl: the reader counts it.
      if ((component === os && text(component.purl) === null) || component.type === "file") continue;
      // The unit itself is a package only when it carries a purl, as the reader reads it.
      if (self && text(component.purl) === null) continue;
      const written = packageOf(component, `component-${packages.length + 1}`);
      const hits = findPrivate(written);
      if (hits.length > 0) {
        leftHere.push({ purl: text(component.purl)?.trim() ?? null, places: hits.map((hit) => ({ path: `${where}${hit.path.slice(1)}`, kind: hit.kind })) });
        continue;
      }
      packages.push(written);
    }
    // The reader's count without the packages left out (design §3.1): those, and only those, leave the full file's side.
    const keys = [...expected[unit.at]];
    for (const gone of leftHere) {
      const at = gone.purl === null ? -1 : keys.findIndex((entry) => entry.purl === gone.purl);
      if (at !== -1) keys.splice(at, 1);
    }
    leftOut.push(...leftHere.map((gone) => ({ unit: unit.name, places: gone.places })));
    const row = {
      name: unit.name,
      ref: text(unit.head["bom-ref"]) ?? (unit.root ? "root" : unit.where),
      kind: UNIT_KIND_LABEL[unitKind(unit.reader)],
      file: null,
      distro: null,
      packages: keys.length,
      left_out: leftHere.length,
    };
    unit.expected = keys;
    if (keys.length === 0) {
      row.reason = unit.reader.not_collected ? `not collected (${unit.reader.not_collected.code})` : leftHere.length > 0 ? "every package left out" : "no packages";
      index.push(row);
      continue;
    }
    let file = `${slug(unit.name)}.cdx.json`;
    for (let n = 2; used.has(file.toLowerCase()); n += 1) file = `${slug(unit.name)}_${n}.cdx.json`;
    used.add(file.toLowerCase());
    const head = { ...pick(unit.head, ["type"]), name: unit.name };
    if (!head.type) head.type = "application";
    if (UNIT_VERSION.test(text(unit.head.version) ?? "")) head.version = unit.head.version;
    const osWritten = os ? pick(os, ALLOWED.os) : null;
    const unitDocument = {
      bomFormat: "CycloneDX",
      specVersion: text(document.specVersion) ?? "1.6",
      serialNumber: `urn:uuid:${randomUUID()}`,
      version: 1,
      metadata: {
        ...(text(document.metadata?.timestamp) ? { timestamp: document.metadata.timestamp } : {}),
        ...(tools.length > 0 ? { tools: { components: tools } } : {}),
        component: head,
      },
      components: [...(osWritten ? [osWritten] : []), ...packages],
    };
    row.file = file;
    row.distro = grypeDistro(packages.map((pkg) => pkg.purl).filter(Boolean), osWritten);
    files.push({ file, text: `${JSON.stringify(unitDocument, null, 1)}\n`, unit, document: unitDocument });
    index.push(row);
  }

  // The four checks (design §4), on what would be written.
  for (const { file, text: written, unit, document: unitDocument } of files) {
    const properties = [];
    for (const { value, where } of everyObject(unitDocument)) if (Object.hasOwn(value, "properties")) properties.push({ path: `${where}.properties`, kind: "property" });
    if (properties.length > 0) return refusal("1. no property", `${file} would carry a property.`, properties);
    const hits = findPrivate(unitDocument);
    if (hits.length > 0) return refusal("2. privacy check", `The privacy check flags ${file}.`, hits.map((hit) => ({ path: `${file} ${hit.path}`, kind: hit.kind })));
    const match = matchProblem(unit.expected, written);
    if (match.problem) return refusal("3. match unchanged", `In ${file}, ${match.problem} than in the unit ${unit.name} of the full file.`, []);
    const row = index.find((entry) => entry.file === file);
    if (row.packages !== match.count) return refusal("4. counts", `The index's count for ${file} is not the reader's.`, []);
  }
  return { ok: true, files: files.map(({ file, text: written }) => ({ file, text: written })), index, leftOut };
}

/**
 * Check 3 (design §4): the reader's packages in `written` against the
 * `expected` entries of its unit in the full file, as a multiset, `arch`
 * included. `problem` is null when they are the same; `count` is the
 * reader's package count of `written` (check 4).
 */
export function matchProblem(expected, written) {
  const mine = read(written);
  if (!mine.ok) return { problem: "AppSec Watch's reader refuses the file", count: 0 };
  if (mine.entries.some((entry) => entry.from_image !== undefined)) return { problem: "the reader finds a product it does not find", count: mine.summary.packages };
  if (!sameList(sorted(mine.entries.map(matchKey)), sorted(expected.map(matchKey)))) return { problem: "the reader finds other packages", count: mine.summary.packages };
  return { problem: null, count: mine.summary.packages };
}

/** @returns {{ ok: false, refusal: Refusal }} */
function refusal(check, message, places) {
  return { ok: false, refusal: { check, message, places } };
}

/** Every object in a document, with its path. */
function* everyObject(value, where = "$") {
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) yield* everyObject(value[index], `${where}[${index}]`);
  } else if (isRecord(value)) {
    yield { value, where };
    for (const [key, inner] of Object.entries(value)) yield* everyObject(inner, `${where}.${key}`);
  }
}

/** The Grype command for one file (design §3.3). The path is quoted when it holds anything but plain characters. */
export function grypeCommand(file, distro) {
  const shell = (value) => (/^[A-Za-z0-9_./:@-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`);
  return `grype ${shell(`sbom:${file}`)}${distro ? ` --distro ${distro}` : ""}`;
}

// ── Writing ────────────────────────────────────────────────────────────────

/** The files the last export wrote in `folder`, from its index: only those are removed, never a file the export did not write. */
function lastFiles(folder) {
  try {
    const index = JSON.parse(readFileSync(path.join(folder, "index.json"), "utf8"));
    return (Array.isArray(index?.units) ? index.units : []).map((unit) => unit?.file).filter((file) => typeof file === "string" && /^[A-Za-z0-9._-]+\.cdx\.json$/.test(file));
  } catch {
    return [];
  }
}

function clear(folder) {
  for (const file of lastFiles(folder)) rmSync(path.join(folder, file), { force: true });
  rmSync(path.join(folder, "index.json"), { force: true });
}

/**
 * `.deployed-stack-sbom/<parts>` in `root` when every step of it is a
 * folder, not a link; otherwise null. A refusal clears only such a folder:
 * through a link it would remove files outside the skill's folder.
 */
export function ownFolder(root, parts) {
  let current = root;
  for (const part of [".deployed-stack-sbom", ...parts]) {
    current = path.join(current, part);
    try {
      if (!lstatSync(current).isDirectory()) return null;
    } catch {
      return null;
    }
  }
  return current;
}

/** The last standard copy of an app instance, removed (`repeat.mjs`, before its new build): only from the skill's own folder. */
export function clearExport(root, record) {
  clearLast(root, ["export", record], null);
}

/** The last export's files, removed: in the repository only from the skill's own folder; in the file form from the folder named. */
function clearLast(root, parts, folder) {
  const target = root ? ownFolder(root, parts) : existsSync(folder) ? folder : null;
  if (target) clear(target);
}

function parseArgs(argv) {
  const out = { json: false, names: "keep", instance: null, file: null, out: null, positional: [] };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const value = () => {
      const next = argv[index + 1];
      if (next === undefined || next.startsWith("--")) fail(USAGE);
      index += 1;
      return next;
    };
    if (arg === "--json") out.json = true;
    else if (arg === "--names") out.names = value();
    else if (arg === "--instance") out.instance = value();
    else if (arg === "--file") out.file = value();
    else if (arg === "--out") out.out = value();
    else if (arg.startsWith("-")) fail(USAGE);
    else out.positional.push(arg);
  }
  if (!["keep", "neutral"].includes(out.names)) fail(USAGE);
  const repositoryForm = out.positional.length === 1 && out.instance && !out.file && !out.out;
  const fileForm = out.positional.length === 0 && out.file && out.out && !out.instance;
  if (!repositoryForm && !fileForm) fail(USAGE);
  return out;
}

async function main(argv) {
  const args = parseArgs(argv);
  let input;
  let folder;
  let shownFolder;
  let root = null;
  let parts = null;
  if (args.file) {
    folder = path.resolve(args.out);
    shownFolder = args.out;
    try {
      input = readFileSync(args.file, "utf8");
    } catch (error) {
      clearLast(null, null, folder);
      fail(`Cannot read ${plain(args.file)}: ${plain(error instanceof Error ? error.message : error)}`);
    }
  } else {
    // Imported here: session.mjs reads the saved answers, which the file form does not need.
    const { loadInstance, recordName } = await import("./session.mjs");
    root = path.resolve(args.positional[0]);
    const instance = loadInstance(root, args.instance);
    const record = recordName(instance);
    parts = ["export", record];
    folder = path.join(root, ".deployed-stack-sbom", ...parts);
    try {
      input = readFileSync(path.join(root, ".deployed-stack-sbom", "out", `${record}.cdx.json`), "utf8");
    } catch {
      // The last export would pass for this file's.
      clearLast(root, parts, folder);
      fail("No built file for this deployment target: run scripts/build.mjs first.");
    }
    // From the repository, as every command the skill prints.
    shownFolder = path.join(".deployed-stack-sbom", ...parts);
  }

  const result = exportInventory(input, { names: args.names });
  if (!result.ok) {
    // A failed export leaves no export behind: the last one would pass for this run's.
    clearLast(root, parts, folder);
    const out = { written: false, ...result.refusal };
    if (args.json) console.log(JSON.stringify(redacted(out), null, 2));
    else {
      const lines = [`Not written: ${plain(result.refusal.message)}`, `  Check: ${plain(result.refusal.check)}`];
      for (const place of (result.refusal.places ?? []).slice(0, 50)) lines.push(`  ${plain(place.path)}: ${plain(place.kind)}`);
      for (const problem of (result.refusal.problems ?? []).slice(0, 10)) lines.push(`  - ${plain(redacted(problem.title))}`);
      console.log(lines.join("\n"));
    }
    process.exitCode = result.refusal.check === "read" ? 2 : 1;
    return;
  }

  const index = {
    about: "The standard copy of one asset inventory: one CycloneDX file for each unit, with no CyberShield property and no private value (deployed-stack-sbom, scripts/export.mjs). The package list is still sensitive. This index stays on this machine: it maps each file to its unit in the full file.",
    names: args.names,
    units: result.index.map((row) => ({ ...row, ...(row.file ? { grype: grypeCommand(path.join(shownFolder, row.file), row.distro) } : {}) })),
    left_out: result.leftOut,
  };
  try {
    if (root) {
      folderInside(root, parts);
      clear(folder);
      // The index first: a run stopped part way leaves files the next run's clear finds in it.
      writeInside(root, [...parts, "index.json"], `${JSON.stringify(index, null, 2)}\n`);
      for (const { file, text: written } of result.files) writeInside(root, [...parts, file], written);
    } else {
      mkdirSync(folder, { recursive: true });
      clear(folder);
      for (const { file, text: written } of [{ file: "index.json", text: `${JSON.stringify(index, null, 2)}\n` }, ...result.files]) {
        // A name no one can guess, made new: a link left at the path is never followed.
        const temporary = path.join(folder, `.${file}.${randomUUID()}.tmp`);
        writeFileSync(temporary, written, { flag: "wx" });
        renameSync(temporary, path.join(folder, file));
      }
    }
  } catch (error) {
    clearLast(root, parts, folder);
    fail(`Nothing written: ${plain(error instanceof Error ? error.message : error)}`);
  }

  const out = { written: true, folder: shownFolder, names: args.names, units: index.units, left_out: result.leftOut.length, checks: ["no property", "privacy check: nothing found", "match unchanged", "counts equal"] };
  if (args.json) {
    console.log(JSON.stringify(redacted({ ...out, left_out: result.leftOut, say: STANDARD_COPY_SENTENCES }), null, 2));
    return;
  }
  const lines = [`Standard copy written: ${plain(shownFolder)}/`];
  for (const unit of index.units) {
    const name = plain(redacted(unit.name));
    if (!unit.file) lines.push(`  - ${name}: no file (${plain(unit.reason)})`);
    else lines.push(`  - ${name}: ${counted(unit.packages, "package")} → ${plain(unit.file)}${unit.distro ? ` (Grype distro ${plain(unit.distro)})` : ""}${unit.left_out ? `, ${unit.left_out} left out` : ""}`);
  }
  if (result.leftOut.length > 0) lines.push("", `Left out: ${result.leftOut.length} package(s) whose name or details look private. Their paths in the full file are in index.json; no public advisory names them.`);
  lines.push("", "Checks passed: no property, the privacy check found nothing, the reader finds the same packages, the counts match.", "", "Grype, one command per file:");
  for (const unit of index.units) if (unit.grype) lines.push(`  ${plain(unit.grype)}`);
  lines.push("", ...STANDARD_COPY_SENTENCES);
  console.log(lines.join("\n"));
}

// Run as a command; imported (by grype.mjs and the tests), it only gives its functions.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) await main(targetArgs(process.argv.slice(2), USAGE));
