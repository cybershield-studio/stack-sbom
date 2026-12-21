#!/usr/bin/env node
/**
 * Would AppSec Watch accept this CycloneDX file, and what does it hold?
 *
 *   node scripts/check.mjs <file> [--json]
 *
 * The answer is the upload's own: `reader.mjs` is the AppSec Watch reader,
 * bundled. A file over the reader's size limit is first made smaller the way
 * the upload makes it smaller, so the counts are the ones the page shows.
 *
 * Prints counts, unit names and problems. Never a package's name, version or
 * package URL: the person's agent reads this output, not the file.
 *
 * Exit: 0 accepted, 1 refused, 2 a usage or read error.
 */

import { readFileSync, statSync } from "node:fs";
import {
  MAX_BYTES,
  MAX_SHRINK_INPUT_BYTES,
  MAX_SHRINK_VALUES,
  PROBLEMS_SHOWN,
  UNIT_KIND_LABEL,
  coverageRows,
  formatBytes,
  jsonOpenings,
  notCheckedRows,
  readAssetInventory,
  shrinkInventory,
  unitKind,
} from "./reader.mjs";
import { findPrivate, privateKinds } from "./private-values.mjs";
import { counted, fail, onlyArgument, plain } from "./cli.mjs";

const USAGE = "Usage: node scripts/check.mjs <file> [--json]";


/** Text from the file, made safe for a terminal: no control characters, which could move the cursor or hide a line. */

/** The file as the upload reads it: shrunk when over MAX_BYTES, as the upload dialog and the API do. */
function prepare(bytes) {
  const text = bytes.toString("utf8");
  if (bytes.length <= MAX_BYTES) return { text, shrink: null };
  const shrunk = shrinkInventory(text);
  // Not CycloneDX JSON: the upload sends it as chosen, and the reader refuses it for its size.
  if (shrunk.status !== "shrunk") return { text, shrink: { status: "unreadable", before: bytes.length } };
  const { emptiedFiles, removedProperties, removedLinks } = shrunk;
  return { text: shrunk.text, shrink: { status: "shrunk", before: bytes.length, after: shrunk.bytes, emptiedFiles, removedProperties, removedLinks } };
}

/** A file the upload refuses before the reader sees it. */
function refusedFirst(file, size, where, hint = "Scan one image or host per file.") {
  return { file, bytes: size, shrink: null, accepted: false, problems: [{ title: "The file is too large", where, hint }], problemCount: 1 };
}

/** Whether the file the reader read holds anything the privacy check flags. One that is not JSON may: its parse error can quote it. */
function mayHoldPrivate(text) {
  try {
    return findPrivate(JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text)).length > 0;
  } catch {
    return true;
  }
}

const HIDDEN = "run scripts/privacy.mjs";

/**
 * The report with file text the privacy check would flag hidden: a unit
 * name, an exposure or a problem's text comes from the file, and a secret
 * there must not reach the agent either (Codex, K1 round 3). Each string is
 * checked whole. A problem's location is clipped by the reader, and a clipped
 * secret no longer looks like one (Codex, K1 round 4): when the file holds
 * any private value, a location keeps only the part before the file's own
 * text, which starts at its first quote. The file path is the person's own
 * and stays.
 */
function redacted(out, privateFile) {
  const hide = (value) => {
    if (typeof value === "string") {
      const kinds = privateKinds(value);
      return kinds.length > 0 ? `[hidden: ${kinds.join(", ")}; ${HIDDEN}]` : value;
    }
    if (Array.isArray(value)) return value.map(hide);
    if (value !== null && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, hide(inner)]));
    return value;
  };
  const shown = hide(out);
  if (privateFile) {
    shown.problems = shown.problems.map((problem) => {
      const quote = problem.where?.indexOf('"') ?? -1;
      return quote === -1 ? problem : { ...problem, where: `${problem.where.slice(0, quote)}[hidden: the file holds private values; ${HIDDEN}]` };
    });
  }
  return { ...shown, file: out.file };
}

/** The report, as one object: the `--json` output, and what the plain text is written from. */
function report(file, bytes) {
  // The API upload's own guard (lib/appsec/api-upload.ts `shrunkFile`): the heap a parse takes follows the values.
  if (bytes.length > MAX_BYTES && jsonOpenings(bytes) > MAX_SHRINK_VALUES) {
    return refusedFirst(file, bytes.length, `more than ${MAX_SHRINK_VALUES.toLocaleString("en-US")} JSON objects and arrays`,
      "The API upload refuses it before it makes the file smaller. The upload dialog in the browser does not count them. Scan one image or host per file.");
  }
  const { text, shrink } = prepare(bytes);
  const result = readAssetInventory(text);
  const base = { file, bytes: bytes.length, shrink, accepted: result.ok, problems: result.problems, problemCount: result.problemCount, privateFile: mayHoldPrivate(text) };
  if (!result.ok) return base;
  const { summary } = result;
  return {
    ...base,
    components: summary.components,
    packages: summary.packages,
    notChecked: summary.skipped,
    units: summary.units.map((unit) => ({
      name: unit.name,
      kind: UNIT_KIND_LABEL[unitKind(unit)],
      os: unit.os,
      exposure: unit.exposure,
      packages: unit.packages,
      notChecked: unit.skipped ?? 0,
      // As the asset page shows it (AppSec Watch design §27).
      notCollected: unit.not_collected ?? null,
      evidence: unit.evidence ?? null,
    })),
    coverage: [...coverageRows(summary.ecosystems), ...notCheckedRows(summary)].map(({ label, compared, source, count }) => ({ label, compared, source, count })),
  };
}

function printText(out) {
  const lines = [`File: ${plain(out.file)} (${formatBytes(out.bytes)})`];
  if (out.shrink?.status === "shrunk") {
    lines.push(
      `Over ${formatBytes(MAX_BYTES)}, so it was made smaller first, as the upload does: ${formatBytes(out.shrink.before)} → ${formatBytes(out.shrink.after)}.`,
      `  Left out: ${out.shrink.emptiedFiles} file entries, ${out.shrink.removedProperties} scanner details the reader does not read. Every package stays.`,
    );
  } else if (out.shrink?.status === "unreadable") {
    lines.push(`Over ${formatBytes(MAX_BYTES)}, and it could not be read as CycloneDX JSON to make it smaller.`);
  }
  lines.push(out.accepted ? "Result: ACCEPTED. AppSec Watch would read this file." : "Result: REFUSED. AppSec Watch would not read this file.");
  if (out.accepted) {
    lines.push("", `Components: ${out.components}   Packages: ${out.packages}   Not checked: ${out.notChecked}`, "", `Units (${out.units.length}):`);
    for (const unit of out.units) {
      const facts = [unit.kind, unit.os ?? "no operating system named", unit.exposure ? `exposure ${unit.exposure}` : "no exposure named", unit.notCollected && unit.packages === 0 ? "not collected" : counted(unit.packages, "package")];
      if (unit.notChecked > 0) facts.push(`${unit.notChecked} not checked`);
      if (unit.notCollected) facts.push(`not collected (${unit.notCollected.code})${unit.notCollected.reason ? `: ${unit.notCollected.reason}` : ""}`);
      else if (unit.evidence === "declared" || unit.evidence === "built") facts.push(`read from ${unit.evidence === "declared" ? "the repository" : "the build"}, not from what runs`);
      else if (unit.evidence === "deployed") facts.push("read from what the platform starts next: no task ran it when read");
      else if (unit.evidence === "release") facts.push("read from a release artifact, not from what runs");
      lines.push(`  - ${plain(unit.name)}: ${facts.map(plain).join(", ")}`);
    }
    lines.push("", "What will be compared:");
    for (const row of out.coverage) {
      lines.push(`  ${row.compared ? "yes" : "no "}  ${String(row.count).padStart(6)}  ${plain(row.label)}  (${plain(row.source)})`);
    }
  }
  if (out.problemCount > 0) {
    // The reader keeps the first PROBLEMS_SHOWN and counts the rest, as the page does.
    const shown = out.problemCount > PROBLEMS_SHOWN ? `, the first ${out.problems.length}` : "";
    lines.push("", `Problems: ${out.problemCount}${shown}`);
    for (const problem of out.problems) {
      lines.push(`  - ${plain(problem.title)}${problem.where ? ` (${plain(problem.where)})` : ""}`, `    ${plain(problem.hint)}`);
    }
  }
  console.log(lines.join("\n"));
}

function main(argv) {
  const json = argv.includes("--json");
  const rest = argv.filter((arg) => arg !== "--json");
  const file = onlyArgument(rest, USAGE);
  let size;
  let bytes = null;
  try {
    // A file over the limit is refused by its size and never loaded.
    size = statSync(file).size;
    if (size <= MAX_SHRINK_INPUT_BYTES) bytes = readFileSync(file);
  } catch (error) {
    fail(`Cannot read ${plain(file)}: ${plain(error instanceof Error ? error.message : error)}`);
  }
  const { privateFile = false, ...found } = bytes === null
    ? refusedFirst(file, size, `${formatBytes(size)}; the upload makes room for files up to ${formatBytes(MAX_SHRINK_INPUT_BYTES)}`)
    : report(file, bytes);
  const out = redacted(found, privateFile);
  if (json) console.log(JSON.stringify(out, null, 2));
  else printText(out);
  process.exitCode = out.accepted ? 0 : 1;
}

main(process.argv.slice(2));
