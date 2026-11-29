#!/usr/bin/env node
/**
 * Does this CycloneDX file carry anything private? (skill design §5.11,
 * asset inventory guide §7)
 *
 *   node scripts/privacy.mjs <file> [--json] [--write-minimised <out>]
 *
 * Reports where it found something, and what kind of thing: never the value.
 * The person's agent reads this output, and a value repeated here would reach
 * the agent's provider. False positives are expected (a package named
 * `local`, a test key in a fixture); the person decides, the script only
 * stops.
 *
 * `--write-minimised <out>` also writes the file without the parts AppSec
 * Watch does not read (Syft's file entries, every property the reader does
 * not read), as the upload makes it smaller, and checks that file too.
 *
 * Exit: 0 nothing found, 1 something found, 2 a usage or read error.
 */

import { readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { MAX_BYTES, MAX_SHRINK_INPUT_BYTES, MAX_SHRINK_VALUES, jsonOpenings, shrinkInventory } from "./reader.mjs";
import { findPrivate } from "./private-values.mjs";

const USAGE = "Usage: node scripts/privacy.mjs <file> [--json] [--write-minimised <out>]";
/** The plain-text output lists this many places; `--json` lists every one. */
const SHOWN = 50;

function fail(message) {
  console.error(message);
  process.exit(2);
}

const plain = (value) => String(value).replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");

function parse(text, label) {
  try {
    return JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
  } catch {
    fail(`${plain(label)} is not JSON.`);
  }
}

function summary(found) {
  const byKind = {};
  for (const { kind } of found) byKind[kind] = (byKind[kind] ?? 0) + 1;
  return { found: found.length, byKind, places: found };
}

function printText(label, result) {
  const lines = [`Privacy check: ${plain(label)}`];
  if (result.found === 0) {
    lines.push("  Nothing found.");
  } else {
    lines.push(`  Found ${result.found} place(s) to review. The values are not shown: open the file at each path to look.`);
    for (const [kind, count] of Object.entries(result.byKind)) lines.push(`    ${count} × ${kind}`);
    for (const { path: where, kind } of result.places.slice(0, SHOWN)) lines.push(`  ${where}: ${kind}`);
    if (result.places.length > SHOWN) lines.push(`  … and ${result.places.length - SHOWN} more (use --json for every place).`);
  }
  return lines.join("\n");
}

function main(argv) {
  let json = false;
  let minimisedOut = null;
  const files = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--json") json = true;
    else if (arg === "--write-minimised") {
      minimisedOut = argv[index + 1];
      index += 1;
      if (!minimisedOut || minimisedOut.startsWith("-")) fail(USAGE);
    } else if (arg.startsWith("-")) fail(USAGE);
    else files.push(arg);
  }
  if (files.length !== 1) fail(USAGE);
  const [file] = files;

  let text;
  try {
    const size = statSync(file).size;
    if (size > MAX_SHRINK_INPUT_BYTES) fail(`${plain(file)} is over ${MAX_SHRINK_INPUT_BYTES / (1024 * 1024)} MB: the upload refuses it. Scan one image or host per file.`);
    const bytes = readFileSync(file);
    // The API upload's own guard: a parse's heap follows the values, so a file of millions of tiny ones is refused unread (Codex, K1 round 3).
    if (bytes.length > MAX_BYTES && jsonOpenings(bytes) > MAX_SHRINK_VALUES) {
      fail(`${plain(file)} holds more than ${MAX_SHRINK_VALUES.toLocaleString("en-US")} JSON objects and arrays: the upload refuses it. Scan one image or host per file.`);
    }
    text = bytes.toString("utf8");
  } catch (error) {
    fail(`Cannot read ${plain(file)}: ${plain(error instanceof Error ? error.message : error)}`);
  }
  const out = { file, ...summary(findPrivate(parse(text, file))) };

  if (minimisedOut !== null) {
    const target = path.resolve(minimisedOut);
    let same = false;
    try {
      same = realpathSync(target) === realpathSync(file);
    } catch {
      // The output does not exist yet: it cannot be the input.
    }
    if (same) fail("--write-minimised must name a new file, not the file being checked.");
    // Without a byte-order mark, which the reader drops and JSON.parse refuses (Codex, K1 round 5).
    const shrunk = shrinkInventory(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
    if (shrunk.status !== "shrunk") fail(`${plain(file)} is not a CycloneDX document with a components list: nothing to minimise.`);
    try {
      writeFileSync(target, shrunk.text);
    } catch (error) {
      fail(`Cannot write ${plain(minimisedOut)}: ${plain(error instanceof Error ? error.message : error)}`);
    }
    out.minimised = { file: minimisedOut, bytes: shrunk.bytes, emptiedFiles: shrunk.emptiedFiles, removedProperties: shrunk.removedProperties, ...summary(findPrivate(JSON.parse(shrunk.text))) };
  }

  if (json) console.log(JSON.stringify(out, null, 2));
  else {
    const parts = [printText(file, out)];
    if (out.minimised) {
      parts.push(`Wrote ${plain(out.minimised.file)}: ${out.minimised.emptiedFiles} file entries and ${out.minimised.removedProperties} scanner details left out.`, printText(out.minimised.file, out.minimised));
    }
    console.log(parts.join("\n\n"));
  }
  process.exitCode = out.found > 0 || (out.minimised?.found ?? 0) > 0 ? 1 : 0;
}

main(process.argv.slice(2));
