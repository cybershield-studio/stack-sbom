/**
 * The one way the skill's scripts write a file of their own (design §6 rule
 * 1: nothing outside `<repository>/.deployed-stack-sbom/`).
 *
 * Every folder on the way from the repository must be a real folder, never
 * a link, and the file is written whole to a temporary file that is created
 * new (`wx`: an existing file or link at that name is an error, never
 * followed), then renamed into place. A stopped run leaves the old file, and
 * a link planted at any name cannot send the write elsewhere (Codex, K2b
 * round 2).
 */

import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

export const FOLDER = ".deployed-stack-sbom";

/**
 * What a person must not commit (design §5.5: `stack.json` may be committed,
 * and a team shares it). The probe and collection records and the built file
 * name hosts, images and registries; the gap report is the person's to send.
 */
const IGNORED = ["probes/", "parts/", "out/", "uploads/", "gap-report.txt", "*.draft.json", ".*.tmp"];

/**
 * The folder `<root>/.deployed-stack-sbom/<...folders>`, made when missing,
 * each step a real folder, never a link. Throws an Error that says why.
 * The first time, it writes the folder's `.gitignore`.
 */
export function folderInside(root, folders) {
  let current = root;
  for (const folder of [FOLDER, ...folders]) {
    current = path.join(current, folder);
    if (existsSync(current) || isLink(current)) {
      if (isLink(current) || !lstatSync(current).isDirectory()) throw new Error(`${path.relative(root, current)} is not a folder; nothing was written.`);
    } else mkdirSync(current);
  }
  // Written the first time, and given any line a later version adds: a folder from before `uploads/` gets it too (Codex, K5 round 5).
  const ignore = path.join(root, FOLDER, ".gitignore");
  // Git does not read a link as ignore rules: the private records would be committable (Codex, K5 round 6).
  if (isLink(ignore)) throw new Error(`${path.relative(root, ignore)} is a link; make it a plain file. Nothing was written.`);
  {
    const present = existsSync(ignore) ? readFileSync(ignore, "utf8").split(/\r?\n/) : null;
    if (present === null) writeFileSync(ignore, `${IGNORED.join("\n")}\n`, { flag: "wx" });
    else {
      const missing = IGNORED.filter((line) => !present.includes(line));
      if (missing.length > 0) appendFileSync(ignore, `${present.at(-1) === "" ? "" : "\n"}${missing.join("\n")}\n`);
    }
  }
  return current;
}

/**
 * Writes `text` to `<root>/.deployed-stack-sbom/<...parts>`. Returns the
 * written path, or throws an Error whose message says why nothing was written.
 */
export function writeInside(root, parts, text) {
  const current = folderInside(root, parts.slice(0, -1));
  const target = path.join(current, parts.at(-1));
  if (isLink(target)) throw new Error(`${path.relative(root, target)} is a link; nothing was written.`);
  const temporary = path.join(current, `.${parts.at(-1)}.${randomBytes(8).toString("hex")}.tmp`);
  writeFileSync(temporary, text, { flag: "wx" });
  try {
    renameSync(temporary, target);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
  return target;
}

function isLink(file) {
  try {
    return lstatSync(file).isSymbolicLink();
  } catch {
    return false;
  }
}

/**
 * The parts of an instance as one text: every field of each unit but its
 * `bom_ref` and its approval, keys in order. A probe record names the parts
 * it was made for, so any change to a part, a field added later included,
 * makes the record stale (Codex, K2b rounds 5 and 7).
 */
export function partsKey(instance) {
  const units = Array.isArray(instance?.units) ? instance.units : [];
  const fields = (unit) => (unit && typeof unit === "object"
    ? Object.keys(unit).filter((key) => key !== "bom_ref" && key !== "approved_commands").sort().map((key) => [key, unit[key] ?? null])
    : unit);
  return JSON.stringify(units.map(fields));
}

/**
 * A hash of the answers a built file depends on: a file is bound to the
 * answers it was built from (Codex, K5 round 5). The asset, the stop before
 * upload and the approval do not change the file, and the upload itself
 * saves the asset's id, so they are left out (Codex, K5 round 7).
 */
export function answersKey(instance) {
  const { asset: _asset, stop_before_upload: _stop, ...rest } = instance ?? {};
  const units = Array.isArray(rest.units) ? rest.units.map((unit) => (unit && typeof unit === "object" ? (({ approved_commands: _approved, ...other }) => other)(unit) : unit)) : rest.units;
  return createHash("sha256").update(JSON.stringify({ ...rest, units })).digest("hex");
}
