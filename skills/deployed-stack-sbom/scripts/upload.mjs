#!/usr/bin/env node
/**
 * Upload the built file to AppSec Watch (skill design §5.12; AppSec Watch
 * design §20.5, `POST /api/appsec/v1/assets/upload`).
 *
 *   node scripts/upload.mjs <repository> --target <name> --yes [--privacy-reviewed] [--allow-missing] [--use-saved-asset] [--json]
 *
 * - The token comes from `APPSEC_WATCH_TOKEN` in the environment, else from
 *   the system's secret store, under this address (`token.mjs`, K18); never
 *   from an argument or a file, and it is never printed. With none, nothing
 *   is sent, and the run ends with the command that stores one and what the
 *   person can do with the file instead (design §0.1 item 7).
 * - The address is https://cybershieldstudio.com. `APPSEC_WATCH_URL` changes
 *   it, to test against another AppSec Watch; a person never needs to set it.
 * - `--yes` is the person's yes in this run (design §6 rule 4), unless they
 *   saved `stop_before_upload: false`.
 * - A file the privacy check flags is not sent unless the person has looked
 *   at each place (`--privacy-reviewed`).
 * - A unit the last upload held with packages that has none now is not sent
 *   unless the person says so (`--allow-missing`): until the reader reads
 *   `cybershield:not_collected`, its matches would look resolved (design
 *   §12 decision 14; guide §4.4; owner, 2026-11-28).
 * - The first upload makes the asset the saved answer names; every later
 *   one updates the asset id that upload returned. A saved answer that names
 *   another asset id stops the upload until the person chooses
 *   (`--use-saved-asset`, or the answer saved anew). It calls no read route
 *   and never sends `force_source`: a wrong claim is the server's to catch,
 *   and its message is shown as it is.
 * - A saved asset id belongs to the AppSec Watch address it was made at
 *   (K13): one repository can send one instance to the staging environment
 *   and another to production. An id saved for another address stops the
 *   upload, and the person chooses. An id saved before K13 has no address:
 *   it is used as before, and this upload saves the address with it.
 *
 * Writes `<repository>/.deployed-stack-sbom/uploads/<instance>.json`: the
 * asset's id and address, the file's sha256, and the units it held with
 * packages.
 *
 * Exit: 0 accepted, 1 not sent or refused, 2 a usage error or no current file.
 */

import { createHash, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { answersKey, partsKey, writeInside } from "./files.mjs";
import { findPrivate } from "./private-values.mjs";
import { readAssetInventory } from "./reader.mjs";
import { findToken, storeCommand } from "./token.mjs";
import { DEFAULT_WATCH_URL, fail, freeCheckAddress, loadInstance, onlyArgument, plain, recordName, redacted, instanceHash, isWatchAddress, watchAddress } from "./session.mjs";
import { counted, targetArgs } from "./cli.mjs";

const USAGE = "Usage: node scripts/upload.mjs <repository> --target <name> --yes [--privacy-reviewed] [--allow-missing] [--use-saved-asset] [--json]";
const HERE = path.dirname(fileURLToPath(import.meta.url));
/** The server scans in the request, for up to 300 seconds (AppSec Watch design §20.5). */
const TIMEOUT_MS = 330_000;

/**
 * What the person can do with the file when it is not sent (design §5.12;
 * export design §5a.1): the free check first, then a token for this address
 * (K18), then the standard copy for another tool. Reached only after the
 * privacy check passed or the person looked at each place.
 */
function withoutToken(watch, file, name) {
  const store = storeCommand(watch);
  return [
    "Nothing was sent: no upload token was found. The file is yours. What you can do:",
    `  1. Check it once, free, with no account: open ${freeCheckAddress(watch)} in your browser and choose ${plain(file)}.`,
    "     The page reads the file once and keeps nothing.",
    "  2. Upload it to AppSec Watch: make an \"Upload only\" token under API access in AppSec Watch Settings and store it once.",
    ...(store
      ? ["     In your own terminal, not in this chat, run this line, and paste the token at its prompt (what you type is hidden):",
        `       ${store}`,
        "     Then upload again. Where the upload runs without you (a deploy, CI), set APPSEC_WATCH_TOKEN there instead."]
      : ["     Set APPSEC_WATCH_TOKEN in the shell that runs the upload (not in this chat), then upload again."]),
    "  3. Use it with another tool, such as Grype or Dependency-Track: make the standard copy, one plain CycloneDX file for each part,",
    `     with no cybershield:* property and no private value: node scripts/export.mjs <repository> --target ${plain(name)}`,
  ].join("\n");
}

/** The units of a file that hold packages, by bom-ref, from the reader's own reading. */
function unitsWithPackages(summary) {
  return summary.units.filter((unit) => unit.packages > 0).map((unit) => unit.ref);
}

/** The scan's counts in the page's words: `5 Should check, 94 Good to check`. */
const COUNT_NAMES = { should_check: "Should check", good_to_check: "Good to check", no_fix: "No fix" };
function countsText(counts) {
  return Object.entries(counts).map(([key, value]) => `${plain(value)} ${COUNT_NAMES[key] ?? plain(key).replace(/_/g, " ")}`).join(", ");
}

function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

async function main(argv) {
  const flags = new Set(argv.filter((arg) => ["--json", "--yes", "--privacy-reviewed", "--allow-missing", "--use-saved-asset"].includes(arg)));
  const rest = argv.filter((arg) => !flags.has(arg));
  const at = rest.indexOf("--instance");
  const name = at === -1 ? null : rest[at + 1];
  if (!name || name.startsWith("--")) fail(USAGE);
  rest.splice(at, 2);
  const repository = onlyArgument(rest, USAGE);
  const json = flags.has("--json");
  const root = path.resolve(repository);
  const instance = loadInstance(root, name);
  // The token never reaches the output, even when an answer or an error echoes it (Codex, K5 round 1).
  // It is read once the address is known: the secret store keeps one for each address (K18).
  let token = "";
  let tokenSource = null;
  const scrub = (value) => (token ? value.split(token).join("[the token]") : value);
  // The text is written from the same hidden values as the JSON: a label the API returns passes the privacy check first (Codex, K5 round 4).
  const say = (out, text) => {
    const shown = redacted(out);
    console.log(scrub(json ? JSON.stringify(shown, null, 2) : typeof text === "function" ? text(shown) : text));
  };

  // The file of the current collection only.
  const record = recordName(instance);
  const collection = readJson(path.join(root, ".deployed-stack-sbom", "parts", record, "collection.json"));
  const fileName = `${record}.cdx.json`;
  const file = path.join(root, ".deployed-stack-sbom", "out", fileName);
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    fail("No built file for this deployment target: run scripts/build.mjs first.");
  }
  // One read: the text that is hashed, checked and sent is the same (Codex, K5 round 2).
  let document = null;
  try {
    document = JSON.parse(text);
  } catch {
    document = null;
  }
  // The file of the latest collection, made after the latest probe, unchanged since it was built (Codex, K5 round 1).
  const built = readJson(path.join(root, ".deployed-stack-sbom", "out", `${record}.build.json`));
  const probe = readJson(path.join(root, ".deployed-stack-sbom", "probes", `${record}.json`));
  const current = collection && built && probe && typeof collection.id === "string"
    && collection.parts === partsKey(instance) && built.collection === collection.id
    && collection.probe_at === probe.at && probe.parts === partsKey(instance)
    // The answers include the saved declines: a file built under one is not uploaded once it changes (Codex, saved decline rounds 1 to 3).
    && built.answers === answersKey(instance)
    && built.sha256 === createHash("sha256").update(text).digest("hex");
  if (!current) fail("The built file is not the one of the latest probe, collection and answers, or it changed since: run scripts/probe.mjs, collect.mjs and build.mjs again first.");

  // The person's yes, in this run, unless they saved that no stop is needed.
  if (!flags.has("--yes") && instance.stop_before_upload !== false) fail("Ask the person first. Upload only after their yes, with --yes.");

  // The address first: the saved asset ids are read against it (K13).
  const watch = watchAddress(process.env.APPSEC_WATCH_URL || DEFAULT_WATCH_URL);
  if (!watch) fail("APPSEC_WATCH_URL must be an https address with no query (http only for this machine): the token would travel in the clear.");

  const read = readAssetInventory(text);
  if (!read.ok) {
    say({ sent: false, reason: "refused by the reader", problems: read.problems }, "Not sent: AppSec Watch would refuse this file. Run scripts/check.mjs on it to see why.");
    process.exitCode = 1;
    return;
  }
  const hits = findPrivate(document);
  if (hits.length > 0 && !flags.has("--privacy-reviewed")) {
    say({ sent: false, reason: "privacy check", places: hits.length }, `Not sent: the privacy check found ${hits.length} place(s). Run scripts/privacy.mjs on the file, let the person look at each, then upload with --privacy-reviewed.`);
    process.exitCode = 1;
    return;
  }

  // Units the last upload held with packages and this file holds without (design §12 decision 14).
  const uploadsFile = path.join(root, ".deployed-stack-sbom", "uploads", `${record}.json`);
  // An upload record that exists must read, and be this instance's: one that does not would switch the guard off (Codex, K5 round 1).
  // Its address must be one the upload would write: another spelling would hide the record (Codex, K13 round 3).
  const recorded = existsSync(uploadsFile) ? readJson(uploadsFile) : null;
  if (existsSync(uploadsFile) && !(recorded && recorded.instance === instance.name && typeof recorded.asset_id === "string"
    && Array.isArray(recorded.units_with_packages) && recorded.units_with_packages.every((ref) => typeof ref === "string")
    && (recorded.watch_url === undefined || isWatchAddress(recorded.watch_url)))) {
    fail(`${path.relative(root, uploadsFile)} cannot be read as this deployment target's last upload. Fix or move it; nothing was sent.`);
  }
  // The last upload counts only at its own address; a record from before K13 counts as before.
  const last = recorded && (recorded.watch_url === undefined || recorded.watch_url === watch) ? recorded : null;
  // A record here and a new asset answer: the save of the id failed, or the person chose a new asset since.
  // Only the person knows which; nothing is sent until they say (Codex, K13 rounds 2 and 6).
  if (last && !(instance.asset && typeof instance.asset.id === "string")) {
    const when = last.watch_url === undefined ? " from before addresses were saved" : "";
    fail([`${path.relative(root, uploadsFile)} records an upload to asset ${plain(last.asset_id)}${when}, and the saved answer is a new asset. Nothing was sent. Ask the person which they mean:`,
      `  - an update of that asset: save { "id": "${plain(last.asset_id)}", "watch_url": "${plain(watch)}" } as the asset answer${when ? ", if it is at this address" : ""};`,
      "  - a new asset: move that record out of uploads/, then upload again."].join("\n"));
  }
  // An address saved by hand in another form never gets here: loadInstance checks the saved answers (Codex, K13 round 4).
  // A saved id for another address is another AppSec Watch's asset: never sent here (K13).
  // An id saved without its address takes the address of the upload record that names it (Codex, K13 round 5).
  const savedId = instance.asset && typeof instance.asset.id === "string" ? instance.asset.id : null;
  const savedAt = !savedId ? null : typeof instance.asset.watch_url === "string" ? instance.asset.watch_url
    : recorded?.asset_id === savedId && typeof recorded.watch_url === "string" ? recorded.watch_url : null;
  if (savedAt && savedAt !== watch) {
    // APPSEC_WATCH_URL is a test setting (owner, 2026-12-05): the way back to the saved asset names it only as that (Codex, K18 round 1).
    const back = savedAt === DEFAULT_WATCH_URL
      ? `  - that asset: unset APPSEC_WATCH_URL, which only a test sets, and upload again;`
      : `  - that asset, in a test AppSec Watch: upload again with APPSEC_WATCH_URL set to ${plain(savedAt)}, a setting for tests only;`;
    fail([`The saved asset ${plain(instance.asset.id)} is in AppSec Watch at ${plain(savedAt)}, and this upload goes to ${plain(watch)}. Nothing was sent. Ask the person which they mean:`,
      "  - this address: save a new asset answer for it (question 9 of references/questions.md), then upload again;",
      back].join("\n"));
  }
  const now = unitsWithPackages(read.summary);
  const names = new Map(read.summary.units.map((unit) => [unit.ref, unit.name]));
  const missing = (Array.isArray(last?.units_with_packages) ? last.units_with_packages : []).filter((ref) => !now.includes(ref));
  // The target's earlier file is known only from this machine's record of it: the skill calls no read route
  // (design §0.1 item 4). For any other target, a part with no packages may hide what the asset held (Codex, K5 round 7).
  const answeredId = instance.asset && typeof instance.asset.id === "string" ? instance.asset.id : null;
  const targetId = flags.has("--use-saved-asset") && answeredId ? answeredId : last?.asset_id ?? answeredId;
  const empty = read.summary.units.filter((unit) => unit.packages === 0).map((unit) => unit.name);
  if (targetId && last?.asset_id !== targetId && empty.length > 0 && !flags.has("--allow-missing")) {
    say({ sent: false, reason: "earlier file not known", units: empty },
      [`Not sent: this machine has no record of what the asset held before, and ${empty.length} part(s) have no packages now:`, ...empty.map((unit) => `  - ${plain(unit)}`),
        "If the asset held their packages, its matches would look resolved. Collect them, or, if the person says so, upload with --allow-missing."].join("\n"));
    process.exitCode = 1;
    return;
  }
  if (missing.length > 0 && !flags.has("--allow-missing")) {
    const listed = missing.map((ref) => names.get(ref) ?? instance.units.find((unit) => unit.bom_ref === ref)?.name ?? ref);
    say({ sent: false, reason: "units not collected", units: listed },
      [`Not sent: the last upload held packages for ${listed.length} part(s) that have none now:`, ...listed.map((unit) => `  - ${plain(unit)}`),
        "AppSec Watch would read their matches as resolved. Collect them again, or, if the person says so, upload with --allow-missing."].join("\n"));
    process.exitCode = 1;
    return;
  }



  // The asset: the one the last upload returned; else the saved answer.
  const query = new URLSearchParams();
  // The last upload's asset, unless the person saved another: then they choose, and nothing is sent until they do (Codex, K5 round 6).
  const answered = instance.asset && typeof instance.asset.id === "string" ? instance.asset.id : null;
  if (last?.asset_id && answered && answered !== last.asset_id && !flags.has("--use-saved-asset")) {
    fail(`The saved answer names asset ${plain(answered)}, and the last upload went to ${plain(last.asset_id)}. Ask the person which one this file updates: save the last upload's id as the answer, or upload with --use-saved-asset.`);
  }
  const assetId = flags.has("--use-saved-asset") && answered ? answered : last?.asset_id ?? answered;
  if (assetId) {
    query.set("is_new_asset", "false");
    query.set("asset_id", assetId);
  } else if (instance.asset?.new === true && typeof instance.asset.label === "string") {
    query.set("is_new_asset", "true");
    query.set("label", instance.asset.label);
  } else fail("Which asset does this update? Ask question 9 of references/questions.md and save the answer.");

  // The token last, once every check has passed: the secret store may ask the person to unlock it (Codex, K18 round 1),
  // and a check that stops the upload, such as an asset saved at another address, says what is wrong (Codex, K18 round 2).
  ({ token, source: tokenSource } = findToken(watch));
  if (!token) {
    say({ sent: false, reason: "no token", file: path.relative(root, file), free_check: freeCheckAddress(watch), store_command: storeCommand(watch) }, withoutToken(watch, path.relative(root, file), instance.name));
    process.exitCode = 1;
    return;
  }

  const url = new URL(`${watch}/api/appsec/v1/assets/upload?${query}`);
  // Only a test changes the address: a person on the default one has nothing to check (owner, 2026-12-05).
  const watchNote = watch === DEFAULT_WATCH_URL ? "" : `The address ${plain(watch)} comes from APPSEC_WATCH_URL, a setting for tests: check it. `;

  const body = gzipSync(Buffer.from(text, "utf8"));
  let response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "Content-Encoding": "gzip", "X-File-Name": fileName },
      body,
      // A redirect could send the file to another host: none is followed (Codex, K5 round 2).
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    say({ sent: false, reason: "no answer" }, `Not sent, or no answer: ${plain(error instanceof Error ? error.message : error)}. The file is kept; upload again later.`);
    process.exitCode = 1;
    return;
  }
  if (response.status >= 300 && response.status < 400) {
    say({ sent: true, status: response.status, code: null, message: "redirected" }, `Not confirmed (${response.status}): the address answered with a redirect, which is not followed. ${watchNote}Nothing was recorded.`);
    process.exitCode = 1;
    return;
  }
  let answer = null;
  try {
    answer = await response.json();
  } catch {
    answer = null;
  }

  // Accepted only as the API says it: a 200 from a proxy or another page is not an upload (Codex, K5 round 1).
  const accepted = (response.status === 200 || response.status === 201) && answer?.status === "accepted" && typeof answer?.asset?.id === "string" && answer.asset.id !== "";
  if (!accepted && (response.status === 200 || response.status === 201)) {
    say({ sent: true, status: response.status, code: null, message: "the answer is not AppSec Watch's" }, `Not confirmed (${response.status}): the answer is not an AppSec Watch upload answer. ${watchNote}Nothing was recorded.`);
    process.exitCode = 1;
    return;
  }
  // Accepted, but a newer upload of the asset already replaced this file: it is not the asset's file now, so it is not recorded (Codex, K5 round 3).
  if (accepted && answer.superseded === true) {
    say({ sent: true, status: "superseded", asset: { id: answer.asset.id, label: answer.asset.label ?? null } }, (shown) => `Accepted, but a newer upload of ${plain(shown.asset.label ?? "the asset")} already replaced this file. Nothing was recorded: collect and upload again if this file should be the current one.`);
    process.exitCode = 1;
    return;
  }
  if (accepted) {
    const asset = answer.asset;
    // No label: it is the API's text, and the record stays out of a commit anyway (`uploads/` in .gitignore).
    const saved = { instance: instance.name, asset_id: asset.id, watch_url: watch, sha256: createHash("sha256").update(text).digest("hex"), at: new Date().toISOString(), units_with_packages: now };
    try {
      writeInside(root, ["uploads", `${record}.json`], `${JSON.stringify(saved, null, 2)}\n`);
    } catch (error) {
      fail(plain(error instanceof Error ? error.message : error));
    }
    // The asset's id into the shared answers, through answers.mjs, the one writer of stack.json: a teammate's next
    // upload updates this asset instead of making it again (Codex, K5 round 7).
    let answerSaved = true;
    if (!(instance.asset && instance.asset.id === asset.id && instance.asset.watch_url === watch)) {
      // A draft of its own name, removed whatever happens: never one the person or the agent left there (Codex, K5 round 8).
      let draft = null;
      try {
        draft = writeInside(root, [`upload-${randomUUID()}.draft.json`], JSON.stringify({ instance: { name: instance.name, asset: { id: asset.id, watch_url: watch }, units: instance.units.map((unit) => ({ name: unit.name, kind: unit.kind })) } }));
        // Only over the answers this upload read: one saved during the request is the person's newer word (Codex, K13 round 5).
        const saving = spawnSync(process.execPath, [path.join(HERE, "answers.mjs"), "save", root, "--from", draft, "--expect", instanceHash(instance)], { encoding: "utf8" });
        answerSaved = saving.status === 0;
      } catch {
        answerSaved = false;
      } finally {
        if (draft) rmSync(draft, { force: true });
      }
    }
    const link = asset.id ? `${watch}/console/appsec/${encodeURIComponent(asset.id)}` : null;
    const scan = answer?.scan ?? null;
    say({ sent: true, status: "accepted", created: response.status === 201, asset: { id: asset.id ?? null, label: asset.label ?? null }, summary: answer?.summary ?? null, scan, warning_count: answer?.warning_count ?? 0, link },
      (shown) => [`Accepted${shown.created ? ", as a new asset" : ""}: ${plain(shown.asset.label ?? "the asset")}.`,
        shown.summary ? `  ${counted(shown.summary.packages, "package")} in ${counted(shown.summary.units, "unit")}; ${plain(shown.summary.not_checked)} not checked.` : null,
        shown.scan?.status ? `  The advisory scan: ${plain(shown.scan.status)}${shown.scan.counts && typeof shown.scan.counts === "object" ? `: ${countsText(shown.scan.counts)}` : ""}.` : null,
        shown.link ? `  See it: ${plain(shown.link)}` : null,
        answerSaved ? null : "  The asset's id could not be saved in stack.json, or the saved answers changed during the upload. Ask the person whether to save it as the deployment target's asset with answers.mjs."].filter(Boolean).join("\n"));
    return;
  }
  const error = answer?.error ?? {};
  const assets = [...(Array.isArray(error.assets) ? error.assets : []), ...(Array.isArray(error.points_at) ? error.points_at : []), ...(error.asset ? [error.asset] : [])];
  // An update to an asset this account does not have: removed in AppSec Watch, a wrong saved id, or another account's token.
  // Only the person knows which, so the script never makes a new asset in its place.
  const gone = response.status === 404 && error.code === "asset_not_found" && query.get("is_new_asset") === "false" ? assetId : null;
  say({ sent: true, status: response.status, code: error.code ?? null, message: error.message ?? null, assets: assets.map((entry) => entry?.label ?? null), ...(gone ? { asset_id: gone, record: path.relative(root, uploadsFile) } : {}) },
    (shown) => [`Refused (${shown.status}${shown.code ? `, ${plain(shown.code)}` : ""}): ${plain(shown.message ?? "AppSec Watch gave no reason.")}`,
      ...(shown.assets.length > 0 ? [`  Assets it names: ${shown.assets.map((label) => plain(label ?? "?")).join(", ")}`] : []),
      shown.code === "same_source_key" || shown.code === "source_mismatch" ? "  Ask the person which asset this file is, and save that answer. This script never forces it." : null,
      gone ? [`  The asset ${plain(shown.asset_id)} is not in this AppSec Watch account: it was removed there, the saved id is wrong, or the token is another account's. Ask the person which.`,
        `  - Removed, and this deployment target is to be a new asset: move ${plain(shown.record)} out of uploads/ if it is there, save a new asset answer (question 9 of references/questions.md), then upload again.`,
        "  - A wrong id: save the right asset id as the asset answer (question 9 of references/questions.md), then upload again with --use-saved-asset.",
        tokenSource === "keychain"
          ? `  - Another account's token: store the right account's token for ${plain(watch)}, then upload again: ${storeCommand(watch)}`
          : "  - Another account's token: the token in APPSEC_WATCH_TOKEN is used first. Set it to the right account's token, then upload again.",
        "  This script never makes a new asset by itself."].join("\n") : null,
      shown.code === "unauthorized" ? (tokenSource === "keychain"
        ? `  The token stored for ${plain(watch)} was refused. It was not printed. Make a new one and store it again: ${storeCommand(watch)}`
        : "  The token in APPSEC_WATCH_TOKEN was refused. It was not printed.") : null].filter(Boolean).join("\n"));
  process.exitCode = 1;
}

await main(targetArgs(process.argv.slice(2), USAGE));
