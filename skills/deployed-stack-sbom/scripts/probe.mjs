#!/usr/bin/env node
/**
 * The probes of the interview (skill design §5.15 step 2, §5.8): fixed,
 * read-only commands that check each part of an app instance, then the plan
 * of what can be collected (`capability.mjs`, `routes.json`).
 *
 *   node scripts/probe.mjs <repository> --target <name> --dry-run [--json]
 *   node scripts/probe.mjs <repository> --target <name> --approved <hash> [--json]
 *
 * `--dry-run` prints every command it would run, here and on each host, and
 * a hash of that list. It runs nothing. A real run needs that hash, after the
 * person has approved the list (design §5.8 item 4): a new version of the
 * skill with another list has another hash, and is asked about again. A host
 * whose saved answers hold the same hash in `approved_commands` needs no flag.
 *
 * A container on ECS (route J): the fixed AWS CLI calls of `aws-ecs.mjs`,
 * with the person's profile; what is kept is yes or no for each probe.
 *
 * On a host: `ssh -o BatchMode=yes -o ConnectTimeout=10 <alias> sh -s`, with one fixed script on
 * standard input (design §5.8 item 1). No sudo, nothing written there. What
 * comes back is counts, categories and the container names the parts are
 * matched by: no image name, no package, no value of a variable. The facts are saved in
 * `<repository>/.deployed-stack-sbom/probes/<instance>.json`, the input of
 * the gap report.
 *
 * Exit: 0 every part supported, a provisional one included (its last check
 * runs when collecting, and collect.mjs says its result) or left out of the
 * file (a machine that is not the stack's server: decisions 33 and 35), 1 a part not
 * supported or supported in part, a host whose containers could not be
 * listed, or a running container no unit names (TA1 rules 5 and 7),
 * 2 a usage error, the list not approved, or no saved answers.
 */

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { plan, unsettledOf } from "./capability.mjs";
import { partsKey, writeInside } from "./files.mjs";
import { probeEcs } from "./aws-ecs.mjs";
import { HOST_SCRIPT, isHostFolder, lockfileFindScript, parseHostOutput, parseLockfileFind } from "./host-script.mjs";
import { lockfileCandidates } from "./lockfile.mjs";
import { releaseRecord } from "./release-artifact.mjs";
import { STEP_WORDS } from "./stack.mjs";
import { approvedList, ecsUnitsOf, fail, hostsOf, instanceList, loadInstance, onlyArgument, plain, recordName, redacted, run, runOnHost } from "./session.mjs";
import { syftStatus } from "./syft.mjs";
import { targetArgs } from "./cli.mjs";

const USAGE = "Usage: node scripts/probe.mjs <repository> --target <name> (--dry-run | --approved <hash>) [--json]";
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROUTES = JSON.parse(readFileSync(path.join(HERE, "..", "routes.json"), "utf8"));

/** The host script ran to its end: its last section is there (Codex, K2b round 5). */
const complete = (result) => result.status === 0 && /^## outside$/m.test(result.stdout);

/** The facts of one host. Every command is one of the approved list. */
function probeHost(unit) {
  const result = runOnHost(unit, HOST_SCRIPT, complete);
  // A host named as user@host has no alias to check, so none is recorded (Codex, decision 21 round 1).
  const alias = unit.where.ssh_alias ? { ssh_alias_configured: true } : {};
  // `here`: an image with no registry digest can be saved from Docker on this machine (routes.json `image_digest`, decision 33).
  if (result.status === "ok") return { ...parseHostOutput(result.stdout), ...(unit.where.here ? { here: true } : { ...alias, ssh_batch: true }) };
  if (result.status === "alias-not-configured") return { probed: false, ssh_alias_configured: result.configured };
  if (result.status === "not-linux" || unit.where.here) return { probed: false };
  // ssh's own failure is a no; anything that broke off mid-probe is could not tell.
  return { probed: false, ...alias, ssh_batch: result.status === "refused" ? false : null };
}

/**
 * For each application, whether its lockfile is there at its saved live
 * commit, by the candidates collection reads (`lockfileCandidates`), with the
 * approved `git show`: the working tree can differ from what runs, after a
 * rollback (Codex, K6 round 2). No commit saved: could not tell.
 */
function lockfileExact(root, units, hosts) {
  return Object.fromEntries(units.map((unit) => {
    // On a host, from its folder there (target-as-asset design §3.7, TA3): found is yes, none is no; a folder not
    // there, or a host not read, could not tell.
    if (typeof unit.host_folder === "string") {
      const host = hosts.find((each) => each.name === unit.where?.host);
      if (!host?.where || !isHostFolder(unit.host_folder)) return [unit.name, null];
      const result = runOnHost(host, lockfileFindScript(unit.host_folder), (done) => done.status === 0 && parseLockfileFind(done.stdout) !== null);
      const found = result.status === "ok" ? parseLockfileFind(result.stdout) : null;
      // Any lockfile found is yes: which one is read, the saved one included, collect.mjs chooses and says.
      return [unit.name, !found || found.missing || found.unreadable ? null : found.found.length > 0];
    }
    if (typeof unit.commit !== "string" || typeof unit.folder !== "string") return [unit.name, null];
    // A commit this checkout does not have (a shallow clone, a fetch not made) is could not tell, not "no lockfile" (Codex, K6 round 4).
    if (run("git", ["-C", root, "show", `${unit.commit}:`]).status !== 0) return [unit.name, null];
    const found = (typeof unit.lockfile === "string" ? [{ lockfile: unit.lockfile }] : lockfileCandidates(unit.folder)).some(({ lockfile }) => run("git", ["-C", root, "show", `${unit.commit}:${lockfile}`]).status === 0);
    return [unit.name, found];
  }));
}

/**
 * For each release unit (route K), whether its file is in the work folder,
 * taken and checked by `release-artifact.mjs`: read from that script's
 * record. A record that says why not (a checksum mismatch, a refused
 * archive) gives the reason, in its own words.
 */
function releaseFacts(root, units) {
  return Object.fromEntries(units.map((unit) => {
    const { tag, file } = unit.where.release;
    if (typeof file !== "string") return [unit.name, { given: false, why: "no release file was given" }];
    const record = releaseRecord(root, tag, file);
    if (!record) return [unit.name, { given: false, why: "the release file is not in the work folder: take it again (node scripts/release-artifact.mjs)" }];
    if (typeof record.problem === "string") return [unit.name, { given: false, why: record.problem }];
    return [unit.name, { given: typeof record.sha256 === "string" }];
  }));
}

function printPlan(instance, result) {
  const lines = [`Plan for ${plain(instance.name)}:`];
  for (const part of result.parts) {
    // Left out is not a gap: no unit of it goes into the file (decisions 33 and 35).
    if (part.result === "left out") {
      lines.push(`  - ${plain(part.unit)} (${part.kind}): LEFT OUT of the file: ${plain(part.reason)}`);
      continue;
    }
    lines.push(`  - ${plain(part.unit)} (${part.kind}): ${part.result.toUpperCase()}${part.provisional ? " (PROVISIONAL)" : ""}${part.route ? `, route ${part.route}: ${plain(part.collects)}` : ""}${part.step ? `; step ${part.step}, ${STEP_WORDS[part.step]}` : ""}`);
    if (part.reason) lines.push(`      why: ${plain(part.reason)}${part.decided_by ? ` (probe ${part.decided_by})` : ""}`);
    if (part.fix) lines.push(`      you can: ${plain(part.fix)}`);
    for (const check of part.at_collection ?? []) lines.push(`      still to check when collecting: ${plain(check)}`);
    if (part.compared === false) lines.push("      its packages are collected but not compared: no advisory feed covers this release");
    const outside = part.outside;
    if (outside && (outside.snaps || outside.opt || outside.usr_local_bin)) {
      lines.push(`      outside the package database, not collected: ${[outside.snaps ? `${outside.snaps} snaps` : null, outside.opt ? `${outside.opt} entries in /opt` : null, outside.usr_local_bin ? `${outside.usr_local_bin} in /usr/local/bin` : null].filter(Boolean).join(", ")}`);
    }
  }
  for (const part of result.parts.filter((each) => each.kind === "host")) {
    // A listing that failed is said as that, never as "nothing runs" (TA1 rule 5; review checklist, finding 1).
    if (part.listing?.listed === false) lines.push(`  - containers on ${plain(part.unit)}: NOT LISTED: ${plain(part.listing.why)}. Do not read this as "no container runs". Fix it and probe again; or, on the person's word, collect with --not-covered ${plain(part.unit)}: its containers are said as not covered.`);
    else if (part.listing) lines.push(`  - containers on ${plain(part.unit)}: ${part.listing.count} running${part.listing.why ? ` (${plain(part.listing.why)})` : ""}`);
    if (part.ask_source_application) lines.push(`  - ask whether an application also runs from source on ${plain(part.unit)}, outside a container: the host's listing cannot show one`);
  }
  for (const entry of result.ambiguous ?? []) lines.push(`  - ${plain(entry.unit)} runs in ${entry.projects.length} Compose projects on ${plain(entry.host)} (${entry.projects.map(plain).join(", ")}): ask which one it is, save it as its compose_project, and save each other one as its own unit`);
  const offServer = new Set(result.parts.filter((part) => part.kind === "host" && part.result === "left out").map((part) => part.unit));
  for (const container of result.unnamed) {
    const where = container.ecs ? `in the deployed task of ${plain(container.ecs)}` : `on ${plain(container.host)}${container.project ? `, Compose project ${plain(container.project)}` : ""}`;
    const replicas = container.replicas > 1 ? ` (${container.replicas} replicas, one unit)` : "";
    // Only a container of an ECS task may be declined (rule 7); one on a host is a unit of the target (rule 5; Codex, TA1 round 3).
    const next = container.ecs ? `Offer it as a unit of this deployment target, named ${plain(container.unit.name)}; one the person declines is not covered: collect with --not-covered ${plain(`${container.ecs}/${container.name}`)}.`
      : offServer.has(container.host) ? `This machine is not the stack's server, so it may be another project's. Ask the person: when it is of the stack, add it as a unit named ${plain(container.unit.name)} and probe again.`
      : `Offer it as a unit of this deployment target, named ${plain(container.unit.name)}: every project on the host belongs to the deployment target, so it cannot be left out of the collection.`;
    lines.push(`  - running ${where} but not described: ${plain(container.name)}${replicas}. ${next}`);
  }
  // The order of collection (decision 32): with nothing of the stack running, the next step is not this plan's.
  if (result.runs === false && result.parts.some((part) => part.kind === "host")) lines.push("  Nothing of the stack runs here. Next, by the order of collection: node scripts/steps.mjs <repository> --target <name> (a release artifact, then the source).");
  else if (result.runs === null && result.unnamed.length > 0 && result.unnamed.every((container) => offServer.has(container.host))) lines.push("  Whether the stack runs here is not known: a container the answers do not name runs on this machine. When the person says none is of the stack: node scripts/steps.mjs <repository> --target <name> --nothing-runs.");
  if (result.syft.note) lines.push(`  Syft ${plain(result.syft.found)}: ${result.syft.note}.`);
  console.log(lines.join("\n"));
}

function main(argv) {
  const json = argv.includes("--json");
  const dryRun = argv.includes("--dry-run");
  const rest = argv.filter((arg) => arg !== "--json" && arg !== "--dry-run");
  const take = (flag) => {
    const index = rest.indexOf(flag);
    if (index === -1) return null;
    const value = rest[index + 1];
    if (!value || value.startsWith("--")) fail(USAGE);
    rest.splice(index, 2);
    return value;
  };
  const name = take("--instance");
  const approved = take("--approved");
  if (!name || (dryRun === Boolean(approved))) fail(USAGE);
  const root = path.resolve(onlyArgument(rest, USAGE));
  const instance = loadInstance(root, name);
  if (dryRun) {
    const list = instanceList(instance);
    console.log(json ? JSON.stringify({ commands: list.text, hash: list.hash }, null, 2) : `${list.text}\n\nHash: ${list.hash}\nAsk the person to approve this list (SKILL.md, "Make an SBOM of a deployed stack", step 7: a short summary, this list on request). If they approve it, run again with --approved ${list.hash}.`);
    return;
  }
  const list = approvedList(instance, approved);
  const hosts = hostsOf(instance);

  // Which Syft would collect: the installed one, or the copy downloaded with the person's yes (scripts/syft.mjs).
  const syft = syftStatus();
  const facts = { version: 1, local: { platform: process.platform, syft: syft.version, syft_way: syft.way, syft_offer: syft.offer }, hosts: {}, lockfile_exact: lockfileExact(root, instance.units.filter((unit) => unit.kind === "application"), instance.units.filter((unit) => unit.kind === "host")) };
  for (const unit of hosts) facts.hosts[unit.name] = probeHost(unit);
  const releases = instance.units.filter((unit) => unit.kind === "application" && unit.where?.release);
  if (releases.length > 0) facts.release = releaseFacts(root, releases);
  const ecs = ecsUnitsOf(instance);
  if (ecs.length > 0) facts.aws = Object.fromEntries(ecs.map((unit) => [unit.name, probeEcs(unit.where.aws_ecs, run)]));
  const result = plan(instance, facts, ROUTES);

  // The parts the record was made for: the gap report refuses a record of parts that changed since (Codex, K2b round 2).
  const parts = partsKey(instance);
  let target;
  try {
    target = writeInside(root, ["probes", `${recordName(instance)}.json`], `${JSON.stringify({ instance: instance.name, at: new Date().toISOString(), parts, hash: list.hash, facts, plan: result }, null, 2)}\n`);
  } catch (error) {
    fail(plain(error instanceof Error ? error.message : error));
  }

  const shown = redacted(result);
  if (json) console.log(JSON.stringify({ saved: path.relative(root, target), ...shown }, null, 2));
  else printPlan(instance, shown);
  // 0 when the collection can start: a provisional part's last check runs there, and collect.mjs says its result (owner,
  // TA4 run 2026-12-12: exit 1 read as a problem when nothing was wrong). A listing that failed or a unit to offer or
  // settle waits for the person (TA1 rules 5 and 7).
  // collect.mjs refuses on the same list (Codex, TA1 round 1).
  const settled = unsettledOf(result).length === 0;
  process.exitCode = settled && result.parts.every((part) => part.result === "supported" || part.result === "left out") ? 0 : 1;
}

main(targetArgs(process.argv.slice(2), USAGE));
