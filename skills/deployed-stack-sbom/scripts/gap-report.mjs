#!/usr/bin/env node
/**
 * The gap report (skill design §5.16): what the skill could not collect, in
 * coarse categories only, for the person to read and send, or not.
 *
 *   node scripts/gap-report.mjs <repository> --target <name> [--json]
 *
 * Reads the last probe record (`scripts/probe.mjs`). Writes the report to
 * `<repository>/.deployed-stack-sbom/gap-report.txt` and prints it, with a
 * `mailto:` link that holds the same text. It sends nothing: the person's
 * mail program does, if they choose (design §12, decision 13).
 *
 * Coarse facts only: the kind of each part, the matrix row, the probe that
 * decided, and categories such as the operating system release, the
 * container runtime and how many images have a registry digest. Never a
 * part's name, a host name, an address, an image or a package. The report is
 * run through the privacy check before it is written; a hit stops it.
 *
 * Exit: 0 written, 1 every part is supported (nothing to report), 2 a usage
 * error or no probe record.
 */

import { readFileSync } from "node:fs";
import { partsKey, writeInside } from "./files.mjs";
import path from "node:path";
import { privateKinds } from "./private-values.mjs";
import { fail, onlyArgument, plain } from "./cli.mjs";
import { loadInstance, recordName } from "./session.mjs";
import { targetArgs } from "./cli.mjs";

const USAGE = "Usage: node scripts/gap-report.mjs <repository> --target <name> [--json]";
const FOLDER = ".deployed-stack-sbom";
/** Where a report goes while only testers use the skill (design §5.16). */
const RECIPIENT = "support@cybershieldstudio.com";
const SUBJECT = "deployed-stack-sbom gap report";



/** An operating system release as a category: `ubuntu 24.04`, from /etc/os-release's ID and VERSION_ID only. */
const release = (os) => (os?.id ? `${os.id.replace(/[^a-z0-9._-]/g, "")} ${String(os.version ?? "").replace(/[^0-9a-z._-]/gi, "")}`.trim() : "not read");

/** The report's lines for one record: one paragraph for each part that is not fully supported. */
function reportLines(record) {
  const { facts, plan } = record;
  const lines = [
    "deployed-stack-sbom gap report",
    "",
    `This machine: ${facts.local?.platform ?? "unknown"}; Syft ${facts.local?.syft ?? "not found"}${facts.local?.syft_way === "downloaded" ? ", downloaded by the skill" : ""} (tested ${plan.syft?.tested ?? "?"})`,
    `Command list: ${String(record.hash ?? "").slice(0, 12)}`,
  ];
  const hostIndex = new Map();
  let hostCount = 0;
  const hostLabel = (name) => {
    if (!hostIndex.has(name)) hostIndex.set(name, ++hostCount);
    return `host ${hostIndex.get(name)}`;
  };
  let count = 0;
  plan.parts.forEach((part, index) => {
    // Left out is the person's word or the machine's kind (decisions 33 and 35), not a gap.
    if (part.result === "supported" || part.result === "left out") return;
    count += 1;
    lines.push("", `Part ${index + 1} (${part.kind}): ${part.result}`);
    lines.push(`  matrix row: ${part.row ?? "none"}${part.route ? `, route ${part.route}` : ""}`);
    lines.push(`  decided by: ${part.decided_by ?? "no probe (the part has no row, or its place is not answered)"}`);
    if (part.code) lines.push(`  code: ${part.code}`);
    // A container on ECS (route J): yes or no for each AWS probe, never a profile, a name or an id.
    const aws = facts.aws?.[part.unit];
    if (aws) lines.push(`  aws: CLI here ${aws.aws_cli ?? "not read"}, signed in ${aws.signed_in ?? "not read"}, ECS service, schedule or stack read ${aws.target_read ?? "not read"}, image digest ${aws.image_digest ?? "not read"}`);
    const host = part.kind === "host" ? facts.hosts?.[part.unit] : null;
    if (host) {
      lines.push(`  host: ${hostLabel(part.unit)}, ${release(host.os)}, package database ${host.package_manager ?? "none found"}`);
      lines.push(`  ssh: alias configured ${host.ssh_alias_configured ?? "n/a"}, reached without a prompt ${host.ssh_batch ?? "n/a"}`);
    }
  });
  const hosts = Object.entries(facts.hosts ?? {});
  if (count > 0 && hosts.length > 0) {
    lines.push("", "Hosts:");
    for (const [name, host] of hosts) {
      // An unknown stays unknown: a failed listing or digest read is never a count of 0 (Codex, K2b round 7).
      const running = Array.isArray(host.containers) ? host.containers : [];
      const unread = running.filter((container) => container.digests === null).length;
      const withDigest = running.filter((container) => container.digests > 0).length;
      const containers = host.containers_listed === false || !host.probed
        ? "running containers not known"
        : `${running.length} running containers, ${withDigest} with a registry digest${unread > 0 ? `, ${unread} not read` : ""}`;
      lines.push(`  ${hostLabel(name)}: ${release(host.os)}; docker ${host.docker ?? "not read"}${host.docker_without_sudo === false ? ", needs sudo" : ""}${host.podman ? "; podman present" : ""}; ${containers}`);
    }
  }
  return { lines, count };
}

function main(argv) {
  const json = argv.includes("--json");
  const rest = argv.filter((arg) => arg !== "--json");
  const at = rest.indexOf("--instance");
  const name = at === -1 ? null : rest[at + 1];
  if (!name || name.startsWith("--")) fail(USAGE);
  rest.splice(at, 2);
  const root = path.resolve(onlyArgument(rest, USAGE));
  const instance = loadInstance(root, name);
  const recordFile = path.join(root, FOLDER, "probes", `${recordName(instance)}.json`);
  let record;
  try {
    record = JSON.parse(readFileSync(recordFile, "utf8"));
  } catch {
    fail("No probe record for this deployment target: run scripts/probe.mjs first.");
  }
  if (record.parts !== partsKey(instance)) fail("The saved parts changed since the last probe: run scripts/probe.mjs again first.");
  const { lines, count } = reportLines(record);
  if (count === 0) {
    console.log(json ? JSON.stringify({ written: false, reason: "every part is supported; a provisional part is not a gap" }, null, 2) : "Every part is supported: there is nothing to report. A provisional part is not a gap: its last check runs when collecting.");
    process.exitCode = 1;
    return;
  }
  const text = `${lines.join("\n")}\n`;
  // Coarse by construction; checked anyway, because a release string comes from the host.
  const hits = text.split("\n").flatMap((line) => privateKinds(line));
  if (hits.length > 0) fail(`The report would hold something that looks like ${[...new Set(hits)].join(", ")}; it was not written.`);
  let target;
  try {
    target = writeInside(root, ["gap-report.txt"], text);
  } catch (error) {
    fail(plain(error instanceof Error ? error.message : error));
  }
  const mailto = `mailto:${RECIPIENT}?subject=${encodeURIComponent(SUBJECT)}&body=${encodeURIComponent(text)}`;
  if (json) console.log(JSON.stringify({ written: path.relative(root, target), parts: count, text, mailto }, null, 2));
  else console.log(`${text}\nWritten to ${path.relative(root, target)}. Nothing was sent.\nTo send it, open this link; your mail program shows the text first:\n${mailto}`);
}

main(targetArgs(process.argv.slice(2), USAGE));
