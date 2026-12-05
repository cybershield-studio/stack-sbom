/**
 * The capability check (skill design §5.15 step 2): for each part of an app
 * instance, whether a route can collect it, from the saved answers, the probe
 * facts and the support matrix in `routes.json`. Pure: no I/O, so it is
 * tested on recorded probe facts (design §5.15, "Testing the interview").
 *
 * The rules are the matrix's. This module only walks a row's probes in order
 * and stops at the first answer that is not yes. An answer of "could not
 * tell" stops the part too, with that reason: nothing is collected on a guess.
 */

import { coverageFor } from "./reader.mjs";

/** `1.55.0` against `1.55.0`: -1 older, 0 the same, 1 newer; null when either is not a version. */
export function compareVersions(found, tested) {
  const parts = (value) => (typeof value === "string" && /^\d+(?:\.\d+)*$/.test(value) ? value.split(".").map(Number) : null);
  const [a, b] = [parts(found), parts(tested)];
  if (!a || !b) return null;
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const difference = (a[index] ?? 0) - (b[index] ?? 0);
    if (difference !== 0) return Math.sign(difference);
  }
  return 0;
}

/** The purl type of each package manager the host route reads. */
const PACKAGE_TYPES = { "dpkg-query": "deb", rpm: "rpm", apk: "apk" };

/**
 * Every running container a part names: those of its Compose service, else
 * the one with its container name (design §14, identity). A service can run
 * several replicas, and each must be collectable (Codex, K2b round 2).
 */
export function containersOf(unit, host) {
  const all = Array.isArray(host?.containers) ? host.containers : [];
  // A saved Compose project keeps two projects on one host apart (Codex, K2b round 4).
  const containers = unit.compose_project ? all.filter((entry) => entry.project === unit.compose_project) : all;
  const byService = containers.filter((entry) => entry.service === unit.name);
  return byService.length > 0 ? byService : containers.filter((entry) => entry.name === unit.name);
}

/** Whether a part's containers come from more than one Compose project: which one is the part's cannot be told. */
const ambiguous = (running) => new Set(running.map((entry) => entry.project)).size > 1;

/**
 * Each probe's answer for one part: true, false, or null when it could not
 * tell. Facts that are absent read as null.
 */
function answer(probe, unit, instance, facts, routes) {
  // `facts.hosts[name].probed`: the host's probe script ran there and answered.
  const local = facts.local ?? {};
  const hostOf = (name) => (facts.hosts ?? {})[name] ?? null;
  const own = unit.kind === "host" ? hostOf(unit.name) : null;
  switch (probe) {
    case "ssh_alias_configured":
      return own?.ssh_alias_configured ?? null;
    case "ssh_batch":
      return own?.ssh_batch ?? null;
    case "linux_here":
      return local.platform === undefined ? null : local.platform === "linux";
    case "os_package_manager":
      // No release read from /etc/os-release: what the packages are cannot be told (Codex, K2b round 7).
      if (!own?.probed || !own.os?.id) return null;
      return typeof own.package_manager === "string" && Object.hasOwn(PACKAGE_TYPES, own.package_manager);
    case "host_reachable": {
      const host = instance.units.find((other) => other.kind === "host" && other.name === unit.where?.host);
      if (!host) return false;
      const probed = hostOf(host.name)?.probed;
      return probed === undefined ? null : probed === true;
    }
    case "docker_present": {
      const docker = hostOf(unit.where?.host)?.docker;
      return docker === undefined ? null : docker === "present";
    }
    case "docker_without_sudo": {
      const allowed = hostOf(unit.where?.host)?.docker_without_sudo;
      return allowed === undefined ? null : allowed;
    }
    case "container_running": {
      if (!hostOf(unit.where?.host) || hostOf(unit.where.host).containers_listed === false) return null;
      const running = containersOf(unit, hostOf(unit.where.host));
      return running.length === 0 ? false : ambiguous(running) ? null : true;
    }
    case "image_digest": {
      const running = containersOf(unit, hostOf(unit.where?.host));
      if (running.length === 0 || running.some((container) => container.digests === null)) return null;
      return running.every((container) => container.digests > 0);
    }
    case "syft_here": {
      const order = compareVersions(local.syft ?? null, routes.syft_tested);
      return local.syft === undefined ? null : order === null ? false : order >= 0;
    }
    // Route J (amendment 2026-12-04 §3.5): the AWS CLI's answers for this unit, from probe.mjs.
    case "aws_cli_here":
      return facts.aws?.[unit.name]?.aws_cli ?? null;
    case "aws_signed_in":
      return facts.aws?.[unit.name]?.signed_in ?? null;
    case "ecs_target_read":
      return facts.aws?.[unit.name]?.target_read ?? null;
    case "ecs_image_digest":
      return facts.aws?.[unit.name]?.image_digest ?? null;
    case "lockfile_exact": {
      // By the application itself: its lockfile at its saved live commit (Codex, K6 rounds 2 and 6). Not probed: could not tell.
      const byUnit = facts.lockfile_exact;
      if (!byUnit || typeof byUnit !== "object" || !Object.hasOwn(byUnit, unit.name)) return null;
      return byUnit[unit.name];
    }
    default:
      return null;
  }
}

/**
 * A probe's "no" rule, or the first of its `no_when` rules whose fact the
 * part's host holds: Docker absent where Podman runs has no route yet, where
 * nothing runs it is the person's to fix.
 */
function ruleFor(rule, unit, facts) {
  const hostName = unit.kind === "host" ? unit.name : unit.where?.host;
  const host = (facts.hosts ?? {})[hostName] ?? {};
  return (rule.no_when ?? []).find((when) => host[when.fact] === true) ?? rule.no;
}

/** The matrix row of a part: its kind and the shape of its `where`. */
export function rowOf(unit, routes) {
  const shape = unit.where && typeof unit.where === "object" ? Object.keys(unit.where)[0] : null;
  return routes.rows.find((row) => row.kind === unit.kind && row.where === shape) ?? null;
}

/**
 * One part's capability: `supported`, `supported in part` or `not
 * supported`, the row and route, and the probe that decided it. A part whose
 * `where` is not answered, or that no row covers, is not supported, by name.
 */
export function capabilityOf(unit, instance, facts, routes) {
  const base = { unit: unit.name, kind: unit.kind };
  const row = rowOf(unit, routes);
  // `code`: the code of `cybershield:not_collected` (guide §4.4). No route for the part is `no_route`;
  // a probe that could not read its answer is `no_access`; otherwise the probe's own rule says.
  if (!unit.where) return { ...base, row: null, route: null, evidence: null, result: "not supported", code: "no_route", decided_by: null, reason: "where it runs is not answered yet" };
  if (!row) return { ...base, row: null, route: null, evidence: null, result: "not supported", code: "no_route", decided_by: null, reason: "no route covers this kind of part here yet" };
  // A check that runs only when collecting is named with the part, never left out of "supported" (Codex, K2b round 3).
  const atCollection = (row.at_collection ?? []).map((check) => routes.checks_at_collection[check]);
  // Such a part is provisional: supported only once collection has run that check (Codex, K2b round 4).
  // Route J knows which: a task runs it now (`running`), or ECS starts it next (`deployed`); the row says the usual case.
  // Set before the walk, so a later probe's "no" keeps it too (Codex, K16 rounds 5 and 6).
  const found = facts.aws?.[unit.name]?.image_digest === true ? facts.aws[unit.name].evidence : null;
  let result = { ...base, row: row.id, route: row.route, evidence: found === "running" || found === "deployed" ? found : row.evidence, collects: row.collects, result: "supported", code: null, decided_by: null, reason: null, ...(atCollection.length > 0 ? { at_collection: atCollection, provisional: true } : {}) };
  for (const probe of row.probes) {
    const value = answer(probe, unit, instance, facts, routes);
    if (value === true) continue;
    const rule = routes.probes[probe];
    if (value === null) return { ...result, result: "not supported", code: "no_access", decided_by: probe, reason: `could not tell: ${rule.question.replace(/\?$/, "").toLowerCase()}` };
    const no = ruleFor(rule, unit, facts);
    // An AWS probe says which of its causes it was, in the route's own words (aws-ecs.mjs), never a name or an id.
    const aws = rule.detailed ? facts.aws?.[unit.name] : null;
    const outcome = { ...result, result: no.result, code: aws?.code ?? no.code, decided_by: probe, reason: typeof aws?.why === "string" ? aws.why : no.reason, ...(no.fix ? { fix: no.fix } : {}) };
    if (no.result === "not supported") return outcome;
    result = outcome;
  }
  return result;
}

/** What the host's packages will be compared against: the reader's coverage for its release. */
function hostCoverage(host) {
  const type = PACKAGE_TYPES[host?.package_manager];
  if (!type || !host?.os?.id) return null;
  return coverageFor(type, `${host.os.id}-${host.os.version ?? ""}`, host.os.id).compared;
}

/**
 * The plan for an instance (design §5.15 step 3): each part's capability,
 * with, for a host, whether its packages are compared and what lies outside
 * its package database; and the running containers no part names.
 */
export function plan(instance, facts, routes) {
  const parts = instance.units.map((unit) => {
    const capability = capabilityOf(unit, instance, facts, routes);
    if (unit.kind !== "host" || capability.result === "not supported") return capability;
    const host = (facts.hosts ?? {})[unit.name];
    return { ...capability, compared: hostCoverage(host), outside: host?.outside ?? null };
  });
  const unnamed = [];
  for (const host of instance.units.filter((unit) => unit.kind === "host")) {
    const running = (facts.hosts ?? {})[host.name]?.containers ?? [];
    const named = instance.units.filter((unit) => unit.kind === "container" && unit.where?.host === host.name);
    // Another Compose project's containers belong to another instance when the parts name their own project.
    const projects = new Set(named.map((unit) => unit.compose_project).filter(Boolean));
    for (const container of running) {
      if (projects.size > 0 && !projects.has(container.project)) continue;
      if (!named.some((unit) => unit.name === container.service || unit.name === container.name)) unnamed.push({ host: host.name, name: container.service || container.name });
    }
  }
  const syft = facts.local?.syft ?? null;
  const syftNewer = compareVersions(syft, routes.syft_tested) === 1;
  return { parts, unnamed, syft: { found: syft, tested: routes.syft_tested, ...(syftNewer ? { note: routes.probes.syft_here.newer } : {}) } };
}
