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
import { stepOf } from "./stack.mjs";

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
  // A saved Compose service is matched by that service only, never by a container's name (TA1 rule 6; review checklist, finding 10).
  if (unit.compose_service) return containers.filter((entry) => entry.service === unit.compose_service);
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
    // Route K: whether the release file is in the work folder, taken and checked (probe.mjs reads its record).
    case "release_file_given":
      return facts.release?.[unit.name]?.given ?? null;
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

/**
 * Why a host that is this machine gives no unit of its own, or null
 * (amendment 2026-12-20). The person said it is not the server the stack
 * runs on (decision 35): its packages say nothing about the stack. Or it is
 * a Mac (decision 33): never the server, and Docker Desktop's Linux VM is
 * not a host the person runs. Its containers are still read (route C). An
 * answer saved before the question has no `server`: it is collected as
 * before, and `answers.mjs show` lists the question as open.
 */
export function hostLeftOut(unit, local) {
  if (unit?.kind !== "host" || unit.where?.here !== true) return null;
  if (unit.server === false) return "the person said this machine is not the server the stack runs on, so its own packages are not collected";
  if (local?.platform === "darwin") return "this machine is a Mac, not the stack's server: its own packages are not collected, and Docker Desktop's Linux VM is not a host you run";
  return null;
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
  const base = { unit: unit.name, kind: unit.kind, step: stepOf(unit) };
  const row = rowOf(unit, routes);
  // Left out, not a gap: no unit of it goes into the file, and no probe of its own decides it.
  const leftOut = hostLeftOut(unit, facts.local);
  if (leftOut) return { ...base, row: null, route: null, evidence: null, result: "left out", code: null, decided_by: null, reason: leftOut };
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
    // A release file says its own, too: a checksum mismatch, a refused archive.
    const aws = rule.detailed ? facts.aws?.[unit.name] ?? facts.release?.[unit.name] : null;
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
 * Whether the host's containers were listed (TA1 rule 5; review checklist,
 * finding 1): a listing that failed is said as that, never read as "nothing
 * runs". Null when the host was not probed: its own part says why.
 */
export function listingOf(host) {
  if (!host?.probed) return null;
  if (host.docker === "absent") return host.podman ? { listed: false, why: "Podman runs here, not Docker: the skill has no route for its containers yet, so which run was not read" } : { listed: true, count: 0, why: "Docker is not installed: no container runs in it" };
  if (host.docker_without_sudo === false) return { listed: false, why: "docker is denied to this user, so the containers could not be listed: add the user to the docker group, then probe again" };
  if (host.docker_running === false) return { listed: false, why: "Docker is not running, so no container could be listed" };
  if (host.containers_listed !== true) return { listed: false, why: "the container listing (docker ps) failed, so which containers run is not known" };
  return { listed: true, count: Array.isArray(host.containers) ? host.containers.length : 0 };
}

/**
 * The running containers of one host as units (TA1 rule 5): one for each
 * Compose project and service, however many replicas; one for each other
 * container, by its name. Every project on the host belongs to its target.
 */
export function runningGroups(host) {
  const groups = new Map();
  for (const entry of Array.isArray(host?.containers) ? host.containers : []) {
    const key = entry.service ? `${entry.project}\n${entry.service}` : `\n\n${entry.name}`;
    const group = groups.get(key) ?? { project: entry.project || null, service: entry.service || null, name: entry.service || entry.name, replicas: 0 };
    group.replicas += 1;
    groups.set(key, group);
  }
  return [...groups.values()];
}

/**
 * What a plan leaves unsettled (TA1 rules 5 and 7): a host whose containers
 * were not listed, a running container no unit names, a unit two Compose
 * projects run. The person settles each before a collection (`collect.mjs`
 * refuses until then; Codex, TA1 rounds 1 and 2). `declinable`, by `name`:
 * what the person may leave not covered, one by one (`collect.mjs
 * --not-covered <name>`): a container of an ECS task (rule 7), by
 * `<unit>/<container>` with the name of the saved unit of that task, so two
 * tasks' sidecars of one name stay apart (Codex, TA1 round 3); and a host's
 * listing that failed, by the host's name. Never a running container on a
 * host, since every project on the host belongs to its target (rule 5), and
 * never a unit two projects run, which would be collected on a guess.
 */
export function unsettledOf(result) {
  const parts = Array.isArray(result?.parts) ? result.parts : [];
  return [
    ...parts.filter((part) => part.listing?.listed === false).map((part) => ({ declinable: true, name: part.unit, line: `containers on ${part.unit}: not listed: ${part.listing.why}` })),
    ...(Array.isArray(result?.unnamed) ? result.unnamed : []).map((container) => ({ declinable: Boolean(container.ecs), name: container.ecs ? `${container.ecs}/${container.name}` : container.name,
      line: `running ${container.ecs ? `in the deployed task of ${container.ecs}` : `on ${container.host}${container.project ? `, Compose project ${container.project}` : ""}`} but not described: ${container.name}` })),
    ...(Array.isArray(result?.ambiguous) ? result.ambiguous : []).map((entry) => ({ declinable: false, name: entry.unit, line: `${entry.unit} runs in ${entry.projects.length} Compose projects on ${entry.host}: which one it is is not saved` })),
  ];
}

/**
 * Whether anything of the stack runs (decision 32, step 1). A host's own
 * packages are not the stack. False sends the run to step 2, a release
 * artifact, then step 3, the source (`steps.mjs`). Null when a host's
 * containers were not listed: not known.
 *
 * What runs is not what can be collected (Codex, RK2 round 3): an
 * application on a platform, a container on ECS and an application run from
 * source on a host run on the person's word, whatever their probes say; a
 * container on a host runs when the host lists one for it, also when Syft
 * is missing; a running container still to offer as a unit runs too.
 */
export function runsOf(instance, facts, parts, unnamed = []) {
  // A container the answers do not name counts as the stack's on its server. On a machine the person said is not the server
  // (or a Mac), it may be another project's: whether the stack runs is then not known, and the person says (Codex, RK2 round 6).
  const notServer = new Set(instance.units.filter((unit) => hostLeftOut(unit, facts.local)).map((unit) => unit.name));
  if (unnamed.some((container) => container.ecs || !notServer.has(container.host))) return true;
  const said = instance.units.some((unit) => unit.kind !== "host" && stepOf(unit) === 1 && unit.where && (typeof unit.where.platform === "string" || unit.where.aws_ecs || (unit.kind === "application" && typeof unit.where.host === "string")));
  if (said) return true;
  const listed = instance.units.some((unit) => unit.kind === "container" && typeof unit.where?.host === "string" && containersOf(unit, (facts.hosts ?? {})[unit.where.host]).length > 0);
  if (listed) return true;
  // A host whose containers were not listed, also one that could not be reached or has no answer for where it is: not known,
  // never "nothing runs" (Antigravity, RK2).
  return unnamed.length > 0 || parts.some((part) => part.kind === "host" && part.listing?.listed !== true) ? null : false;
}

/** The ECS target of a unit, as stack.mjs keys it: units of one service, schedule or stack read one task definition. */
const ecsGroupKey = (ecs) => JSON.stringify([ecs.profile, ecs.region, ecs.stack ?? null, ecs.cluster ?? null, ecs.service ?? null, ecs.schedule ?? null]);

/**
 * The plan for an instance (design §5.15 step 3): each part's capability,
 * with, for a host, whether its packages are compared, what lies outside its
 * package database, and whether its containers were listed; the running
 * containers no part names, as units to offer (TA1 rule 5), on a host or in
 * an ECS task (rule 7); and the parts two Compose projects run alike.
 */
export function plan(instance, facts, routes) {
  const parts = instance.units.map((unit) => {
    const capability = capabilityOf(unit, instance, facts, routes);
    if (unit.kind !== "host") return capability;
    const host = (facts.hosts ?? {})[unit.name];
    // An application run from source is asked about, never assumed absent: the host's listing cannot show it (TA1 rule 5).
    const source = instance.units.some((other) => other.kind === "application" && other.where?.host === unit.name);
    const listing = listingOf(host);
    // A machine that is not the server runs no application of the stack from source: nothing to ask.
    if (capability.result === "left out") return { ...capability, ...(listing ? { listing } : {}), ask_source_application: false };
    const extra = { ...(listing ? { listing } : {}), ask_source_application: !source };
    if (capability.result === "not supported") return { ...capability, ...extra };
    return { ...capability, compared: hostCoverage(host), outside: host?.outside ?? null, ...extra };
  });
  const names = new Set(instance.units.map((unit) => unit.name));
  const unnamed = [];
  const ambiguousParts = [];
  for (const host of instance.units.filter((unit) => unit.kind === "host")) {
    const hostFacts = (facts.hosts ?? {})[host.name];
    if (!listingOf(hostFacts)?.listed) continue;
    const named = instance.units.filter((unit) => unit.kind === "container" && unit.where?.host === host.name);
    const groups = runningGroups(hostFacts);
    for (const unit of named) {
      const projects = [...new Set(containersOf(unit, hostFacts).map((entry) => entry.project))];
      if (projects.length > 1) ambiguousParts.push({ host: host.name, unit: unit.name, projects });
    }
    for (const group of groups) {
      const covered = named.some((unit) => containersOf(unit, hostFacts).some((entry) => (group.service ? entry.service === group.service && entry.project === (group.project ?? "") : entry.name === group.name)));
      if (covered) continue;
      // The service's own name when it is free; else the project's name before it, so two projects' `web` are saved apart (rule 6).
      const shared = groups.some((other) => other !== group && other.name === group.name);
      const name = !shared && !names.has(group.name) ? group.name : group.project ? `${group.project}-${group.name}` : group.name;
      unnamed.push({
        host: host.name, name: group.name, project: group.project, replicas: group.replicas,
        unit: { name, kind: "container", where: { host: host.name }, ...(group.project ? { compose_project: group.project } : {}), ...(group.service && name !== group.service ? { compose_service: group.service } : {}) },
      });
    }
  }
  // ECS (rule 7): the deployed task's containers, a sidecar the repository does not name included.
  const ecsGroups = new Map();
  for (const unit of instance.units.filter((each) => each.kind === "container" && each.where?.aws_ecs)) {
    const key = ecsGroupKey(unit.where.aws_ecs);
    ecsGroups.set(key, [...(ecsGroups.get(key) ?? []), unit]);
  }
  for (const units of ecsGroups.values()) {
    const listed = units.map((unit) => facts.aws?.[unit.name]?.containers).find((value) => Array.isArray(value));
    if (!listed) continue;
    for (const container of listed) {
      const covered = units.some((unit) => unit.where.aws_ecs.container === container || (!unit.where.aws_ecs.container && listed.length === 1));
      if (covered) continue;
      const { container: _container, ...base } = units[0].where.aws_ecs;
      unnamed.push({ ecs: units[0].name, name: container, unit: { name: names.has(container) ? `${container}-container` : container, kind: "container", where: { aws_ecs: { ...base, container } } } });
    }
  }
  const syft = facts.local?.syft ?? null;
  const syftNewer = compareVersions(syft, routes.syft_tested) === 1;
  // `way`: installed, or downloaded by the skill (scripts/syft.mjs); absent in a probe record from before the download.
  return { parts, unnamed, ambiguous: ambiguousParts, runs: runsOf(instance, facts, parts, unnamed), syft: { found: syft, tested: routes.syft_tested, ...(facts.local?.syft_way ? { way: facts.local.syft_way } : {}), ...(syftNewer ? { note: routes.probes.syft_here.newer } : {}) } };
}
