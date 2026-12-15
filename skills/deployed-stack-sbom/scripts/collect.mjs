#!/usr/bin/env node
/**
 * Collect the containers of an app instance (skill design §5.7 routes B and
 * C, guide §6.3): on each host, the fixed collection script names each
 * running container's image, digest, platform, start command and labels;
 * then Syft, on this machine, reads each image from its registry by that
 * digest, for that platform. A container on ECS (route J, amendment
 * 2026-12-04 §3): the AWS CLI names the digest a task runs, or the one ECS
 * will start next, and Syft reads it with a registry token for that read.
 *
 *   node scripts/collect.mjs <repository> --target <name> --approved <hash> [--not-covered <name>]... [--json]
 *
 * It needs the same approved list as `probe.mjs` (one list covers both), and
 * a probe record of the current parts made with that list: a part the plan
 * rejected is not collected. A probe that left the target's running units
 * unsettled (a host whose containers were not listed, a running container no
 * unit names, a unit two Compose projects run; TA1 rules 5 and 7) stops it
 * before anything is collected; it is read again from the record's facts,
 * never taken from the record's plan. `--not-covered <name>`, once for each,
 * is the person's word, given in a run they watch, that a container of an
 * ECS task they declined (`<unit>/<container>`), or a host whose containers
 * could not be listed (the host's name), is left out: each is said as not covered. It never settles
 * a running container on a host (rule 5: it is a unit of the target) or a
 * unit two projects run, and `repeat.mjs` never passes it. A name the person
 * saved, on their yes, as a unit's `not_covered` counts as passed, in every
 * run and in a repeat, and is said each time; a saved name the probe no
 * longer leaves (the sidecar gone, the listing working again) covers nothing:
 * it is said as stale and ignored, and anything new still stops it (owner,
 * 2026-12-12). A host's own packages come from its package
 * database (route D, guide §6.4). An application's packages come from its
 * lockfile at the live commit the person gave (route A); an image that
 * bundles its app gets its lockfile at the commit the image names (guide
 * §6.7). Both are read with `git show`: no checkout, nothing run.
 *
 * Everything collected stays on this machine, in
 * `<repository>/.deployed-stack-sbom/parts/<instance>/`: the facts name
 * images and registries, so the folder's `.gitignore` keeps them out of a
 * commit, and this script prints only what the privacy check lets through.
 * `build.mjs` makes the file from them.
 *
 * Exit: 0 every part collected, 1 one or more not collected, 2 a
 * usage error, the list not approved, no current probe record, or the
 * target's running units not settled.
 */

import { randomUUID } from "node:crypto";
import { copyFileSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { awsRunner, ecrAuth, resolveEcs } from "./aws-ecs.mjs";
import { containersOf, unsettledOf } from "./capability.mjs";
import { declinesKey, folderInside, partsKey, writeInside } from "./files.mjs";
import { HOST_PACKAGES_SCRIPT, packagesComplete, parseHostPackages } from "./host-packages.mjs";
import { imageLayers } from "./layers.mjs";
import { lockfileCandidates, npmClosure, pnpmClosure, targetOf } from "./lockfile.mjs";
import { COLLECT_SCRIPT, parseCollectOutput } from "./host-script.mjs";
import { approvedList, baseAtRevision, currentProbe, fail, fileName, loadInstance, onlyArgument, plain, recordName, redacted, run, runOnHost } from "./session.mjs";
import { commandNow, noSyftLine, syftStatus } from "./syft.mjs";
import { counted, targetArgs } from "./cli.mjs";

const USAGE = "Usage: node scripts/collect.mjs <repository> --target <name> --approved <hash> [--not-covered <name>]... [--json]";
/** A large image takes minutes over a home connection (design §14). */
const SYFT_TIMEOUT = 30 * 60 * 1000;

/** `not_collected` (guide §4.4): a code, and a reason with no host name, address or secret. */
const notCollected = (code, reason) => ({ status: "not collected", code, reason });

/** The collection script ran to its end: its listing's status is there. */
const listed = (result) => result.status === 0 && /^status \d+$/m.test(result.stdout);

/**
 * The registry digest to read: the one of the repository the container was
 * started from (`caddy:2-alpine` → `caddy@sha256:…`), else the only one.
 * Several repositories and none of them the configured one: could not tell.
 */
function digestFor(container) {
  const digests = container.digests ?? [];
  // Docker Hub's names are one repository however written: `caddy`, `library/caddy`, `docker.io/library/caddy` (Codex, K3 round 3).
  const repository = (reference) => {
    let name = reference.replace(/@sha256:[0-9a-f]+$/, "").replace(/:[^/:]+$/, "");
    name = name.replace(/^(?:docker\.io|index\.docker\.io|registry-1\.docker\.io)\//, "");
    return name.includes("/") ? name : `library/${name}`;
  };
  const wanted = repository(container.configured);
  const same = digests.filter((digest) => repository(digest) === wanted);
  if (same.length > 0) return same[0];
  return digests.length === 1 ? digests[0] : null;
}

/** The C library of an image's OS, by the name Syft gives the OS (its os-release `ID`). */
const LIBC_BY_OS = { alpine: "musl", debian: "glibc", ubuntu: "glibc", amzn: "glibc", rhel: "glibc", centos: "glibc", fedora: "glibc", rocky: "glibc", almalinux: "glibc", ol: "glibc", wolfi: "glibc" };

/**
 * Whether the base of an image the person builds has `ONBUILD` steps (guide
 * §6.3 step 7.2): read from the base's config in its registry with `docker
 * buildx imagetools inspect`, which pulls nothing. The base is the
 * Dockerfile's at the commit the image names, as `image_base` is. Its tag
 * can name another build now, so its layer IDs are kept too: `layers.mjs`
 * checks them against the image (Codex, K10 round 2).
 * Returns `{ onbuild, base_layers }`, or `{ why }` when it cannot tell.
 */
function baseOnBuild(root, unit, container) {
  const { base, why } = baseAtRevision(root, unit, container.revision);
  if (why) return { why };
  // Built from nothing: no base, so no ONBUILD step and no layer of its own.
  if (base.toLowerCase() === "scratch") return { onbuild: false, base_layers: [] };
  const inspect = run("docker", ["buildx", "imagetools", "inspect", base, "--format", "{{json .Image}}"], { timeout: 2 * 60 * 1000 });
  if (inspect.status !== 0) return { why: "the base image's config could not be read from its registry (docker buildx imagetools inspect)" };
  let image;
  try {
    image = JSON.parse(inspect.stdout);
  } catch {
    return { why: "the base image's config could not be read from its registry (docker buildx imagetools inspect)" };
  }
  // A base for several platforms is keyed by platform; one for a single platform is the config itself.
  const config = image?.config ? image : image?.[container.platform] ?? image?.[container.platform.split("/").slice(0, 2).join("/")];
  if (!config || typeof config !== "object") return { why: "the base image has no config for the image's platform" };
  const steps = config.config?.OnBuild;
  const layers = Array.isArray(config.rootfs?.diff_ids) ? config.rootfs.diff_ids.filter((id) => typeof id === "string") : null;
  if (layers === null) return { why: "the base image's config has no layers" };
  return { onbuild: Array.isArray(steps) && steps.length > 0, base_layers: layers };
}

/**
 * One container part: its facts on the host, then Syft's read of its image.
 * `scans` holds this run's reads by digest, platform and kind: two parts that
 * run one image (a web and a worker service) are read once.
 */
function collectPart(root, folder, unit, host, scans, syft) {
  if (!host) return notCollected("no_access", "the host it runs on could not be reached to collect it");
  if (host.listed === false) return notCollected("no_access", "the host's running containers could not be listed");
  const running = containersOf(unit, host);
  if (running.length === 0) return notCollected("no_access", "no running container belongs to it now");
  if (new Set(running.map((entry) => entry.project)).size > 1) return notCollected("no_access", "two Compose projects run a service of this name: save the part's compose_project");
  const images = new Set(running.map((entry) => JSON.stringify([entry.digests, entry.platform])));
  if (images.size > 1) return notCollected("no_access", "its replicas run different images, as during a deploy: collect again when the deploy ends");
  const container = running[0];
  if (!container.digests || container.digests.length === 0) {
    return notCollected("no_route", "the image was built on the host and has no registry digest; streaming it over ssh is not built yet");
  }
  const digest = digestFor(container);
  if (!digest) return notCollected("no_access", "the image has digests in several repositories, none of them the one it was started from");
  if (!container.platform) return notCollected("no_access", "the image's platform could not be read");
  const file = path.join(folder, `${fileName(unit.bom_ref)}.cdx.json`);
  // For an image the person builds, Syft's own JSON too: only it holds the image's history and layers (guide §6.3 step 7.1).
  const own = unit.image_source === "own";
  const raw = path.join(folder, `${fileName(unit.bom_ref)}.syft.json`);
  const layersFile = `${fileName(unit.bom_ref)}.layers.json`;
  for (const old of [file, raw, path.join(folder, layersFile)]) rmSync(old, { force: true });
  const key = JSON.stringify([digest, container.platform, own]);
  let read = scans.get(key);
  if (read) {
    if (read.packages !== null) copyFileSync(read.file, file);
  } else {
    read = scanImage(syft, digest, container.platform, file, own ? raw : null);
    scans.set(key, read);
  }
  // Route B's last check (routes.json `registry_read`): the read itself.
  if (read.packages === null) return notCollected("no_access", read.why ?? "this machine could not read the image from its registry: log in to the registry on this machine, then collect again");
  let layers = null;
  if (own) {
    try {
      if (!read.layers) throw new Error("no layers");
      writeFileSync(path.join(folder, layersFile), `${JSON.stringify(read.layers)}\n`, { flag: "wx" });
      layers = { file: layersFile, ...baseOnBuild(root, unit, container) };
    } catch {
      layers = { why: "Syft's output has no image history or layers" };
    }
  }
  return {
    status: "collected",
    file: path.basename(file),
    packages: read.packages,
    digest,
    platform: container.platform,
    libc: read.libc,
    ...(layers ? { layers } : {}),
    configured: container.configured,
    entrypoint: container.entrypoint,
    cmd: container.cmd,
    source: container.source,
    revision: container.revision,
  };
}

/** The image's config from Syft's own JSON: its labels and its start command, for an image read with no host to ask (route J). */
function imageConfig(syftJson) {
  const metadata = syftJson?.source?.metadata;
  let config = metadata?.config;
  if (typeof config === "string") {
    try {
      config = JSON.parse(Buffer.from(config, "base64").toString("utf8"));
    } catch {
      config = null;
    }
  }
  const words = (value) => (Array.isArray(value) && value.every((word) => typeof word === "string") ? value : value == null ? [] : null);
  const labels = config?.config?.Labels && typeof config.config.Labels === "object" ? config.config.Labels : {};
  const label = (name) => (typeof labels[name] === "string" && labels[name].trim() !== "" ? labels[name] : null);
  return { entrypoint: words(config?.config?.Entrypoint), cmd: words(config?.config?.Cmd), source: label("org.opencontainers.image.source"), revision: label("org.opencontainers.image.revision") };
}

/**
 * Syft's read of one image into `file`, and into `raw` its own JSON, of which
 * only the history and layer IDs are kept (guide §6.3 step 7), with the
 * image's config when `withConfig`: Syft's whole JSON, with every file's
 * record, is removed. `env` gives Syft a registry token for this read only.
 * `syft` is which Syft runs (`syftStatus`): the installed one, or the
 * downloaded copy, checked again before this scan. `packages` null: not
 * read, with `why` when it was never run.
 */
function scanImage(syft, digest, platform, file, raw, { env = null, withLayers = true, withConfig = false } = {}) {
  const program = commandNow(syft);
  if (program === null) return { file, packages: null, libc: null, layers: null, config: null, why: "the Syft the skill downloaded changed since it was checked, so it was not run: delete its folder and download it again (node scripts/syft.mjs --download)" };
  const scan = run(program, ["scan", `registry:${digest}`, "--platform", platform, "-q", "-o", `cyclonedx-json=${file}`, ...(raw ? ["-o", `syft-json=${raw}`] : [])], { timeout: SYFT_TIMEOUT, env: { SYFT_CHECK_FOR_APP_UPDATE: "false", ...(env ?? {}) } });
  let packages = null;
  let libc = null;
  try {
    const document = JSON.parse(readFileSync(file, "utf8"));
    packages = (document.components ?? []).filter((component) => component?.type === "library").length;
    // The C library a bundled app's packages are chosen for (`@img/sharp-linuxmusl-x64` on Alpine): known only from the image's OS.
    const os = (document.components ?? []).find((component) => component?.type === "operating-system")?.name;
    // Known names only; another OS leaves it unknown, so no package is left out for it (Codex, K6 round 10).
    libc = LIBC_BY_OS[os] ?? null;
  } catch {
    packages = null;
  }
  if (scan.status !== 0 || packages === null) {
    rmSync(file, { force: true });
    if (raw) rmSync(raw, { force: true });
    return { file, packages: null, libc: null, layers: null, config: null };
  }
  let layers = null;
  let config = null;
  if (raw) {
    try {
      const document = JSON.parse(readFileSync(raw, "utf8"));
      layers = withLayers ? imageLayers(document) : null;
      config = withConfig ? imageConfig(document) : null;
    } catch {
      layers = null;
      config = null;
    }
    rmSync(raw, { force: true });
  }
  return { file, packages, libc, layers, config };
}

/**
 * The start command ECS runs (route J): the task definition's entry point and
 * command where it sets them, else the image's own.
 */
const ecsStart = (container, config) => ({
  entrypoint: container.entryPoint.length > 0 ? container.entryPoint : config?.entrypoint ?? null,
  cmd: container.command.length > 0 ? container.command : config?.cmd ?? null,
});

/**
 * A container on ECS (route J): the digest from the AWS CLI, asked again now
 * (the probe can be an hour old), then Syft's read of it, with the
 * registry's token for an image in ECR. The same facts as a container on a
 * Docker host, from the image's own config, and `evidence`: `running` when a
 * task runs it now, `deployed` when ECS will start it next (decision 24).
 */
function collectEcs(root, folder, unit, scans, syft) {
  const ecs = unit.where.aws_ecs;
  const target = resolveEcs(ecs, awsRunner(ecs, run));
  if (!target.ok) return notCollected(target.code, target.why);
  const file = path.join(folder, `${fileName(unit.bom_ref)}.cdx.json`);
  const raw = path.join(folder, `${fileName(unit.bom_ref)}.syft.json`);
  const layersFile = `${fileName(unit.bom_ref)}.layers.json`;
  for (const old of [file, raw, path.join(folder, layersFile)]) rmSync(old, { force: true });
  const own = unit.image_source === "own";
  const key = JSON.stringify([target.digest, target.platform, own, "ecs"]);
  let read = scans.get(key);
  let authWhy = null;
  if (read) {
    if (read.packages !== null) copyFileSync(read.file, file);
  } else {
    const auth = ecrAuth(ecs, target.digest, run);
    authWhy = auth.why ?? null;
    read = scanImage(syft, target.digest, target.platform, file, raw, { env: auth.env, withLayers: own, withConfig: true });
    scans.set(key, read);
  }
  if (read.packages === null) return notCollected("no_access", read.why ?? authWhy ?? "this machine could not read the image from its registry: check that the profile may pull from ECR (ecr:GetAuthorizationToken, ecr:BatchGetImage, ecr:GetDownloadUrlForLayer), then collect again");
  let layers = null;
  if (own) {
    try {
      if (!read.layers) throw new Error("no layers");
      writeFileSync(path.join(folder, layersFile), `${JSON.stringify(read.layers)}\n`, { flag: "wx" });
      layers = { file: layersFile, ...baseOnBuild(root, unit, { revision: read.config?.revision ?? null, platform: target.platform }) };
    } catch {
      layers = { why: "Syft's output has no image history or layers" };
    }
  }
  // A schedule with an input may start another command: none is said then.
  const start = target.commandKnown ? ecsStart(target.container, read.config) : { entrypoint: null, cmd: null };
  return {
    status: "collected",
    file: path.basename(file),
    packages: read.packages,
    digest: target.digest,
    platform: target.platform,
    libc: read.libc,
    ...(layers ? { layers } : {}),
    configured: target.container.image,
    entrypoint: start.entrypoint,
    cmd: start.cmd,
    source: read.config?.source ?? null,
    revision: read.config?.revision ?? null,
    evidence: target.evidence,
    ...(target.commandKnown ? {} : { start_unknown: true }),
  };
}

/**
 * A lockfile's production closure at a commit, read with `git show` (no
 * checkout, nothing run), saved for build.mjs: the first candidate the
 * commit has. Returns the saved file's name and the counts, or why not.
 */
function readLockfile(root, instance, unit, commit, candidates, target = null) {
  if (run("git", ["-C", root, "show", `${commit}:`]).status !== 0) return { error: "this checkout does not have that commit: fetch it (git fetch), then collect again" };
  // Each candidate read when first needed: the deepest folder with a lockfile ends the search, and the folders above it are never read.
  const shownOf = new Map();
  const show = (candidate) => {
    if (!shownOf.has(candidate.lockfile)) shownOf.set(candidate.lockfile, run("git", ["-C", root, "show", `${commit}:${candidate.lockfile}`]));
    return shownOf.get(candidate.lockfile);
  };
  for (const candidate of candidates) {
    const { lockfile, importer } = candidate;
    const shown = show(candidate);
    if (shown.status !== 0) continue;
    // Both kinds in one folder, as after a change of package manager: which one built the app is the person's to say (Codex, K6 round 5).
    const other = candidates.find((entry) => entry.importer === importer && entry.lockfile !== lockfile && show(entry).status === 0);
    if (other) return { error: `${lockfile} and ${other.lockfile} are both there at that commit: ask which one built the app, and save it as the part's lockfile` };
    const shipped = Array.isArray(unit.dev_shipped) ? unit.dev_shipped : [];
    const closure = lockfile.endsWith("pnpm-lock.yaml") ? pnpmClosure(shown.stdout, importer, shipped, target) : npmClosure(shown.stdout, importer, shipped, target);
    if (!closure) return { error: `${lockfile} at that commit could not be read for ${importer === "." ? "its root" : importer} (pnpm: lockfile version 9 only)` };
    // A name the person said ships, and the lockfile does not list: never dropped without a word (Codex, K6 round 2).
    if (closure.missing.length > 0) return { error: `dev_shipped names that ${lockfile} does not list as a development dependency: ${closure.missing.join(", ")}` };
    // A workspace's lockfile read for its root, because no folder was saved: the root app's packages, not the bundled app's (Codex, K6 round 8).
    if (closure.workspace && typeof unit.folder !== "string") return { error: `${lockfile} is a workspace's, with several apps: save the folder of the app the image bundles as the part's folder ("." for the root app)` };
    // An incomplete lockfile would give a closure that ends early, saved as if whole (Codex, K6 round 4).
    if (closure.unresolved.length > 0) return { error: `${lockfile} at that commit does not resolve ${closure.unresolved.length} package${closure.unresolved.length === 1 ? "" : "s"} it needs (${closure.unresolved.slice(0, 3).join(", ")}${closure.unresolved.length > 3 ? ", …" : ""}): run the package manager's install at that commit and commit the lockfile` };
    const file = `${fileName(unit.bom_ref)}.lock.json`;
    const saved = { commit, lockfile, importer, direct: [...closure.direct], edges: Object.fromEntries([...closure.edges].map(([pair, children]) => [pair, [...children]])) };
    try {
      writeInside(root, ["parts", recordName(instance), file], `${JSON.stringify(saved)}\n`);
    } catch (error) {
      return { error: plain(error instanceof Error ? error.message : error) };
    }
    return { file, packages: closure.edges.size, lockfile };
  }
  return { error: "no pnpm-lock.yaml or package-lock.json at that commit, in its folder or above" };
}

/** An application on a platform or a host (route A): the lockfile for its folder, at the commit it serves now, or the one checked out on its host (question 6). */
function collectApplication(root, instance, unit) {
  if (typeof unit.commit !== "string") return notCollected("no_access", "its live commit is not saved: ask question 6 of references/questions.md");
  if (typeof unit.folder !== "string") return notCollected("no_access", "its folder is not saved: ask which folder it is built from");
  const read = readLockfile(root, instance, unit, unit.commit, typeof unit.lockfile === "string" ? savedCandidates(unit) : lockfileCandidates(unit.folder));
  if (read.error) return notCollected("no_access", `${read.error}: check the saved commit`);
  return { status: "collected", file: read.file, packages: read.packages, lockfile: read.lockfile, commit: unit.commit };
}

/** The saved lockfile of an app (an image's bundled one, or an application's), for the saved app folder when it is a workspace's. */
function savedCandidates(unit) {
  const base = unit.lockfile.includes("/") ? unit.lockfile.slice(0, unit.lockfile.lastIndexOf("/")) : "";
  const folder = typeof unit.folder === "string" ? unit.folder : base || ".";
  const inside = base === "" ? folder : folder === base ? "." : folder.startsWith(`${base}/`) ? folder.slice(base.length + 1) : null;
  return inside === null ? [] : [{ lockfile: unit.lockfile, importer: inside === "" ? "." : inside }];
}

/** A host's own packages (route D): the package script, here or over ssh, parsed on this machine. */
function collectHost(root, instance, unit) {
  const result = runOnHost(unit, HOST_PACKAGES_SCRIPT, packagesComplete);
  if (result.status !== "ok") return notCollected("no_access", "the host could not be reached to list its packages");
  const facts = parseHostPackages(result.stdout);
  if (!facts.manager) return notCollected("no_route", "the host's package database is not dpkg, apk or rpm");
  if (!facts.listed) return notCollected("no_access", "the host's package list could not be read");
  // Both are in every package URL's distro qualifier: without the version, none could be compared (Codex, K4 round 4).
  if (!facts.os.id || !facts.os.version_id) return notCollected("no_access", "the host's release could not be read from /etc/os-release");
  const file = `${fileName(unit.bom_ref)}.host.json`;
  // The shared writer: a link at this name is refused, never followed (Codex, K4 round 3).
  try {
    writeInside(root, ["parts", recordName(instance), file], `${JSON.stringify(facts)}\n`);
  } catch (error) {
    return notCollected("no_access", plain(error instanceof Error ? error.message : error));
  }
  return { status: "collected", file, packages: facts.packages.length, manager: facts.manager };
}

function main(argv) {
  const json = argv.includes("--json");
  const rest = argv.filter((arg) => arg !== "--json");
  const take = (flag) => {
    const index = rest.indexOf(flag);
    if (index === -1) return null;
    const value = rest[index + 1];
    if (!value || value.startsWith("--")) fail(USAGE);
    rest.splice(index, 2);
    return value;
  };
  const declined = [];
  for (let value = take("--not-covered"); value !== null; value = take("--not-covered")) declined.push(value);
  const name = take("--instance");
  const approved = take("--approved");
  if (!name) fail(USAGE);
  const root = path.resolve(onlyArgument(rest, USAGE));
  const instance = loadInstance(root, name);
  const list = approvedList(instance, approved);

  // The record of the current parts, made with this list, at most an hour old, and its plan made again from its facts (Codex, K3 round 1; TA1 round 2).
  const { probe, plan: current, problem } = currentProbe(root, instance, list.hash);
  if (problem) fail(problem);
  // The target's running units come from what runs, before a collection (TA1 rules 5 and 7; Codex, TA1 rounds 1 and 2).
  const unsettled = unsettledOf(current);
  // The person's saved declines (owner, 2026-12-12): each counts as passed while the probe still leaves it to decline.
  // One it no longer leaves covers nothing new: said as stale, and ignored (a listing that works is settled from what runs, rule 5).
  const saved = [...new Set(instance.units.flatMap((unit) => (Array.isArray(unit.not_covered) ? unit.not_covered : [])))];
  const stale = saved.filter((name) => !unsettled.some((entry) => entry.declinable && entry.name === name));
  const staleLines = stale.map((name) => `${redacted(name)}: saved as not covered, but the probe no longer leaves it to decline; ignored. Remove it from not_covered with the person (scripts/answers.mjs save)`);
  const fromSaved = saved.filter((name) => !stale.includes(name) && !declined.includes(name));
  declined.push(...fromSaved);
  const unknown = declined.filter((name) => !unsettled.some((entry) => entry.name === name));
  if (unknown.length > 0) fail(`--not-covered names nothing the probe left to decline: ${unknown.map((name) => plain(redacted(name))).join(", ")}. Nothing was collected.`);
  // One name, one thing: a name two entries share is refused, never taken for both (Codex, TA1 round 3).
  const shared = declined.filter((name) => unsettled.filter((entry) => entry.declinable && entry.name === name).length > 1);
  if (shared.length > 0) fail(`--not-covered names more than one thing the probe left: ${shared.map((name) => plain(redacted(name))).join(", ")}. Nothing was collected: rename a unit so each has its own name, save, and probe again.`);
  const left = unsettled.filter((entry) => !(entry.declinable && declined.includes(entry.name)));
  // What runs as not covered, a saved decline included, is said in a run that stops too: nothing is silent (Codex, saved decline round 1).
  const notCovered = unsettled.filter((entry) => !left.includes(entry)).map((entry) => `${redacted(entry.line)}${fromSaved.includes(entry.name) ? " (saved as not covered)" : ""}`);
  if (left.length > 0) {
    fail([`Nothing was collected: the units of ${plain(instance.name)} are not settled with what runs.`, ...left.map((entry) => `  - ${plain(redacted(entry.line))}`),
      ...notCovered.map((line) => `  - NOT COVERED, the person's word: ${plain(line)}`), ...staleLines.map((line) => `  - STALE: ${plain(line)}`),
      "Settle them with the person: save each running container on a host as a unit of this deployment target, and the Compose project of a unit two projects run (scripts/answers.mjs save), then probe again. A container of an ECS task the person declines, or a host whose containers could not be listed that they leave as it is, takes --not-covered <name>, one for each (<unit>/<container> for an ECS task's container, as the probe prints it; the host's name for its listing), in a run they watch, or saved on their yes as the unit's not_covered so a repeat takes it too: it is said as not covered. A repeat stops here: run the skill with the person."].join("\n"));
  }
  const planned = new Map(current.parts.map((part) => [part.unit, part]));

  let folder;
  try {
    folder = folderInside(root, ["parts", recordName(instance)]);
  } catch (error) {
    fail(plain(error instanceof Error ? error.message : error));
  }

  // Syft as it is now, not as the probe found it: a version swapped in between, or a downloaded copy changed, is checked again (Codex, K3 round 2).
  // Never a download here: a repeat runs with no one to ask (scripts/syft.mjs).
  const syft = syftStatus();
  const syftProblem = syft.way === null ? noSyftLine(syft) : null;

  // Each host with a container part to collect is asked once.
  const hostFacts = {};
  for (const host of instance.units.filter((unit) => unit.kind === "host" && unit.where)) {
    const wanted = instance.units.some((unit) => unit.kind === "container" && unit.where?.host === host.name && planned.get(unit.name)?.result !== "not supported");
    if (!wanted) continue;
    const result = runOnHost(host, COLLECT_SCRIPT, listed);
    hostFacts[host.name] = result.status === "ok" ? parseCollectOutput(result.stdout) : null;
  }

  const units = {};
  const scans = new Map();
  for (const unit of instance.units) {
    const part = planned.get(unit.name);
    if (unit.kind === "host") units[unit.name] = !part || part.result === "not supported" ? notCollected(part?.code ?? "no_route", part?.reason ?? "the plan has no result for it") : collectHost(root, instance, unit);
    else if (unit.kind === "application") units[unit.name] = !part || part.result === "not supported" ? notCollected(part?.code ?? "no_route", part?.reason ?? "the plan has no result for it") : collectApplication(root, instance, unit);
    else if (!part || part.result === "not supported") units[unit.name] = notCollected(part?.code ?? "no_route", part?.reason ?? "the plan has no result for it");
    else if (syftProblem) units[unit.name] = notCollected("no_access", `${syftProblem}; then collect again`);
    else {
      units[unit.name] = unit.where?.aws_ecs ? collectEcs(root, folder, unit, scans, syft) : collectPart(root, folder, unit, hostFacts[unit.where?.host], scans, syft);
      // The app an image bundles (guide §6.7): its lockfile at the commit the image names, added in build.mjs.
      const collected = units[unit.name];
      if (collected.status === "collected" && typeof unit.lockfile === "string") {
        const revision = collected.revision;
        const candidates = savedCandidates(unit);
        const read = !(revision && /^[0-9a-f]{7,40}$/.test(revision)) ? { error: "the image names no commit it was built from (org.opencontainers.image.revision)" }
          : candidates.length === 0 ? { error: "the saved folder is not inside the lockfile's folder" } : readLockfile(root, instance, unit, revision, candidates, targetOf(collected.platform, collected.libc));
        if (read.error) collected.lock_error = read.error;
        else Object.assign(collected, { lock_file: read.file, lock_commit: revision, lock_packages: read.packages });
      }
    }
  }

  // `id`: what the built file is bound to, so a later collection, even in the same second, is never taken for this one (Codex, K5 round 1).
  const record = { instance: instance.name, id: randomUUID(), at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"), probe_at: probe.at, parts: partsKey(instance), declines: declinesKey(instance), hash: list.hash, syft: syft.way === null ? null : syft.version, syft_way: syft.way, units, ...(notCovered.length > 0 ? { not_covered: notCovered } : {}), ...(staleLines.length > 0 ? { stale_not_covered: staleLines } : {}) };
  try {
    writeInside(root, ["parts", recordName(instance), "collection.json"], `${JSON.stringify(record, null, 2)}\n`);
  } catch (error) {
    fail(plain(error instanceof Error ? error.message : error));
  }

  // The person's summary: counts and reasons. Image names and digests stay in the record.
  const summary = Object.entries(units).map(([unit, entry]) => ({ unit, status: entry.status,
    ...(entry.status === "collected" ? { packages: entry.packages, ...(entry.lock_packages ? { lockfile_packages: entry.lock_packages } : {}), ...(entry.lock_error ? { lockfile_not_added: entry.lock_error } : {}) } : { code: entry.code, reason: entry.reason }) }));
  const shown = redacted(summary);
  if (json) console.log(JSON.stringify({ units: shown, ...(notCovered.length > 0 ? { not_covered: notCovered } : {}), ...(staleLines.length > 0 ? { stale_not_covered: staleLines } : {}) }, null, 2));
  else {
    console.log([`Collected for ${plain(instance.name)}:`, ...shown.map((entry) => (entry.status === "collected"
      ? `  - ${plain(entry.unit)}: collected, ${counted(entry.packages, "package")}${entry.lockfile_packages ? `, and ${entry.lockfile_packages} from its lockfile` : ""}${entry.lockfile_not_added ? `; its lockfile not added: ${plain(entry.lockfile_not_added)}` : ""}`
      : `  - ${plain(entry.unit)}: NOT COLLECTED (${entry.code}): ${plain(entry.reason)}`)), ...notCovered.map((line) => `  - NOT COVERED, the person's word: ${plain(line)}`), ...staleLines.map((line) => `  - STALE: ${plain(line)}`), "", "Next: node scripts/build.mjs <repository> --target <name>"].join("\n"));
  }
  process.exitCode = Object.values(units).every((entry) => entry.status === "collected" && !entry.lock_error) ? 0 : 1;
}

main(targetArgs(process.argv.slice(2), USAGE));
