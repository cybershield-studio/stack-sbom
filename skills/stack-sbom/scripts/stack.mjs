/**
 * The rules of the saved answers (skill design §5.4, §5.5), in one place:
 * `answers.mjs` checks a draft against them before it saves, and every
 * script that reads `stack.json` checks the instance it runs on again. The
 * file can be edited by hand or come in a commit, and its values go to
 * `ssh` and `git` as arguments: an alias that starts an ssh option, or a
 * commit that starts a git one, never reaches them. Pure.
 */

import { AWS_ECS_KEYS, ECS_NAME, awsEcsProblems } from "./aws-ecs.mjs";
import { isHostFolder } from "./host-script.mjs";
import { privateKinds } from "./private-values.mjs";
import { VALUES } from "./questions.mjs";

export const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);

/** Where AppSec Watch is when `APPSEC_WATCH_URL` is not set. */
export const DEFAULT_WATCH_URL = "https://cybershieldstudio.com";

/** The free SBOM check of an AppSec Watch: it reads a file once, in the browser, and keeps nothing (export design §5a.1, decision 14). */
export const freeCheckAddress = (watch) => `${watch}/appsec/tools/sbom-check`;

/**
 * An AppSec Watch address as one text, so that two spellings of one address
 * compare equal: https (http on this machine only, for a test), no user, no
 * query, no trailing slash. Null for any other value. A saved asset id is
 * valid at this address only (K13).
 */
export function watchAddress(value) {
  let url;
  try {
    url = new URL(String(value));
  } catch {
    return null;
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.username || url.password || url.search || url.hash) return null;
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) return null;
  return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
}

/** A saved address: a string in the one form watchAddress gives (null is none, not an address: Codex, K13 round 4). */
export function isWatchAddress(value) {
  return typeof value === "string" && watchAddress(value) === value;
}

/** A new asset's label as AppSec Watch keeps it (lib/appsec/asset.ts `normalizeLabel`): one line, 1 to LABEL_MAX characters. */
export const LABEL_MAX = 60;
export function labelProblem(value) {
  if (typeof value !== "string") return "must be text";
  const label = value.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  if (label.length === 0) return "must not be empty";
  return label.length > LABEL_MAX ? `is ${label.length} characters; AppSec Watch takes at most ${LABEL_MAX}` : null;
}

/**
 * An ssh alias, not an address: letters, digits, `-` and `_`, as a `Host`
 * line in ~/.ssh/config names it. A dot is refused, so a host name or an IP
 * address cannot pass for an alias (design §5.5: the alias never goes into
 * the file, an address would).
 */
const SSH_ALIAS = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

/**
 * A host named as ssh takes it, `[user@]host`, when the person has no alias
 * (owner, 2026-11-29): the key must then be in the ssh agent. The name has a
 * dot, so it is never an alias; nothing in it can start an ssh option. It is
 * kept in stack.json, never in the SBOM file; `save` says so.
 */
const SSH_HOST = /^(?:[a-z_][a-z0-9_.-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9_-]{0,62}(?:\.[A-Za-z0-9_-]{1,63})+$/;

/** A Compose service's name, as detect.mjs reads one from a Compose file. */
const COMPOSE_SERVICE = /^[A-Za-z0-9][\w.-]{0,62}$/;

/**
 * The keys each object of a draft may hold. A key is file text too: one
 * outside these lists is refused, never stored (Codex, K2 round 5). `bom_ref`
 * is listed so its own message says why it is refused.
 */
export const KEYS = {
  draft: ["instance"],
  instance: ["name", "bom_ref", "address", "environment", "environment_asked", "application_label", "data_kinds", "data_kinds_asked", "data_kinds_in_file", "asset", "stop_before_upload", "standard_export", "units"],
  data_kind: ["kind", "where"],
  unit: ["name", "kind", "bom_ref", "where", "exposure", "image_source", "approved_commands", "compose_project", "compose_service", "folder", "host_folder", "dockerfile", "commit", "lockfile", "dev_shipped", "detected", "not_covered", "server"],
};
const ALL_KEYS = new Set([...Object.values(KEYS).flat(), "new", "label", "id", "watch_url", "here", "ssh_alias", "ssh_host", "host", "platform", "aws_ecs", "source", "release", "tag", "file", ...AWS_ECS_KEYS]);

/**
 * A detected unit's key, as detect.mjs gives it (amendment 2026-12-04,
 * §10.3): its kind and a hash of what defines it, never a path, so the saved
 * answers hold no path the privacy check could flag.
 */
export const DETECTED_KEY = /^(?:container|application|image):[0-9a-f]{16}$/;
const MAX_KEYS = 200;
/** The kind of unit a detected unit can be: an image runs as a container. A host is never detected (K14b). */
export const UNIT_KIND_OF = { container: "container", image: "container", application: "application" };
const KEY_WORDS = "a detected unit's key, as detect.mjs prints it (kind:16 hex digits)";

/** The file's `not_mine`, the detected units the person said are not theirs: the problem, or null. */
function notMineProblem(value) {
  if (!Array.isArray(value) || value.length > MAX_KEYS) return `not_mine must be a list of at most ${MAX_KEYS} detected-unit keys`;
  if (!value.every((key) => typeof key === "string" && DETECTED_KEY.test(key))) return `not_mine must hold ${KEY_WORDS} only`;
  return new Set(value).size === value.length ? null : "not_mine lists a key twice";
}

/**
 * The problems of the detected-unit keys anywhere in the file: its own
 * `not_mine` and every unit's `detected`, in every app instance, not only the
 * one a script runs on: a save writes them all back (Codex, K14 round 1).
 * Every script that reads stack.json refuses a file with one.
 */
export function fileProblems(stack) {
  if (!isObject(stack)) return [];
  const problems = stack.not_mine === undefined ? [] : [notMineProblem(stack.not_mine)];
  for (const [index, instance] of (Array.isArray(stack.instances) ? stack.instances : []).entries()) {
    const units = isObject(instance) && Array.isArray(instance.units) ? instance.units : [];
    for (const [at, unit] of units.entries()) {
      if (!isObject(unit) || unit.detected === undefined || unit.detected === null) continue;
      const where = `instances[${index}].units[${at}].detected`;
      // Every link of every app instance, as a draft is checked: a reader of one app instance must not pass a broken link in another (Codex, K14b round 2).
      if (!(typeof unit.detected === "string" && DETECTED_KEY.test(unit.detected))) problems.push(`${where} must be ${KEY_WORDS}, or null`);
      else if (UNIT_KIND_OF[unit.detected.split(":")[0]] !== unit.kind) problems.push(`${where} is a detected ${unit.detected.split(":")[0]}, which a ${unit.kind} unit cannot be`);
      else if (units.findIndex((other) => isObject(other) && other.detected === unit.detected) !== at) problems.push(`${where} is linked to another unit of this deployment target too`);
    }
  }
  return problems.filter(Boolean);
}

/** An ECS task as one text: its target, without the container. */
const ecsTask = (ecs) => JSON.stringify([ecs.profile, ecs.region, ecs.stack ?? null, ecs.cluster ?? null, ecs.service ?? null, ecs.schedule ?? null]);

const NOT_COVERED_WORDS = "is a list of the names collect.mjs --not-covered takes, each once: on a host, the host's own name, for a listing of its containers that failed; on a container on ECS, <its unit name>/<container> for a container of its task the person declined. Never a running container on a host, or a unit two Compose projects run";

/**
 * A unit's saved `not_covered` (owner, 2026-12-12): the names the person
 * declined on a yes, with the rules `collect.mjs --not-covered` uses. A host
 * holds its own name only (its listing failed); a container on ECS holds
 * `<its name>/<container>` (a container of its task, not itself). No other
 * unit holds one: a running container on a host is a unit of the target
 * (rule 5), and a unit two Compose projects run is settled by its project.
 */
function notCoveredOk(unit) {
  const names = unit.not_covered;
  if (!Array.isArray(names) || names.length === 0 || names.length > 100 || !names.every((name) => typeof name === "string")) return false;
  if (new Set(names).size !== names.length) return false;
  if (unit.kind === "host") return names.every((name) => name === unit.name);
  const ecs = unit.kind === "container" && isObject(unit.where) && isObject(unit.where.aws_ecs) ? unit.where.aws_ecs : null;
  if (!ecs || typeof unit.name !== "string") return false;
  return names.every((name) => name.startsWith(`${unit.name}/`) && ECS_NAME.test(name.slice(unit.name.length + 1)) && name.slice(unit.name.length + 1) !== ecs.container);
}

/** Checks one draft of one app instance. Returns the clean instance, or the problems. */
export function validate(draft) {
  const problems = [];
  const need = (condition, message) => {
    if (!condition) problems.push(message);
    return condition;
  };
  const oneOf = (value, list, where) => value === null || value === undefined || need(list.includes(value), `${where} must be one of ${list.join(", ")}, or null`);
  const text = (value, where, max = 200) => need(typeof value === "string" && value.trim() !== "" && value.length <= max, `${where} must be text of at most ${max} characters`);

  if (!need(isObject(draft) && isObject(draft.instance), "the draft must be an object with an `instance`")) return { problems };
  const onlyKeys = (value, keys, where) => {
    if (isObject(value)) need(Object.keys(value).every((key) => keys.includes(key)), `${where} has a key that is not one of ${keys.join(", ")}`);
  };
  /** Exactly one of the shapes: each is the keys it must hold, all of them and no other. */
  const oneShape = (value, shapes) => isObject(value) && shapes.some((keys) => Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key)));
  onlyKeys(draft, KEYS.draft, "the draft");
  const instance = draft.instance;
  onlyKeys(instance, KEYS.instance, "instance");
  text(instance.name, "instance.name");
  // The script gives every bom-ref and keeps it: one written in a draft could take another instance's identity (Codex, K2 round 1).
  need(instance.bom_ref === undefined, "instance.bom_ref: leave it out; the script gives it and keeps it");
  if (instance.address !== undefined && instance.address !== null) text(instance.address, "instance.address", 300);
  oneOf(instance.environment, VALUES.environment, "instance.environment");
  // The application several assets share (target-as-asset design §5.1): the person's words, when they offer them.
  if (instance.application_label !== undefined && instance.application_label !== null) need(labelProblem(instance.application_label) === null, "instance.application_label must be one line of 1 to 60 characters, or null");
  if (instance.data_kinds !== undefined && instance.data_kinds !== null) {
    if (need(Array.isArray(instance.data_kinds), "instance.data_kinds must be a list, or null when refused")) {
      instance.data_kinds.forEach((entry, index) => {
        onlyKeys(entry, KEYS.data_kind, `instance.data_kinds[${index}]`);
        need(isObject(entry) && VALUES.data_kind.includes(entry.kind), `instance.data_kinds[${index}].kind must be one of ${VALUES.data_kind.join(", ")}`);
        if (isObject(entry) && entry.kind !== "none") need(VALUES.data_where.includes(entry.where), `instance.data_kinds[${index}].where must be one of ${VALUES.data_where.join(", ")}`);
        if (isObject(entry) && entry.kind === "none") need(entry.where === undefined, `instance.data_kinds[${index}]: \`none\` has no where`);
      });
      const kinds = instance.data_kinds.map((entry) => entry?.kind);
      need(!kinds.includes("none") || kinds.length === 1, "instance.data_kinds: `none` cannot be listed with another kind");
    }
  }
  if (instance.asset !== undefined && instance.asset !== null) {
    const asset = instance.asset;
    // An id is valid at one AppSec Watch address (K13); one saved before K13 has none.
    need(oneShape(asset, [["new", "label"], ["id"], ["id", "watch_url"]]) && ((asset.new === true && labelProblem(asset.label) === null)
      || (typeof asset.id === "string" && asset.id.trim() !== "" && (asset.watch_url === undefined || isWatchAddress(asset.watch_url)))),
      "instance.asset must be { \"new\": true, \"label\": <one line of 1 to 60 characters> } or { \"id\": …, \"watch_url\": <the AppSec Watch address, https, no trailing slash> }, or null");
  }
  for (const flag of ["environment_asked", "data_kinds_asked", "stop_before_upload", "standard_export"]) {
    if (instance[flag] !== undefined) need(typeof instance[flag] === "boolean", `instance.${flag} must be true or false`);
  }
  if (instance.data_kinds_in_file !== undefined) need(instance.data_kinds_in_file === null || typeof instance.data_kinds_in_file === "boolean", "instance.data_kinds_in_file must be true, false, or null when not asked");

  const units = Array.isArray(instance.units) ? instance.units : [];
  need(Array.isArray(instance.units) && units.length > 0, "instance.units must list at least one unit");
  const names = new Set();
  units.forEach((unit, index) => {
    const where = `instance.units[${index}]`;
    if (!need(isObject(unit), `${where} must be an object`)) return;
    onlyKeys(unit, KEYS.unit, where);
    need(unit.bom_ref === undefined, `${where}.bom_ref: leave it out; the script gives it and keeps it`);
    if (text(unit.name, `${where}.name`, 100)) need(!names.has(unit.name), `${where}.name "${unit.name}" is listed twice`);
    names.add(unit.name);
    need(VALUES.kind.includes(unit.kind), `${where}.kind must be one of ${VALUES.kind.join(", ")}`);
    oneOf(unit.exposure, VALUES.exposure, `${where}.exposure`);
    // The hash of the probe and collection commands the person approved for this host (design §5.5, §5.8 item 4),
    // or for this container on ECS, which the skill reaches with the person's AWS profile (amendment 2026-12-04 §3.4).
    if (unit.approved_commands !== undefined && unit.approved_commands !== null) {
      const reached = unit.kind === "host" || (unit.kind === "container" && isObject(unit.where) && unit.where.aws_ecs !== undefined);
      need(reached && typeof unit.approved_commands === "string" && /^[0-9a-f]{64}$/.test(unit.approved_commands), `${where}.approved_commands is the approved list hash of a host or of a container on ECS, as scripts/probe.mjs --dry-run prints it`);
    }
    // The repository folder an application is built from, as detect prints it (`.` for the root): the lockfile probe reads that one (Codex, K2b round 6).
    if (unit.folder !== undefined && unit.folder !== null) {
      // A container's `folder`: the app it bundles, in a workspace whose lockfile is at the root (Codex, K6 round 1).
      need((unit.kind === "application" || unit.kind === "container") && typeof unit.folder === "string" && (unit.folder === "." || /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[\w.@+-]+(?:\/[\w.@+-]+)*$/.test(unit.folder)), `${where}.folder is an application's folder inside the repository, as detect prints it`);
    }
    // The folder an application runs from on its host (target-as-asset design §3.7, TA3): its lockfile is read there.
    if (unit.host_folder !== undefined && unit.host_folder !== null) {
      need(unit.kind === "application" && isObject(unit.where) && typeof unit.where.host === "string" && isHostFolder(unit.host_folder),
        `${where}.host_folder is the folder an application on a host runs from: an absolute path of letters, digits, ".", "_", "@", "+", "-" and "/", no "." or ".." part, no "/" at its end, at most 300 characters`);
    }
    // The commit an application on a platform serves now, or the one checked out on its host (design §5.4, question 6; amendment §11.4): its lockfile is read at that commit.
    if (unit.commit !== undefined && unit.commit !== null) {
      need(unit.kind === "application" && typeof unit.commit === "string" && /^[0-9a-f]{7,40}$/.test(unit.commit), `${where}.commit is the live commit of an application, 7 to 40 lower-case hex digits`);
    }
    // Development dependencies the person says ship in the app (guide §6.5): npm names; their closures are added.
    if (unit.dev_shipped !== undefined && unit.dev_shipped !== null) {
      need((unit.kind === "application" || unit.kind === "container") && Array.isArray(unit.dev_shipped) && unit.dev_shipped.length <= 100
        && unit.dev_shipped.every((name) => typeof name === "string" && /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/.test(name)), `${where}.dev_shipped is a list of npm package names`);
    }
    // The lockfile of the app an image bundles (guide §6.7), inside the repository: read at the commit the image names.
    // An application's, when its folder has both kinds at the live commit (Codex, K6 round 5).
    if (unit.lockfile !== undefined && unit.lockfile !== null) {
      need((unit.kind === "container" || unit.kind === "application") && typeof unit.lockfile === "string" && /^(?:[\w.@+-]+\/)*(?:pnpm-lock\.yaml|package-lock\.json)$/.test(unit.lockfile) && !/(?:^|\/)\.\.(?:\/|$)/.test(unit.lockfile),
        `${where}.lockfile is the pnpm-lock.yaml or package-lock.json of the app, inside the repository`);
    }
    // The Dockerfile that builds an image the person builds, inside the repository: the image's base is read from it (guide §6.3 step 6).
    if (unit.dockerfile !== undefined && unit.dockerfile !== null) {
      need(unit.kind === "container" && typeof unit.dockerfile === "string" && /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[\w.@+-]+(?:\/[\w.@+-]+)*$/.test(unit.dockerfile), `${where}.dockerfile is the path of a Dockerfile inside the repository, as detect prints it`);
    }
    // The detected unit this unit came from, once the person said so (detect.mjs, amendment 2026-12-04 §10.2).
    // The same checks as `answers.mjs link`, for a draft too (Codex, K14b round 1): a key of the unit's kind, never on a host, once in an app instance.
    if (unit.detected !== undefined && unit.detected !== null) {
      if (need(typeof unit.detected === "string" && DETECTED_KEY.test(unit.detected), `${where}.detected is ${KEY_WORDS}, or null`)) {
        need(UNIT_KIND_OF[unit.detected.split(":")[0]] === unit.kind, `${where}.detected is a detected ${unit.detected.split(":")[0]}, which a ${unit.kind} unit cannot be`);
        need(units.findIndex((other) => isObject(other) && other.detected === unit.detected) === index, `${where}.detected is linked to another unit of this deployment target too`);
      }
    }
    // The Compose project a container part runs in, when one host runs two (Codex, K2b round 4).
    if (unit.compose_project !== undefined && unit.compose_project !== null) {
      need(unit.kind === "container" && typeof unit.compose_project === "string" && /^[a-z0-9][a-z0-9_-]{0,62}$/.test(unit.compose_project), `${where}.compose_project is a container's Compose project name`);
    }
    // The Compose service a container part runs as, when its name cannot be the service's: two projects on one host that each run `web` (target design §1, TA1 rule 6).
    if (unit.compose_service !== undefined && unit.compose_service !== null) {
      need(unit.kind === "container" && typeof unit.compose_service === "string" && COMPOSE_SERVICE.test(unit.compose_service), `${where}.compose_service is a container's Compose service name`);
    }
    // The person's saved decline (TA1 rule 7; owner, 2026-12-12): the names `collect.mjs --not-covered` takes, on the unit they belong to.
    if (unit.not_covered !== undefined && unit.not_covered !== null) need(notCoveredOk(unit), `${where}.not_covered ${NOT_COVERED_WORDS}`);
    // Whether a host that is this machine is the server the stack runs on (decision 35): its own packages are collected only on a yes.
    if (unit.server !== undefined && unit.server !== null) {
      need(unit.kind === "host" && isObject(unit.where) && unit.where.here === true && typeof unit.server === "boolean", `${where}.server is true or false, for a host that is this machine: whether this machine is the server the stack runs on`);
    }
    if (unit.kind === "container") oneOf(unit.image_source, VALUES.image_source, `${where}.image_source`);
    else need(unit.image_source === undefined || unit.image_source === null, `${where}.image_source is asked of a container only`);
    if (unit.where !== undefined && unit.where !== null) {
      const place = unit.where;
      if (unit.kind === "host") {
        // One route only: a host is reached here or over ssh, never both (Codex, K2 round 5).
        need((oneShape(place, [["here"]]) && place.here === true) || (oneShape(place, [["ssh_alias"]]) && typeof place.ssh_alias === "string" && SSH_ALIAS.test(place.ssh_alias) && place.ssh_alias.toLowerCase() !== "localhost")
          || (oneShape(place, [["ssh_host"]]) && typeof place.ssh_host === "string" && SSH_HOST.test(place.ssh_host)),
          `${where}.where must be { "here": true }, { "ssh_alias": … }, an alias from ~/.ssh/config with no dot, or { "ssh_host": "[user@]host" }, a host name with a dot`);
      } else if (unit.kind === "container" && isObject(place) && place.aws_ecs !== undefined) {
        // Route J: a container on ECS, read with the person's AWS profile (amendment 2026-12-04 §3).
        if (need(oneShape(place, [["aws_ecs"]]), `${where}.where must be { "aws_ecs": … } alone`)) problems.push(...awsEcsProblems(place.aws_ecs, `${where}.where.aws_ecs`));
        for (const field of ["compose_project", "compose_service"]) need(unit[field] === undefined || unit[field] === null, `${where}.${field} is for a container on a Docker host`);
      } else if (unit.kind === "container") {
        need(oneShape(place, [["host"]]) && typeof place.host === "string", `${where}.where must be { "host": <the name of a host unit> } or { "aws_ecs": { "profile", "region", and a stack, a cluster with its service, or a schedule } }`);
      } else if (unit.kind === "application") {
        // On a host: source cloned on a VM and run there (amendment 2026-12-04 §11.4, slice K17).
        // The source (decision 32, step 3): read from this checkout at a commit, when nothing of it runs and no release gives it.
        need((oneShape(place, [["platform"]]) && typeof place.platform === "string" && place.platform.trim() !== "") || (oneShape(place, [["host"]]) && typeof place.host === "string")
          || (oneShape(place, [["source"]]) && place.source === true)
          // Route K (decision 31): a release file of a tag, by the name the release gives it; no file when the person gave none.
          || (oneShape(place, [["release"]]) && (oneShape(place.release, [["tag", "file"]]) || oneShape(place.release, [["tag"]])) && typeof place.release.tag === "string" && RELEASE_TAG.test(place.release.tag)
            && (place.release.file === undefined || (typeof place.release.file === "string" && RELEASE_FILE.test(place.release.file)))),
          `${where}.where must be { "platform": … }, { "host": <the name of a host unit> } for source run on a host, { "source": true } for the source of this checkout, which nothing runs, or { "release": { "tag", "file" } } for a release file, as scripts/release-artifact.mjs prints it`);
        for (const field of ["folder", "lockfile", "dev_shipped", "host_folder"]) if (isObject(place) && place.release !== undefined) need(unit[field] === undefined || unit[field] === null, `${where}.${field} is not asked of a release file`);
      }
    }
  });
  for (const [index, unit] of units.entries()) {
    if ((unit?.kind === "container" || unit?.kind === "application") && isObject(unit.where) && typeof unit.where.host === "string") {
      need(units.some((other) => other?.kind === "host" && other.name === unit.where.host), `instance.units[${index}].where.host must name a host unit of this deployment target`);
    }
  }

  // A saved decline names one thing (Codex, TA1 round 3): never another unit's name, never a name another unit saved too,
  // never a container of the task that a unit of the same target names: that one is a unit, not a decline.
  const declined = units.flatMap((unit, index) => (isObject(unit) && Array.isArray(unit.not_covered) ? unit.not_covered.map((name) => ({ name, index, unit })) : []));
  for (const { name, index, unit } of declined) {
    const at = `instance.units[${index}].not_covered`;
    need(!units.some((other, i) => i !== index && isObject(other) && other.name === name), `${at}: "${name}" is the name of another unit: a name two things share is refused`);
    need(declined.filter((entry) => entry.name === name).length === 1, `${at}: "${name}" is listed twice`);
    if (unit.kind === "container" && isObject(unit.where?.aws_ecs) && typeof name === "string" && typeof unit.name === "string") {
      const container = name.slice(unit.name.length + 1);
      const sameTask = (other) => isObject(other) && isObject(other.where?.aws_ecs) && ecsTask(other.where.aws_ecs) === ecsTask(unit.where.aws_ecs);
      need(!units.some((other) => sameTask(other) && other.where.aws_ecs.container === container), `${at}: "${name}" is a container a unit of this deployment target names: it is collected, not declined`);
    }
  }

  // No secret and no private address anywhere in the answers (design §5.5).
  const stack = [{ value: draft, at: "draft" }];
  while (stack.length > 0) {
    const { value, at } = stack.pop();
    if (typeof value === "string") {
      const kinds = privateKinds(value);
      need(kinds.length === 0, `${at} looks like ${kinds.join(", ")}: the saved answers hold no secret and no private address`);
    } else if (Array.isArray(value)) value.forEach((item, index) => stack.push({ value: item, at: `${at}[${index}]` }));
    else if (isObject(value)) {
      Object.entries(value).forEach(([key, inner], index) => {
        // A key outside the schema is named by its position: it is the file's text, not ours.
        const step = ALL_KEYS.has(key) ? `.${key}` : `[key #${index}]`;
        const kinds = privateKinds(key);
        need(kinds.length === 0, `${at}${step} is a key that looks like ${kinds.join(", ")}`);
        stack.push({ value: inner, at: `${at}${step}` });
      });
    }
  }
  return problems.length > 0 ? { problems } : { instance, problems };
}


/**
 * The saved refs, checked: the script gives them, so a hand-edited file is
 * the only way one goes wrong (Codex, K2 round 2). Each instance's is
 * `instance:…` and unique in the file; each unit's is `unit:…` and unique in
 * its instance. One list of problems for each instance.
 */
export function refProblems(instances) {
  const seen = new Map();
  return instances.map((instance) => {
    const problems = [];
    const ref = isObject(instance) ? instance.bom_ref : undefined;
    if (typeof ref !== "string" || !ref.startsWith("instance:")) problems.push("bom_ref must be the instance:… the script gave");
    else if (seen.has(ref)) problems.push(`bom_ref is the same as another deployment target's`);
    seen.set(ref, true);
    const units = isObject(instance) && Array.isArray(instance.units) ? instance.units : [];
    const unitRefs = new Set();
    units.forEach((unit, index) => {
      const unitRef = isObject(unit) ? unit.bom_ref : undefined;
      if (typeof unitRef !== "string" || !unitRef.startsWith("unit:")) problems.push(`units[${index}].bom_ref must be the unit:… the script gave`);
      else if (unitRefs.has(unitRef)) problems.push(`units[${index}].bom_ref is the same as another unit's`);
      unitRefs.add(unitRef);
    });
    return problems;
  });
}

/** A saved instance as a draft: without the refs the script gave, so `validate` checks the rest. */
export function stripRefs(instance) {
  if (!isObject(instance)) return instance;
  const { bom_ref: _ref, ...rest } = instance;
  return { ...rest, units: Array.isArray(rest.units) ? rest.units.map((unit) => (isObject(unit) ? (({ bom_ref: _unit, ...other }) => other)(unit) : unit)) : rest.units };
}


/** The problems of one saved instance of the file: its answers, as `validate` checks a draft, and its refs. */
export function savedProblems(instances, index) {
  return [...validate({ instance: stripRefs(instances[index]) }).problems, ...refProblems(instances)[index]];
}

/** A release's tag and its file's name, as the saved answers take them (route K): plain characters, no folder. */
export const RELEASE_TAG = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$/;
export const RELEASE_FILE = /^[A-Za-z0-9][A-Za-z0-9._+@-]{0,149}$/;

/** The words a person reads for each target type (target design §2). */
export const TARGET_TYPES = { host: "Host", platform_application: "Platform application", managed_container: "Managed container", source: "Source, not deployed", release: "Release, not deployed" };

/**
 * The steps of the order of collection (decision 32, amendment 2026-12-20 §2),
 * and the one a unit comes from, by its place: 1 what runs (a host, its
 * containers, a platform's live commit, an ECS task), 2 a release file
 * (route K), 3 the source of this checkout. The plan and the build's summary
 * say it for each unit.
 */
export const STEP_WORDS = { 1: "what runs", 2: "a release artifact", 3: "the source" };
export const stepOf = (unit) => (!isObject(unit?.where) ? 1 : unit.where.source === true ? 3 : isObject(unit.where.release) ? 2 : 1);

/**
 * The order of collection for one deployment target (decision 32, amendment
 * 2026-12-20 §2): which step comes next, and why. Step 2, a release
 * artifact, is wanted when nothing of the stack runs, or when the stack's
 * own program was collected with no version; it is offered only when the
 * checkout is clean and exactly at a tag. Step 3, the source, is for when
 * neither of the first two gives the program. Pure.
 *
 * @param {object} state
 * @param {boolean | null} state.runs whether anything of the stack runs: the probe's answer, or the person's word; null when not known yet
 * @param {string[]} [state.versionless] the programs a running unit holds with no version
 * @param {{ git?: boolean, clean?: boolean | null, tag?: string | null }} [state.checkout] `session.mjs` `checkoutState`
 * @param {number[]} [state.has] the steps the target's saved units already come from; step 2 only with a release file that was read
 * @param {boolean} [state.noFile] a release unit is saved with no file that can be read: step 2 was tried
 * @returns {{ next: 1 | 2 | 3 | null, wanted: string | null, offered: boolean, why_not: string | null }} `next` null: nothing more to collect,
 *   or, with `wanted` set and no checkout with a commit, nothing this folder can give (the source is read at a commit)
 */
export function collectionOrder({ runs, versionless = [], checkout = {}, has = [], noFile = false }) {
  const wanted = runs === false ? "nothing of the stack runs" : versionless.length > 0 ? "the stack's own program was collected with no version" : null;
  const whyNot = checkout.git !== true ? "this folder is not a git checkout with a commit" : checkout.clean === false ? "the working tree has changes that are not committed, so it is not what a release was built from"
    : checkout.clean !== true ? "whether the working tree is clean could not be read: git status failed, or the repository's own git configuration names a filter program, which the skill does not run"
    : !checkout.tag ? "the checkout is not exactly at a tag, so no release is known to be built from it" : null;
  const offered = whyNot === null;
  let next;
  // Step 1 first: what runs is not known until the probe, or the person, says.
  if (runs === null && versionless.length === 0) next = 1;
  else if (wanted === null || has.includes(2)) next = null;
  // `noFile`: a release unit is saved with no file that can be read (the person has none, or it failed its check). Step 2 was
  // tried and gave nothing, so it is not offered again, and the source is next (Codex, RK2 round 6).
  else if (offered && !noFile) next = 2;
  // What runs gave the program, with no version: the source would not give one either (step 3 is for a program no step gave).
  else if (runs !== false) next = null;
  // The source is read at a commit: a folder with none has no step 3 (Codex, RK2 round 1).
  else next = has.includes(3) || checkout.git !== true ? null : 3;
  return { next, wanted, offered, why_not: whyNot };
}

/** A unit read from this checkout, not from a place it runs on: it goes with its deployment target's other units, or is a target by itself. */
const fromCheckout = (unit) => unit.kind === "application" && isObject(unit.where) && (unit.where.source === true || isObject(unit.where.release));

/** A host unit's place, as one key: two spellings of `user@host` with another user are one machine. */
function hostKey(host) {
  const where = isObject(host.where) ? host.where : null;
  if (where?.here === true) return { key: "host:here", known: true };
  if (typeof where?.ssh_alias === "string") return { key: `host:alias:${where.ssh_alias.toLowerCase()}`, known: true };
  if (typeof where?.ssh_host === "string") return { key: `host:name:${where.ssh_host.split("@").pop().toLowerCase()}`, known: true };
  // Not answered yet: its units are on it, but which machine it is cannot be compared.
  return { key: `host:unit:${host.name}`, known: false };
}

/** A container on ECS: what one deploy updates, a stack, a cluster's service or a schedule, read with one profile in one region. */
function ecsKey(ecs) {
  const what = ecs.stack ? `stack ${ecs.stack}` : ecs.service ? `service ${ecs.service} of cluster ${ecs.cluster}` : `schedule ${ecs.schedule}`;
  return { key: `ecs:${ecs.profile}:${ecs.region}:${what}`, label: `ECS ${what}, profile ${ecs.profile} in ${ecs.region}` };
}

/**
 * The deployment target an app instance's units are on (target design §1,
 * §7): derived from the units, never saved, so it cannot disagree with them.
 * A unit belongs to the target it runs on: a host and what runs on it; one
 * application on a platform, by its folder; the containers of one ECS
 * service, schedule or stack. A unit whose place is not answered yet is
 * `unplaced`, on no target. A unit read from this checkout (the source,
 * decision 32) or from a release file (decision 31) runs nowhere: it goes
 * with the one target the other units are on, and with none it is the
 * target: of type `release`, by its tag, when a release file is among them
 * (a later release is a new target), else of type `source`.
 *
 * @returns `{ type, key, known, label, units, unplaced, spans }`: `type`
 *   null when the units are on no target or on several; `spans` lists each
 *   target with its units when there are several. `known` false when the
 *   target's host is not answered yet, so it cannot be compared with another.
 */
export function targetOf(instance) {
  const units = (isObject(instance) && Array.isArray(instance.units) ? instance.units : []).filter(isObject);
  const hosts = new Map(units.filter((unit) => unit.kind === "host").map((unit) => [unit.name, unit]));
  const targets = new Map();
  const unplaced = [];
  const checkout = units.filter(fromCheckout);
  for (const unit of units) {
    if (fromCheckout(unit)) continue;
    const where = isObject(unit.where) ? unit.where : null;
    let target = null;
    if (unit.kind === "host") target = { type: "host", ...hostKey(unit), label: `the host ${unit.name}` };
    else if (where && typeof where.host === "string" && hosts.has(where.host)) {
      const host = hosts.get(where.host);
      target = { type: "host", ...hostKey(host), label: `the host ${host.name}` };
    } else if (unit.kind === "container" && where && isObject(where.aws_ecs)) target = { type: "managed_container", known: true, ...ecsKey(where.aws_ecs) };
    else if (unit.kind === "application" && where && typeof where.platform === "string") {
      const folder = typeof unit.folder === "string" ? unit.folder : ".";
      target = { type: "platform_application", known: true, key: `platform:${where.platform.trim().toLowerCase()}:${folder}`, label: `${where.platform} application${folder === "." ? "" : `, ${folder}`}` };
    }
    if (!target) {
      unplaced.push(unit.name);
      continue;
    }
    const entry = targets.get(target.key) ?? { ...target, units: [] };
    entry.units.push(unit.name);
    targets.set(target.key, entry);
  }
  const all = [...targets.values()];
  // With no place of their own, the checkout's units are the target: one for a repository, so a second one is refused.
  if (all.length === 0 && checkout.length > 0) {
    const tags = [...new Set(checkout.filter((unit) => isObject(unit.where.release)).map((unit) => String(unit.where.release.tag)))].sort();
    const own = tags.length > 0 ? { type: "release", key: `release:${tags.join(",")}`, label: `the release ${tags.join(", ")}` } : { type: "source", key: "checkout:source", label: "the source of this checkout" };
    return { ...own, known: true, units: checkout.map((unit) => unit.name), unplaced, spans: [] };
  }
  if (all.length > 0) all[0].units.push(...checkout.map((unit) => unit.name));
  if (all.length === 1) return { ...all[0], unplaced, spans: [] };
  return { type: null, key: null, known: false, label: null, units: [], unplaced, spans: all.length > 1 ? all : [] };
}

/**
 * Why a new draft, or one that changes its units, is not one target
 * (TA1 rule 3): its units are on several targets, listed by target; or two
 * containers of one ECS target that a container name does not tell apart.
 */
export function targetProblems(instance) {
  const target = targetOf(instance);
  // A later release is a new deployment target (amendment 2026-12-20 §3): two releases in one are not a diff of one (Codex, RK3 round 4).
  const tags = [...new Set((isObject(instance) && Array.isArray(instance.units) ? instance.units : []).filter((unit) => isObject(unit) && isObject(unit.where?.release)).map((unit) => String(unit.where.release.tag)))].sort();
  if (tags.length > 1) return [`its units are release files of ${tags.length} tags (${tags.join(", ")}). A later release is a deployment target of its own: save each tag's release in its own draft, under its own name`];
  if (target.spans.length > 1) {
    const byTarget = target.spans.map((each) => `${each.label}: ${each.units.join(", ")}`).join("; ");
    return [`its units are on ${target.spans.length} deployment targets (${byTarget}). A deployment target is one place you deploy to: save each of those deployment targets in its own draft, under its own name`];
  }
  if (target.type === "managed_container" && target.units.length > 1) {
    const containers = (instance.units ?? []).filter((unit) => isObject(unit) && isObject(unit.where?.aws_ecs)).map((unit) => unit.where.aws_ecs.container);
    if (containers.some((name) => typeof name !== "string") || new Set(containers).size !== containers.length) {
      return ["its containers on ECS run in one task: give each its own container name (where.aws_ecs.container), as the task definition names it"];
    }
  }
  return [];
}

/** The target keys a saved app instance is on: its one target's, or each of the targets it spans. Only those whose place is answered. */
export function targetKeys(instance) {
  const target = targetOf(instance);
  return (target.type ? [target] : target.spans).filter((each) => each.known).map((each) => each.key);
}

/**
 * The proposed name of a new target (TA1 §3.6): `<repository>-<environment>-<what>`,
 * lower case, the environment left out when it is unset or `other`, `<what>`
 * never a value the privacy check flags, at most LABEL_MAX characters, and
 * unique among `taken`. The person may change it; the new asset's label
 * follows it.
 *
 * @param {{ repository: string, environment?: string | null, what?: string | null, taken?: string[] }} options
 * @returns {string}
 */
export function proposeName({ repository, environment = null, what = null, taken = [] }) {
  const part = (value) => String(value ?? "").toLowerCase().replace(/[^a-z0-9.]+/g, "-").replace(/^[-.]+|[-.]+$/g, "");
  const safeWhat = what && privateKinds(String(what)).length === 0 ? part(what) : "";
  const words = [part(repository) || "app", environment && environment !== "other" ? part(environment) : "", safeWhat].filter(Boolean);
  const cut = (text, max) => text.slice(0, max).replace(/[-.]+$/, "");
  const base = cut(words.join("-"), LABEL_MAX);
  const used = new Set(taken.map((name) => String(name).toLowerCase()));
  if (!used.has(base)) return base;
  for (let n = 2; ; n += 1) {
    const suffix = `-${n}`;
    const candidate = `${cut(base, LABEL_MAX - suffix.length)}${suffix}`;
    if (!used.has(candidate)) return candidate;
  }
}
