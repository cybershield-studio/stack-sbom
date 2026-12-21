/**
 * The first readers of the target clues (target design §10, slice TA1;
 * clues document §9): `.vercel/project.json`, `.netlify/state.json`,
 * `wrangler.toml` and `wrangler.jsonc`, an ECS task definition file, and the
 * git remotes of `.git/config`. Each keeps named fields only, checked for
 * their shape: no other value of the file leaves its reader.
 *
 * A clue proposes a target; it never makes a unit (TA1 rule 2). A file in a
 * dot folder is read only when it is the one named here, its path inside
 * the repository holds no link, and it resolves inside the repository
 * (rule 9). A git remote is parsed, and only its name, transport, host and
 * path are kept: the user part, a password, a query and a fragment are
 * dropped first, and a remote that is not `https`, `ssh` or
 * `user@host:path` is ignored (rule 10). Standard library only.
 */

import { lstatSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";

/** A folder name that is, or holds as a word, one of these is a test folder: `_integration-test`, `e2e`; never `latest` or `contest`. */
export const TEST_FOLDER_WORDS = new Set(["test", "tests", "e2e", "spec", "specs", "fixture", "fixtures", "integration"]);
/** A folder for a platform's build tooling: `mobile/android` (a Gemfile.lock for its build tools). Not `mobile` alone: a mobile application owns its lockfile. */
const TOOLING_FOLDER_WORDS = new Set(["android", "ios"]);

/**
 * The part of a folder's path that names tests or build tooling, or
 * undefined: a lockfile under it may not be an application's. One rule for
 * `detect.mjs` and for the source step of `steps.mjs`.
 */
export const toolingFolder = (folder) => (folder === "." ? undefined
  : folder.split("/").find((part) => part.toLowerCase().split(/[^a-z0-9]+/).some((word) => TOOLING_FOLDER_WORDS.has(word) || TEST_FOLDER_WORDS.has(word))));

/** The tool-state folders whose one named file is read, and what it says (clues §3, decision 1). */
export const TOOL_STATE = {
  ".vercel": { file: "project.json", platform: "Vercel" },
  ".netlify": { file: "state.json", platform: "Netlify" },
};

/** A file larger than this is not a tool's state or a task definition. */
const MAX_BYTES = 256 * 1024;

/**
 * One named file, read only when every step of its path from the
 * repository is a real folder or file, never a link, and it resolves inside
 * the repository. `null` when it is not there; `{ problem }` when it is not
 * read, with why; else `{ text }`.
 */
export function readInside(root, relative) {
  let current = root;
  let stat = null;
  for (const part of relative.split("/")) {
    current = path.join(current, part);
    try {
      stat = lstatSync(current);
    } catch {
      return null;
    }
    if (stat.isSymbolicLink()) return { problem: "a link: not read" };
  }
  if (!stat?.isFile()) return { problem: "not a file: not read" };
  if (stat.size > MAX_BYTES) return { problem: "too large: not read" };
  try {
    const base = realpathSync(root);
    const real = realpathSync(path.join(root, relative));
    if (!real.startsWith(`${base}${path.sep}`)) return { problem: "outside the repository: not read" };
    return { text: readFileSync(real, "utf8") };
  } catch {
    return { problem: "could not be read" };
  }
}

const json = (text) => {
  try {
    return { value: JSON.parse(text) };
  } catch {
    return { problem: "not valid JSON: not read" };
  }
};
const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
/** An identifier a platform gives: letters, digits, `_` and `-`. */
const ID = /^[A-Za-z0-9][\w-]{0,99}$/;
/** A name a person gives a project, a worker or a task family. */
const NAME = /^[A-Za-z0-9][\w.-]{0,99}$/;

/** `.vercel/project.json`: the linked project's id and its team's (`projectId`, `orgId`). */
export function readVercelProject(text) {
  const read = json(text);
  if (read.problem) return read;
  const { projectId, orgId } = isObject(read.value) ? read.value : {};
  if (typeof projectId !== "string" || !ID.test(projectId)) return { problem: "no projectId of the expected shape: not read" };
  return { projectId, ...(typeof orgId === "string" && ID.test(orgId) ? { orgId } : {}) };
}

/** `.netlify/state.json`: the linked site's id (`siteId`). */
export function readNetlifyState(text) {
  const read = json(text);
  if (read.problem) return read;
  const siteId = isObject(read.value) ? read.value.siteId : undefined;
  if (typeof siteId !== "string" || !ID.test(siteId)) return { problem: "no siteId of the expected shape: not read" };
  return { siteId };
}

/** JSON with comments and trailing commas, as `wrangler.jsonc` allows: both removed outside strings. */
export function stripJsonc(text) {
  let out = "";
  let inString = false;
  for (let at = 0; at < text.length; at += 1) {
    const char = text[at];
    if (inString) {
      out += char;
      if (char === "\\") out += text[(at += 1)] ?? "";
      else if (char === "\"") inString = false;
    } else if (char === "\"") {
      inString = true;
      out += char;
    } else if (char === "/" && text[at + 1] === "/") {
      while (at < text.length && text[at] !== "\n") at += 1;
      out += "\n";
    } else if (char === "/" && text[at + 1] === "*") {
      at = text.indexOf("*/", at + 2);
      if (at === -1) return out;
      at += 1;
    } else out += char;
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

/** A Worker's `name`: the top-level key of `wrangler.toml` (before any table), or of `wrangler.jsonc`. */
export function readWrangler(file, text) {
  let name;
  if (file.endsWith(".toml")) {
    for (const line of text.split(/\r?\n/)) {
      if (/^\s*\[/.test(line)) break;
      const match = line.match(/^\s*name\s*=\s*(?:"([^"]*)"|'([^']*)')\s*(?:#.*)?$/);
      if (match) {
        name = match[1] ?? match[2];
        break;
      }
    }
    if (name === undefined) return { problem: "no top-level name: not read" };
  } else {
    const read = json(stripJsonc(text));
    if (read.problem) return read;
    name = isObject(read.value) ? read.value.name : undefined;
  }
  return typeof name === "string" && NAME.test(name) ? { name } : { problem: "no name of the expected shape: not read" };
}

/**
 * An ECS task definition file by its name (clues §4: `taskdef.json`,
 * `task-definition.json`, and such names with a word before or after):
 * only such a file is opened, never any JSON file (review checklist,
 * finding 7).
 */
export const TASK_DEFINITION_FILE = /^(?:[\w.-]*[-_.])?task[-_]?def(?:inition)?(?:[-_.][\w.-]*)?\.json$/i;

/**
 * An ECS task definition file: its `family`, and each container's `name`
 * and `image`. Every other field (`environment`, `secrets`, `command`,
 * `repositoryCredentials`) is dropped unread. It names the containers, not
 * the service, scheduled task or stack that runs them: those are asked.
 */
export function readTaskDefinition(text) {
  const read = json(text);
  if (read.problem) return read;
  const definitions = isObject(read.value) ? read.value.containerDefinitions : undefined;
  if (!Array.isArray(definitions) || definitions.length === 0) return { problem: "no containerDefinitions: not a task definition, not read" };
  const containers = definitions.filter((entry) => isObject(entry) && typeof entry.name === "string" && NAME.test(entry.name))
    .map((entry) => ({ name: entry.name, image: typeof entry.image === "string" && entry.image.length <= 300 && !/\s/.test(entry.image) ? entry.image : null }));
  if (containers.length !== definitions.length) return { problem: "a container with no name of the expected shape: not read" };
  const family = isObject(read.value) && typeof read.value.family === "string" && NAME.test(read.value.family) ? read.value.family : null;
  return { family, containers };
}

/** A host as a remote names it: a DNS name or an IPv4 address, nothing else. */
const HOST = /^[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9-]{1,63})*$/;
/** A repository path, with no query, no fragment and no user. */
const REPOSITORY_PATH = /^[\w.~-]+(?:\/[\w.~-]+)*$/;

/**
 * A git remote's address, parsed (TA1 rule 10): `{ transport, host, path }`
 * and `kind: "dokku"` when the user part is `dokku`; null for any remote
 * that is not `https://`, `ssh://` or `user@host:path`. The user part, a
 * password, a port, a query and a fragment never leave this function.
 */
export function parseRemote(address) {
  const text = String(address ?? "").trim();
  let transport;
  let user;
  let host;
  let rest;
  const scheme = text.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (scheme) {
    transport = scheme[1].toLowerCase();
    if (transport !== "https" && transport !== "ssh") return null;
    // Authority up to the first `/`, `?` or `#`; its user part (with any password) before the last `@`.
    const after = text.slice(scheme[0].length);
    const end = after.search(/[/?#]/);
    const authority = end === -1 ? after : after.slice(0, end);
    rest = end === -1 ? "" : after.slice(end);
    const at = authority.lastIndexOf("@");
    user = at === -1 ? "" : authority.slice(0, at).split(":")[0];
    host = (at === -1 ? authority : authority.slice(at + 1)).replace(/:\d*$/, "");
  } else {
    // `user@host:path`, as scp writes it: a user part, and no `/` before the colon.
    const scp = text.match(/^([^@/\s:]+)@([^@/\s:]+):(.*)$/);
    if (!scp) return null;
    transport = "ssh";
    [, user, host, rest] = scp;
  }
  host = host.toLowerCase();
  if (!HOST.test(host)) return null;
  const cut = rest.split(/[?#]/)[0].replace(/^\/+/, "").replace(/\/+$/, "");
  const repository = REPOSITORY_PATH.test(cut) && !cut.split("/").includes("..") ? cut : null;
  return { transport, host, path: repository, ...(decodeURIComponentSafe(user) === "dokku" ? { kind: "dokku" } : {}) };
}

function decodeURIComponentSafe(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * The remotes of a `.git/config`: each `[remote "<name>"]` section's first
 * `url`, parsed. A remote whose address is ignored is counted, never kept.
 * `line` is where its url is, said in place of a host the privacy check flags.
 */
export function readGitRemotes(text) {
  const remotes = [];
  let ignored = 0;
  let current = null;
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    const section = line.match(/^\s*\[\s*([^\]\s"]+)(?:\s+"([^"]*)")?\s*\]\s*$/);
    if (section) {
      current = section[1].toLowerCase() === "remote" && typeof section[2] === "string" && /^[\w.-]{1,100}$/.test(section[2]) ? { name: section[2], done: false } : null;
      continue;
    }
    if (!current || current.done) continue;
    const url = line.match(/^\s*url\s*=\s*(.*?)\s*$/i);
    if (!url) continue;
    current.done = true;
    const parsed = parseRemote(url[1].replace(/^"(.*)"$/, "$1"));
    if (parsed) remotes.push({ name: current.name, ...parsed, line: index + 1 });
    else ignored += 1;
  }
  return { remotes, ignored };
}
