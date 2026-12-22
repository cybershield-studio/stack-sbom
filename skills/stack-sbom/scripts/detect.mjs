#!/usr/bin/env node
/**
 * What is in this repository that tells how the stack is built and run?
 * (skill design §5.1 step 2, §5.15 step 1)
 *
 *   node scripts/detect.mjs <repository> [--json]
 *
 * Read-only, and files only: it runs no command, opens no connection and
 * writes nothing. It reads lockfiles by name, Dockerfiles, Compose files,
 * platform files, reverse-proxy files and deploy scripts, and proposes the
 * parts of each stack for the person to confirm. A proposal is never an
 * answer: the person says what really runs (design §5.4, question 3).
 *
 * It also lists the deployable units the files show (amendment 2026-12-04,
 * §10): each Compose service, each platform application, and each image
 * built from a Dockerfile that no file deploys. It proposes no app instance:
 * the person makes those, in a conversation with the agent. With saved
 * answers it sets each detected unit beside the saved units (§10.2): linked,
 * built for one, may be one, in no app instance yet, or not the person's;
 * and a saved unit whose file is gone or that no file describes. The only
 * saved-answers file it reads is `.stack-sbom/stack.json`.
 *
 * Never read: a `.env` file, or the value of any environment variable. Of a
 * Compose file's `environment`, only the names are kept, to name the managed
 * services the stack uses by kind (design §12, decision 18). Every string it
 * prints passes the privacy check first, as in check.mjs.
 *
 * Exit: 0 something found, 1 nothing found, 2 a usage or read error.
 */

import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fail, onlyArgument, plain, redacted } from "./cli.mjs";
import { TARGET_TYPES, UNIT_KIND_OF, fileProblems, isObject, proposeName, savedProblems, targetOf } from "./stack.mjs";
import { TASK_DEFINITION_FILE, TEST_FOLDER_WORDS, TOOL_STATE, toolingFolder, readGitRemotes, readInside, readNetlifyState, readTaskDefinition, readVercelProject, readWrangler } from "./clues.mjs";
import { coverageFor } from "./reader.mjs";
import { readDockerfile, windowsImage } from "./dockerfile.mjs";
import { privateKinds } from "./private-values.mjs";
import { LOCKFILE_NAMES, lockfileCandidates } from "./lockfile.mjs";
import { parseDocument } from "./yaml.mjs";
import { FOLDER, SKILL_NAME } from "./files.mjs";

const USAGE = "Usage: node scripts/detect.mjs <repository> [--json]";

/**
 * Folders that hold dependencies, build output, tests or tool state, never
 * the stack's own description. Every folder whose name starts with a dot is
 * tool state too (`.git`, `.next`, an agent's own skills), except `.github`,
 * which holds the deploy workflows.
 */
const SKIPPED_FOLDERS = new Set(["node_modules", "dist", "build", "out", "coverage", "vendor", "venv", "__pycache__", "target", "tests", "test", "__tests__"]);
const skippedFolder = (name) => SKIPPED_FOLDERS.has(name) || (name.startsWith(".") && name !== ".github");
/** How deep and how wide the walk goes: a repository larger than this is read in part, and the output says so. */
const MAX_DEPTH = 8;
const MAX_ENTRIES = 50_000;
/** A description file larger than this is not read: no real Compose file or Dockerfile is. */
const MAX_FILE_BYTES = 1024 * 1024;

/**
 * Lockfiles by file name, with the package URL type their packages get. The
 * coverage of each type comes from the reader (`coverageFor`), so this table
 * never says what is compared. `exact: false`: the file can hold ranges, not
 * the versions that run.
 */
const LOCKFILES = {
  "package-lock.json": { tool: "npm", type: "npm", exact: true },
  "npm-shrinkwrap.json": { tool: "npm", type: "npm", exact: true },
  "pnpm-lock.yaml": { tool: "pnpm", type: "npm", exact: true },
  "yarn.lock": { tool: "yarn", type: "npm", exact: true },
  "bun.lock": { tool: "bun", type: "npm", exact: true },
  "requirements.txt": { tool: "pip", type: "pypi", exact: false },
  "poetry.lock": { tool: "poetry", type: "pypi", exact: true },
  "Pipfile.lock": { tool: "pipenv", type: "pypi", exact: true },
  "uv.lock": { tool: "uv", type: "pypi", exact: true },
  "go.sum": { tool: "go", type: "golang", exact: true },
  "Gemfile.lock": { tool: "bundler", type: "gem", exact: true },
  "composer.lock": { tool: "composer", type: "composer", exact: true },
  "Cargo.lock": { tool: "cargo", type: "cargo", exact: true },
  "packages.lock.json": { tool: "nuget", type: "nuget", exact: true },
  "gradle.lockfile": { tool: "gradle", type: "maven", exact: true },
};

/**
 * Build systems by their build file, with the lockfile of theirs this skill
 * reads, if any. A lockfile of another system under such a build file, with
 * none of its own beside it, may be the build's tooling, not the application
 * (the sweep, fault 1: a Maven repository's front-end `yarn.lock`).
 */
const BUILD_SYSTEMS = [
  { system: "Maven", test: (name) => name === "pom.xml", lockfiles: [] },
  { system: "Gradle", test: (name) => name === "build.gradle" || name === "build.gradle.kts", lockfiles: ["gradle.lockfile"] },
  { system: "Mix", test: (name) => name === "mix.exs", lockfiles: [] },
  { system: ".NET", test: (name) => name.endsWith(".csproj"), lockfiles: ["packages.lock.json"] },
  { system: "Cargo", test: (name) => name === "Cargo.toml", lockfiles: ["Cargo.lock"] },
];
/**
 * A folder that is, or holds as a word, one of these is for tooling, not the
 * application: `mobile/android` (a Gemfile.lock for its build tools),
 * `_integration-test`. Not `mobile` alone: a mobile application owns its
 * lockfile (Codex, fixes round 4).
 */

/** Why a lockfile, when lockfiles are the only evidence, may not be the application's: one line each, or none. */
function lockfileDoubts(lock, buildFiles, lockPaths) {
  const folder = path.posix.dirname(lock.path);
  const under = (above) => above === "." || folder === above || folder.startsWith(`${above}/`);
  const doubts = [];
  for (const file of buildFiles) {
    const above = path.posix.dirname(file.path);
    if (!under(above) || file.lockfiles.some((name) => lockPaths.has(path.posix.join(above, name)))) continue;
    doubts.push(`this repository also builds with ${file.system} (${file.path}), which has no lockfile here: ${lock.path} may be for build tooling`);
    break;
  }
  const tooling = toolingFolder(folder);
  if (tooling) doubts.push(`${lock.path} is under ${tooling}, a folder for tooling or tests: it may be for build tooling`);
  return doubts;
}

/** A platform the application is deployed to, by the file that configures it. */
const PLATFORM_FILES = {
  "vercel.json": "Vercel",
  "netlify.toml": "Netlify",
  "railway.json": "Railway",
  "railway.toml": "Railway",
  "fly.toml": "Fly.io",
  "render.yaml": "Render",
  Procfile: "a Procfile platform (Heroku or similar)",
};

/**
 * Render: each service of the blueprint on its own, a `- ` item of the list.
 * A docker service builds its `dockerfilePath`, else `Dockerfile`, inside its
 * `rootDir` (Codex, K14 round 4).
 */
function renderDockerfiles(text) {
  const out = [];
  // Split at the services' own indent only: a list inside a service (`envVars:`) is part of it.
  const indent = text.match(/^( *)-\s+\S/m)?.[1];
  if (indent === undefined) return out;
  for (const block of text.split(new RegExp(`^${indent}-\\s+`, "m")).slice(1)) {
    if (!/^\s*(?:runtime|env):\s*["']?docker\b/m.test(block)) continue;
    const value = (name) => block.match(new RegExp(`(?:^|\\n)\\s*${name}:\\s*["']?([^"'\\s#]+)`))?.[1];
    out.push(path.posix.join(value("rootDir") ?? ".", value("dockerfilePath") ?? "Dockerfile"));
  }
  return out;
}

/**
 * The Dockerfiles a platform file says the platform builds, relative to its
 * folder: claimed, never an orphan (Codex, K14 rounds 1 and 2). Only on the
 * file's word: Fly.io builds the folder's Dockerfile unless the file names an
 * image; Render only with the docker runtime; Railway unless another builder
 * is named. A `dockerfile` or `dockerfilePath` names another one. Read by
 * line: no value leaves this function but a path.
 */
function platformDockerfiles(platform, text) {
  const named = (pattern) => [...text.matchAll(pattern)].map((match) => match[1]);
  if (platform === "Fly.io") return /^\s*image\s*=/m.test(text) ? [] : [named(/^\s*dockerfile\s*=\s*["']([^"']+)["']/gm)[0] ?? "Dockerfile"];
  // A named Dockerfile replaces the default one; it does not add to it (Codex, K14 round 3).
  const orDefault = (paths) => (paths.length > 0 ? paths : ["Dockerfile"]);
  if (platform === "Render") return renderDockerfiles(text);
  if (platform === "Railway") return /builder["']?\s*[:=]\s*["']?(?!DOCKERFILE)[A-Z]/i.test(text) ? [] : orDefault(named(/dockerfilePath["']?\s*[:=]\s*["']([^"']+)["']/g));
  return [];
}

/** Reverse-proxy configuration: evidence for the exposure question (design §12, decision 17). Named here; read in a later slice. */
const PROXY_FILES = [
  { kind: "Caddy", test: (name) => name === "Caddyfile" || name.endsWith(".caddy") || name.endsWith(".caddy.example") },
  { kind: "nginx", test: (name, folder) => name === "nginx.conf" || (name.endsWith(".conf") && /(?:^|\/)nginx(?:\/|$)/.test(folder)) },
  { kind: "Traefik", test: (name) => /^traefik\.(?:ya?ml|toml)$/.test(name) },
];

const COMPOSE_FILE = /^(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml$/;
const DOCKERFILE = /^(?:Dockerfile(?:\.[\w.-]+)?|[\w.-]+\.Dockerfile)$/;
/** `deploy.sh`, `deploy-staging.sh`, `scripts/deploy_frontend.py`: the word, not a longer one (`deployed-…`), and not a test. */
const DEPLOY_SCRIPT = /(?:^|[-_.])deploy(?:[-_.]|$)/i;
const TEST_FILE = /\.(?:test|spec)\.[a-z]+$/;

/**
 * The skill's name before release 14. A deploy hook or GitHub Action copied
 * from that release names it, and keeps working only while the old skill
 * folder stays in that repository (rename hand-off §3). Such a copy is named
 * to the person, who replaces it with the one in `assets/`; this script
 * never changes the file.
 */
const OLD_NAME = "deployed-stack-sbom";
/** The old name as the skill, never as its working folder `.deployed-stack-sbom/`, which a lint or ignore setting may name. */
const OLD_CALL = new RegExp(`(?<![.\\w-])${OLD_NAME}(?![\\w-])`);
const WORKFLOW_FILE = /^\.github\/workflows\/[^/]+\.ya?ml$/;
/** A script in any language a deploy is written in: the hook line may be in any of them. */
const SCRIPT_FILE = /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|ps1)$/;
/** The skill's own folder, old or new, when it was copied into the repository: its files name the old name, and are not copies to replace. */
const IN_SKILL = new RegExp(`(?:^|/)(?:${OLD_NAME}|${SKILL_NAME})/`);

/** A folder name that is, or holds as a word, one of these is a test folder: `_integration-test`, `e2e`; never `latest` or `contest`. */
const PURPOSE_WORDS = { test: "looks like a test file", development: "looks like local development" };

/**
 * Whether a Compose file looks like one for tests or local development, and
 * why (amendment §2.3 rule 3, "said, not hidden"): by its name
 * (`.test.`, `.ci.`; `.dev.`, `-dev.`, `.override.`), by a folder of its
 * path, or because every service is built here and none names an image.
 * Null when nothing says so. A stack so marked is listed last and still
 * offered: only the person says what runs.
 */
function purposeOf(file, services) {
  const name = path.posix.basename(file);
  if (/\.(?:test|ci)\./.test(name)) return { purpose: "test", basis: `its name, ${name}` };
  if (/(?:\.dev|-dev|\.override)\./.test(name)) return { purpose: "development", basis: `its name, ${name}` };
  const folder = path.posix.dirname(file).split("/").find((part) => part.toLowerCase().split(/[^a-z0-9]+/).some((word) => TEST_FOLDER_WORDS.has(word)));
  if (folder) return { purpose: "test", basis: `its folder, ${folder}` };
  // The amendment's local-development case. A deploy script that runs the file would say otherwise; scripts are not read yet (K15).
  if (services.length > 0 && services.every((service) => service.build && !service.image)) return { purpose: "development", basis: "every service is built from the repository and none names an image" };
  return null;
}

/**
 * Managed services, by kind, from the names of environment variables (never
 * their values). Out of scope for the file: named in the summary only
 * (design §12, decision 18).
 */
const SERVICE_KINDS = [
  { kind: "a database or cache", test: /MONGO|POSTGRES|PG_|MYSQL|MARIADB|DATABASE_URL|DB_HOST|REDIS|DYNAMO|SUPABASE|FIRESTORE/ },
  { kind: "object storage", test: /S3_|_BUCKET|BUCKET_|BLOB_|R2_|GCS_/ },
  { kind: "a payment provider", test: /STRIPE|PAYPAL|BRAINTREE|ADYEN|SQUARE_/ },
  { kind: "a mail service", test: /SMTP|SENDGRID|MAILGUN|POSTMARK|SES_|RESEND/ },
  { kind: "an AI model provider", test: /ANTHROPIC|OPENAI|GEMINI_|MISTRAL/ },
];

/**
 * Images that run a kind of service in the Compose file itself, by the
 * image's own name: a word of this table first, and after it only words of
 * a server build (`postgres:17`, `bitnami/postgresql`,
 * `clickhouse/clickhouse-server`, `redis/redis-stack-server`; never
 * `mongo-express`, a tool beside the database: Codex, fixes round 3). A kind the variables name, with such a
 * service in the file, may be that service: it is not said to be out of
 * scope (the sweep, fault 6). The one table of them.
 */
const IN_FILE_IMAGES = {
  "a database or cache": ["postgres", "postgresql", "postgis", "mysql", "mariadb", "mongo", "mongodb", "redis", "valkey", "memcached", "clickhouse"],
  "a mail service": ["mailhog", "mailpit", "smtp", "exim4"],
};

const SERVER_WORDS = new Set(["server", "stack", "community", "db"]);

/** Whether an image's own name (its last path part, without the tag or digest) is one of a kind's images. */
function imageOfKind(image, kindWords) {
  const [first, ...rest] = image.split("@")[0].split("/").at(-1).split(":")[0].toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return kindWords.includes(first) && rest.every((word) => SERVER_WORDS.has(word));
}



/**
 * Every file of the repository worth reading, as paths relative to it.
 * Symbolic links are not followed. The dot folders stay skipped; `state`
 * names the tool-state folders found on the way (`.vercel`, `.netlify`), and
 * the repository's own `.git` (TA1 rule 9): their one named file is read
 * later, only through real folders.
 */
function walk(root) {
  const files = [];
  const state = [];
  let entries = 0;
  let partial = null;
  const stack = [{ folder: "", depth: 0 }];
  while (stack.length > 0) {
    const { folder, depth } = stack.pop();
    let names;
    try {
      names = readdirSync(path.join(root, folder)).sort();
    } catch {
      continue;
    }
    for (const name of names) {
      entries += 1;
      if (entries > MAX_ENTRIES) {
        partial = `more than ${MAX_ENTRIES.toLocaleString("en-US")} files and folders; the rest were not read`;
        return { files, partial, state };
      }
      const relative = folder ? `${folder}/${name}` : name;
      let stat;
      try {
        stat = lstatSync(path.join(root, relative));
      } catch {
        continue;
      }
      if (Object.hasOwn(TOOL_STATE, name) || (name === ".git" && folder === "")) state.push({ folder: folder || ".", name, kind: stat.isSymbolicLink() ? "link" : stat.isDirectory() ? "folder" : "other" });
      if (stat.isDirectory()) {
        if (skippedFolder(name)) continue;
        if (depth + 1 > MAX_DEPTH) partial ??= `folders deeper than ${MAX_DEPTH} levels were not read`;
        else stack.push({ folder: relative, depth: depth + 1 });
      } else if (stat.isFile()) {
        files.push({ path: relative, name, folder, size: stat.size });
      }
    }
  }
  files.sort((a, b) => a.path.localeCompare(b.path));
  return { files, partial, state };
}

function readText(root, file) {
  if (file.size > MAX_FILE_BYTES) return null;
  try {
    return readFileSync(path.join(root, file.path), "utf8");
  } catch {
    return null;
  }
}

const unquote = (value) => value.trim().replace(/^(['"])(.*)\1$/, "$2");

const isMap = (value) => value instanceof Map;
/** A YAML scalar as text: a string, or a number or a boolean as written. Anything else is null. */
const scalar = (value) => (typeof value === "string" ? value : typeof value === "number" || typeof value === "boolean" ? String(value) : null);

/**
 * The parts of a Compose file this script needs: each service's image, build,
 * ports and environment names. The file is parsed as YAML by the bundled
 * parser (`yaml.mjs`), so anchors, merge keys (`<<: *defaults`) and the flow
 * form are read as Docker reads them: a service that takes its image or its
 * build from a shared block has it here. `extends` is followed inside the
 * file; a service that extends one in another file is read without it, and
 * the file is marked as read in part. Only names leave this function: of
 * `environment` the keys, of `env_file` a count.
 */
function readCompose(text) {
  let root;
  try {
    // `merge`: the `<<` key, which Compose reads. `uniqueKeys: false`: a repeated key is Docker's to refuse, not ours.
    const document = parseDocument(text, { merge: true, uniqueKeys: false, logLevel: "silent" });
    if (document.errors.length > 0) return { services: [], partial: "not read: it is not valid YAML" };
    // Maps keep the file's order and any key; the alias limit (100 by default) stops a file built to expand without end.
    root = document.toJS({ mapAsMap: true });
  } catch {
    return { services: [], partial: "not read: its YAML could not be expanded" };
  }
  const declared = isMap(root) && isMap(root.get("services")) ? root.get("services") : new Map();
  // `"web":` is a service too (Codex, K14b round 3); a service with no body is one with nothing set.
  const bodies = new Map();
  for (const [name, body] of declared) {
    if (typeof name === "string" && /^[\w.-]+$/.test(name) && (isMap(body) || body === null)) bodies.set(name, body ?? new Map());
  }
  let outside = false;
  /** One service with what it extends inside this file: its own image and build win, lists add up, as Compose merges them. */
  const resolve = (name, seen) => {
    const body = bodies.get(name);
    const own = serviceOf(name, body);
    const parent = body.get("extends");
    if (isMap(parent) && parent.has("file")) outside = true;
    const from = typeof parent === "string" ? parent : isMap(parent) && !parent.has("file") ? parent.get("service") : null;
    if (typeof from !== "string" || !bodies.has(from) || seen.has(from)) return own;
    const base = resolve(from, new Set([...seen, name]));
    return {
      name,
      image: own.image ?? base.image,
      build: own.build ?? base.build,
      ports: [...base.ports, ...own.ports],
      environment: [...base.environment, ...own.environment],
      envFiles: base.envFiles + own.envFiles,
    };
  };
  const services = [...bodies.keys()].map((name) => resolve(name, new Set([name])));
  for (const entry of services) {
    entry.ports = entry.ports.filter(Boolean);
    entry.environment = [...new Set(entry.environment.filter((name) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(name)))].sort();
  }
  return { services, partial: outside ? "a service extends one in another file, which is not followed" : null };
}

/** What one service's own body says, before `extends`. */
function serviceOf(name, body) {
  const service = { name, image: null, build: null, ports: [], environment: [], envFiles: 0 };
  const image = scalar(body.get("image"));
  if (image && image.trim()) service.image = image.trim();
  if (body.has("build")) {
    const build = body.get("build");
    service.build = isMap(build)
      ? { context: scalar(build.get("context")), dockerfile: scalar(build.get("dockerfile")) }
      : { context: scalar(build)?.trim() || null, dockerfile: null };
    // An inline Dockerfile is in the Compose file: it claims no file on disk (Codex, K14 round 4).
    if (isMap(build) && build.has("dockerfile_inline")) service.build.inline = true;
  }
  // ports: the short syntax (`- "127.0.0.1:8001:8000"`) or the long one (`- target: 80` and its keys).
  const ports = body.get("ports");
  for (const item of Array.isArray(ports) ? ports : []) {
    if (isMap(item)) {
      const port = { published: null, target: null, bound: "all addresses" };
      for (const key of ["target", "published", "host_ip"]) {
        const value = scalar(item.get(key));
        if (value !== null) setLong(port, key, value);
      }
      service.ports.push(port);
    } else if (scalar(item) !== null) service.ports.push(shortPort(scalar(item)));
  }
  // environment: the names only, from a list of `NAME=value` or a map.
  const environment = body.get("environment");
  if (Array.isArray(environment)) {
    for (const item of environment) if (typeof item === "string") service.environment.push(item.split("=")[0]);
  } else if (isMap(environment)) {
    for (const key of environment.keys()) if (typeof key === "string") service.environment.push(key);
  }
  // env_file: counted, never opened: the file holds the values.
  const envFile = body.get("env_file");
  if (Array.isArray(envFile)) service.envFiles += envFile.length;
  else if (scalar(envFile)) service.envFiles += 1;
  return service;
}

function setLong(port, key, value) {
  // A variable resolves as in the short syntax; one with no default is set where it runs (Codex, K2 round 4).
  const { text: resolved, unset } = substitute(unquote(value));
  if (unset) {
    if (key === "host_ip" || key === "published") port.bound = "set by a variable: read the value where it runs";
    return;
  }
  const text = resolved;
  if (key === "target") port.target = text;
  if (key === "published") port.published = text;
  if (key === "host_ip") port.bound = text;
}

/** `${NAME:-default}` and `${NAME-default}` replaced by the default; `unset` when a variable has none, or a `$` remains. */
function substitute(value) {
  let unset = false;
  const text = value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}/g, (_, _name, fallback) => {
    if (fallback === undefined) unset = true;
    return fallback ?? "";
  });
  return { text, unset: unset || text.includes("$") };
}

/**
 * A short-syntax port: `80`, `8080:80`, `127.0.0.1:8001:8000`, `[::1]:80:80`,
 * with an optional `/udp`. The bound address is what says whether the port is
 * open beyond the host: evidence for the exposure question, not its answer.
 */
function shortPort(entry) {
  // `${PORT:-8080}` and `${PORT-8080}` read as their default; a variable with no default is set where it runs (Codex, K2 round 1).
  const { text: resolved, unset } = substitute(entry);
  if (unset) return { published: null, target: null, bound: "set by a variable: read the value where it runs" };
  const text = resolved.replace(/\/(?:tcp|udp|sctp)$/, "");
  const ipv6 = text.match(/^\[([^\]]+)\]:(.+)$/);
  const [host, rest] = ipv6 ? [ipv6[1], ipv6[2]] : [null, text];
  const parts = rest.split(":");
  if (parts.length === 1) return { published: null, target: parts[0], bound: "a port Docker chooses, on all addresses" };
  if (parts.length === 2 && host) return { published: parts[0], target: parts[1], bound: host };
  if (parts.length === 2) return { published: parts[0], target: parts[1], bound: "all addresses" };
  if (parts.length === 3) return { published: parts[1], target: parts[2], bound: parts[0] };
  return null;
}


/** Whether an image reference names a registry other than Docker Hub, or one only a variable names. */
function registryOf(image) {
  if (/^\$\{?[A-Za-z_]/.test(image)) return "a registry named by a variable";
  const first = image.split("/")[0];
  if (image.includes("/") && (first.includes(".") || first.includes(":") || first === "localhost")) {
    return ["docker.io", "index.docker.io", "registry-1.docker.io"].includes(first) ? null : "a registry other than Docker Hub";
  }
  return null;
}

/**
 * Who builds a service's image, proposed for question 5: `own` when the
 * Compose file builds it, `published` when it is pulled from Docker Hub,
 * `unknown` when it comes from another registry (often the person's own).
 */
function imageSource(service) {
  if (service.build) return { proposal: "own", basis: "the Compose file builds it" };
  if (!service.image) return { proposal: "unknown", basis: "no image and no build" };
  const registry = registryOf(service.image);
  if (registry) return { proposal: "unknown", basis: `pulled from ${registry}: you may build it` };
  return { proposal: "published", basis: "pulled from Docker Hub" };
}

/** The kinds of service the variables name; with `inFile`, the services of this file whose image is of that kind. */
function servicesFrom(services) {
  const kinds = new Map();
  for (const name of services.flatMap((service) => service.environment)) {
    for (const { kind, test } of SERVICE_KINDS) {
      if (test.test(name.toUpperCase())) kinds.set(kind, [...(kinds.get(kind) ?? []), name]);
    }
  }
  return [...kinds].map(([kind, from]) => {
    const words = IN_FILE_IMAGES[kind] ?? [];
    const inFile = services.filter((service) => service.image && imageOfKind(service.image, words)).map((service) => service.name);
    return { kind, from: [...new Set(from)].sort(), ...(inFile.length > 0 ? { inFile } : {}) };
  });
}

/** The repository's description, and the proposed parts of each stack. */
function detect(root) {
  const { files, partial, state } = walk(root);
  // The first readers of the target clues (TA1 §3.3): each read file's named fields, or why it was not read.
  const wranglers = [];
  const taskDefinitions = [];
  const herokuFiles = [];
  const notRead = [];
  const platformTexts = new Map();
  const lockfiles = [];
  const dockerfiles = [];
  const compose = [];
  const platforms = [];
  const proxies = [];
  const deployScripts = [];
  const platformBuilds = new Map();
  const buildFiles = [];
  const oldCopies = [];
  for (const file of files) {
    const build = BUILD_SYSTEMS.find(({ test }) => test(file.name));
    if (build) buildFiles.push({ path: file.path, system: build.system, lockfiles: build.lockfiles });
    const lock = Object.hasOwn(LOCKFILES, file.name) ? LOCKFILES[file.name] : null;
    if (lock) {
      // `read`: this skill reads it for an application or a bundled app (lockfile.mjs); any other is read only where Syft finds it in an image.
      lockfiles.push({ path: file.path, tool: lock.tool, exactVersions: lock.exact, compared: coverageFor(lock.type, null).compared, read: LOCKFILE_NAMES.includes(file.name) });
      continue;
    }
    if (Object.hasOwn(PLATFORM_FILES, file.name)) {
      platforms.push({ path: file.path, platform: PLATFORM_FILES[file.name] });
      // An unread platform file claims nothing: it is said beside each image it may build (Codex, K14b round 5).
      const text = readText(root, file);
      platformTexts.set(file.path, text);
      const builds = text === null ? null : platformDockerfiles(PLATFORM_FILES[file.name], text);
      if (builds === null || builds.length > 0) platformBuilds.set(file.path, builds);
    }
    else if (COMPOSE_FILE.test(file.name)) {
      const text = readText(root, file);
      compose.push(text === null ? { path: file.path, services: [], partial: "not read: too large or unreadable" } : { path: file.path, ...readCompose(text) });
    } else if (DOCKERFILE.test(file.name)) {
      const text = readText(root, file);
      // Kept when unreadable: it may be the only evidence of a container (Codex, K2 round 6).
      dockerfiles.push(text === null
        ? { path: file.path, stages: 0, finalFrom: null, base: null, fromBuild: [], windows: false, partial: "not read: too large or unreadable" }
        : { path: file.path, ...readDockerfile(text), partial: null });
    } else if (file.name === "wrangler.toml" || file.name === "wrangler.jsonc") {
      const text = readText(root, file);
      const read = text === null ? { problem: "too large or unreadable: not read" } : readWrangler(file.name, text);
      if (read.problem) notRead.push({ file: file.path, problem: read.problem });
      else wranglers.push({ path: file.path, name: read.name });
    } else if (TASK_DEFINITION_FILE.test(file.name)) {
      const text = readText(root, file);
      const read = text === null ? { problem: "too large or unreadable: not read" } : readTaskDefinition(text);
      if (read.problem) notRead.push({ file: file.path, problem: read.problem });
      else taskDefinitions.push({ path: file.path, family: read.family, containers: read.containers });
    } else if (file.name === "heroku.yml") {
      // Named, not read: Heroku builds and runs the person's image from it (TA1 rule 8).
      herokuFiles.push(file.path);
    } else {
      const proxy = PROXY_FILES.find(({ test }) => test(file.name, file.folder));
      if (proxy) proxies.push({ path: file.path, kind: proxy.kind });
      else if (DEPLOY_SCRIPT.test(file.name) && !TEST_FILE.test(file.name) && (/\.(?:sh|mjs|js|ts|py)$/.test(file.name) || /^\.github\/workflows\//.test(file.path))) deployScripts.push(file.path);
    }
    // A workflow, or a script the hook line may have been added to, that still names the old skill: a script in
    // any language, or a file with no extension that is named deploy or starts with `#!`, whatever its name.
    if (!IN_SKILL.test(file.path) && (WORKFLOW_FILE.test(file.path) || SCRIPT_FILE.test(file.name) || !file.name.includes("."))) {
      const text = readText(root, file);
      if (text && OLD_CALL.test(text) && (file.name.includes(".") || DEPLOY_SCRIPT.test(file.name) || text.startsWith("#!"))) oldCopies.push(file.path);
    }
  }

  const stacks = [];
  for (const file of compose) {
    if (file.services.length === 0) continue;
    const parts = [{ name: "a host", kind: "host", proposal: "runs the containers below: where is it?", from: file.path }];
    for (const service of file.services) {
      const source = imageSource(service);
      const open = service.ports.filter((port) => port.bound === "all addresses" || port.bound === "0.0.0.0" || port.bound === "::" || port.bound.startsWith("a port Docker"));
      const unknown = service.ports.some((port) => port.bound.startsWith("set by a variable"));
      parts.push({
        name: service.name,
        kind: "container",
        image: service.image,
        imageSource: source.proposal,
        imageSourceBasis: source.basis,
        ports: service.ports,
        portsBasis: service.ports.length === 0 ? "publishes no port" : open.length > 0 ? "publishes a port on all addresses"
          : unknown ? "publishes a port a variable sets: where it is open is not known from the files" : "publishes ports on a host address only",
        from: file.path,
      });
    }
    const envFiles = file.services.reduce((sum, service) => sum + service.envFiles, 0);
    stacks.push({ from: file.path, partial: file.partial, purpose: purposeOf(file.path, file.services), parts, managedServices: servicesFrom(file.services), envFiles });
  }
  for (const platform of platforms) {
    const folder = path.posix.dirname(platform.path);
    const near = lockfiles.filter((lock) => path.posix.dirname(lock.path) === folder);
    stacks.push({
      from: platform.path,
      partial: null,
      // A platform file in a test folder (`e2e/fly.toml`) is said as one too (Codex, fast track round 1).
      purpose: purposeOf(platform.path, []),
      // The folder is what the saved answers name the application by (`folder`), so the lockfile probe reads the right one.
      parts: [{ name: "the application", kind: "application", platform: platform.platform, folder, lockfiles: near.map((lock) => lock.path), from: platform.path }],
      managedServices: [],
      envFiles: 0,
    });
  }
  // No Compose file and no platform file: the Dockerfiles and the lockfiles are the only evidence, so they are proposed, for the person to place (Codex, K2 round 2).
  if (stacks.length === 0 && dockerfiles.length > 0) {
    stacks.push({
      from: "the Dockerfiles",
      partial: null,
      purpose: null,
      parts: [
        { name: "a host", kind: "host", proposal: "runs the images these Dockerfiles build, if they run: where is it?", from: "the Dockerfiles" },
        ...dockerfiles.map((file) => ({
          // Named by its Dockerfile: two in one folder are two images (Codex, K2 round 3).
          name: `the image of ${file.path}`,
          kind: "container", image: null, imageSource: "own", imageSourceBasis: `built from ${file.path}`, ports: [], portsBasis: "no Compose file: ports not known from the files", from: file.path,
        })),
      ],
      managedServices: [],
      envFiles: 0,
    });
  } else if (stacks.length === 0 && lockfiles.length > 0) {
    // Lockfiles alone: each says why it may be a build's tooling, not the application, when the files say so (fault 1). The proposal stays.
    const lockPaths = new Set(lockfiles.map((lock) => lock.path));
    const doubts = lockfiles.flatMap((lock) => lockfileDoubts(lock, buildFiles, lockPaths));
    stacks.push({
      from: "the lockfiles",
      partial: null,
      purpose: null,
      parts: [{ name: "the application", kind: "application", platform: "not named in the files: ask where it runs", folder: null, lockfiles: lockfiles.map((lock) => lock.path), from: "the lockfiles", ...(doubts.length > 0 ? { doubts } : {}) }],
      managedServices: [],
      envFiles: 0,
    });
  }
  // A stack that looks like a test or local development is listed last, its units too (amendment §2.3 rule 3).
  stacks.sort((a, b) => Number(a.purpose !== null) - Number(b.purpose !== null));
  const units = unitsOf(root, { stacks, compose, dockerfiles, deployScripts, platformBuilds });
  units.sort((a, b) => Number(Boolean(a.purpose)) - Number(Boolean(b.purpose)));
  const alternatives = alternativesOf(stacks);
  const startWith = startWithOf(stacks, alternatives, units);
  // A Compose file read in part may hold a linked service this script did not read (Codex, K14b round 4).
  const saved = readSaved(root);
  const savedUnits = compare(units, saved, partial !== null || compose.some((file) => file.partial !== null));
  const tools = readToolState(root, state, notRead);
  const dockerFolders = new Set(dockerfiles.map((file) => path.posix.dirname(file.path)));
  for (const platform of platforms) platform.mode = platformMode(platform.platform, platformTexts.get(platform.path) ?? null, dockerFolders.has(path.posix.dirname(platform.path)), herokuFiles.includes(path.posix.join(path.posix.dirname(platform.path), "heroku.yml")));
  const found = targetsOf(root, { compose, units, alternatives, platforms, lockfiles, deployScripts, proxies, wranglers, taskDefinitions, herokuFiles, tools, saved: saved?.instances ?? [] });
  return {
    partial, lockfiles, dockerfiles, alternatives, startWith, compose: compose.map(({ path: where, services, partial: part }) => ({ path: where, services: services.length, partial: part })), platforms, proxies, deployScripts, stacks,
    detectedUnits: units.map(({ builds: _builds, folder: _folder, platform: _platform, guess: _guess, ...rest }) => rest), savedUnits,
    targets: found.targets, fastPath: fastPathOf(found.targets), unexplained: found.unexplained, notDeployment: found.notDeployment, notRead, oldCopies,
  };
}

/**
 * Compose files that look like alternative ways to run one stack (the
 * sweep, fault 8): sharing at least half of each one's service names,
 * joined in a chain, wherever they are. No folder condition (owner,
 * 2026-12-10): it missed n8n's `docker-caddy/` variant, and the names
 * alone keep this repository's staging and combined files apart. Shared images
 * are not a reason: a staging file and a production file run the same
 * images (Codex, plan review). A file that looks like a test or local
 * development is in no group. A group is a question for the person, never a
 * filter: every unit keeps its key, its status and its offer, since a person
 * may run two of them.
 */
function alternativesOf(stacks) {
  const files = stacks.filter((stack) => stack.purpose === null && stack.from !== "the Dockerfiles" && stack.parts.some((part) => part.kind === "container"));
  const names = new Map(files.map((stack) => [stack.from, new Set(stack.parts.filter((part) => part.kind === "container").map((part) => part.name))]));
  const alike = (a, b) => {
    const shared = [...names.get(a)].filter((name) => names.get(b).has(name)).length;
    return shared * 2 >= names.get(a).size && shared * 2 >= names.get(b).size;
  };
  // Joined in a chain: a file alike to one of the group is in it.
  const group = new Map(files.map((stack) => [stack.from, stack.from]));
  const top = (file) => (group.get(file) === file ? file : top(group.get(file)));
  for (const [at, a] of files.entries()) {
    for (const b of files.slice(at + 1)) if (alike(a.from, b.from)) group.set(top(b.from), top(a.from));
  }
  const groups = new Map();
  for (const stack of files) groups.set(top(stack.from), [...(groups.get(top(stack.from)) ?? []), stack.from]);
  return [...groups.values()].filter((members) => members.length > 1).map((members) => {
    const shared = [...names.get(members[0])].filter((name) => members.every((file) => names.get(file).has(name))).sort();
    // `also`: what a file runs beyond what all of them run; `only`: what no other file of the group runs (Codex, fixes round 2).
    return {
      files: members,
      shared,
      adds: members.map((file) => ({
        file,
        also: [...names.get(file)].filter((name) => !shared.includes(name)).sort(),
        only: [...names.get(file)].filter((name) => members.every((other) => other === file || !names.get(other).has(name))).sort(),
      })),
    };
  });
}

/** The environment a name says, by its words (`deploy/prod`, `python-staging`), or null. */
function environmentOf(name) {
  const said = Object.entries(ENVIRONMENT_WORDS).filter(([, list]) => list.some((word) => words(name).includes(word))).map(([environment]) => environment);
  return said.length === 1 ? said[0] : null;
}

const ENVIRONMENT_RANK = { production: 0, null: 1, staging: 2, development: 2 };

/**
 * The one stack a first run starts with (fast-track design §3.1): never a
 * test file; a file marked as local development only when nothing else is
 * left; production before no environment, before staging or development,
 * by the file's path or, when it names none, its services' names. A file
 * that runs production and staging services gives its production ones and
 * those that name no environment. A group of alternatives is one
 * candidate. When two candidates stay equal, none is proposed: the agent
 * asks. A proposal, never an answer: F1 asks the person.
 */
function startWithOf(stacks, alternatives, units) {
  const grouped = new Map(alternatives.flatMap((group) => group.files.map((file) => [file, group])));
  // A unit's own environment: an image's by its Dockerfile's path, a service's by its name (Codex, fast track round 5).
  const unitEnvironment = (unit) => environmentOf(unit.kind === "image" ? unit.from : unit.service ?? "");
  // A file's environment: by its path, else by its services' names, production when any says so.
  const fileEnvironment = (file) => {
    const named = [...new Set(units.filter((unit) => unit.from === file).map(unitEnvironment).filter(Boolean))];
    return environmentOf(file) ?? (named.includes("production") ? "production" : named.length === 1 ? named[0] : null);
  };
  // Evidence in a test folder (`e2e/Dockerfile`, `e2e/package-lock.json`) or named for tests (`Dockerfile.test`, `ci.Dockerfile`) is never the first proposal (Codex, fast track rounds 2 and 4).
  const inTestFolder = (file) => purposeOf(file, [])?.purpose === "test"
    || path.posix.basename(file).toLowerCase().split(/[^a-z0-9]+/).some((word) => TEST_FOLDER_WORDS.has(word) || word === "ci");
  const seen = new Set();
  const candidates = [];
  for (const stack of stacks) {
    if (stack.purpose?.purpose === "test") continue;
    // A group is split by its files' environments: a prod file and a staging file are not one choice, two prod files are (Codex, fast track rounds 1 and 3).
    const whole = grouped.get(stack.from);
    const files = whole ? whole.files.filter((file) => fileEnvironment(file) === fileEnvironment(stack.from)) : [stack.from];
    const group = files.length > 1 ? { files } : undefined;
    if (group && seen.has(files.join("\n"))) continue;
    if (group) seen.add(files.join("\n"));
    // The Dockerfiles' stack is its images, each from its own Dockerfile.
    const members = stack.from === "the Dockerfiles" ? units.filter((unit) => unit.kind === "image" && !inTestFolder(unit.from))
      : stack.from === "the lockfiles" ? units.filter((unit) => unit.from === "the lockfiles" && unit.evidence.some((file) => !inTestFolder(file)))
        : units.filter((unit) => (group ? group.files : [stack.from]).includes(unit.from));
    if (members.length === 0) continue;
    const byPath = environmentOf(group ? group.files.join(" ") : stack.from);
    const named = [...new Set(members.map(unitEnvironment).filter(Boolean))];
    // By its path, else by its services' names: production when any says so.
    const environment = byPath ?? (named.includes("production") ? "production" : named.length === 1 ? named[0] : null);
    // Services that name another environment are left out, whatever said this one (Codex, fast track round 1: deploy/prod with a worker-staging).
    const chosen = environment ? members.filter((unit) => [environment, null].includes(unitEnvironment(unit))) : members;
    // Nothing left to propose (a prod path running only a staging service): not a candidate (Codex, fast track round 3).
    if (chosen.length === 0) continue;
    const kept = chosen.length < members.length ? `: the ${environment} ones and those that name no environment` : "";
    const basis = byPath ? `its path names ${byPath}${kept}` : environment ? `its services' names say ${environment}${kept}` : null;
    candidates.push({
      from: group ? group.files : [stack.from],
      environment,
      development: stack.purpose?.purpose === "development",
      units: chosen.map((unit) => ({ name: unit.name, key: unit.key })),
      basis: basis ?? "no environment is named",
      ...(group ? { ask: "these files look like alternatives: ask which of them" } : {}),
    });
  }
  const pool = candidates.some((candidate) => !candidate.development) ? candidates.filter((candidate) => !candidate.development) : candidates;
  if (pool.length === 0) return null;
  const best = Math.min(...pool.map((candidate) => ENVIRONMENT_RANK[candidate.environment]));
  const top = pool.filter((candidate) => ENVIRONMENT_RANK[candidate.environment] === best);
  const others = candidates.filter((candidate) => !top.includes(candidate)).map((candidate) => candidate.from.join(", "));
  if (top.length > 1) return { proposed: null, tied: top.map((candidate) => candidate.from.join(", ")), others };
  const [pick] = top;
  const why = pick.development ? `${pick.basis}; it looks like local development, but no other candidate is left` : pick.basis;
  return { proposed: { ...pick, basis: why }, tied: [], others };
}

/** The routes of the support matrix: what a detected unit would be collected by, and what each needs. */
const ROUTES = JSON.parse(readFileSync(new URL("../routes.json", import.meta.url), "utf8")).rows;

const KIND_WORDS = { container: "container", application: "application", image: "image built here" };


/**
 * A detected unit's key: its kind and a hash of what defines it (the Compose
 * file and the service's name, the platform file, the Dockerfile), never its
 * name guess and never a deploy script attached to it: either may change,
 * and a saved link or "not mine" would be lost (amendment §10.3).
 */
const unitKey = (kind, defining) => `${kind}:${createHash("sha256").update(defining.join("\n")).digest("hex").slice(0, 16)}`;

/** The Dockerfile a Compose service builds, as a repository path, or null when it is outside the repository or not a file here. */
function builtDockerfile(composePath, build) {
  if (build.inline) return null;
  // `.\api` from a Windows machine is `./api` (Codex, K14 round 1).
  const context = (build.context ?? ".").replace(/\\/g, "/");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(context) || /^git@/.test(context) || path.posix.isAbsolute(context)) return null;
  const dockerfile = (build.dockerfile ?? "Dockerfile").replace(/\\/g, "/");
  if (path.posix.isAbsolute(dockerfile)) return null;
  const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(composePath), context, dockerfile));
  return resolved.startsWith("../") || resolved === ".." ? null : resolved;
}

/** The routes for one kind of part: each row's id, route letter and what it needs. */
const routesFor = (kind, where = null) => ROUTES.filter((row) => row.kind === kind && (where === null || row.where === where)).map((row) => ({ id: row.id, route: row.route, part: row.kind, needs: row.needs }));

/** A folder's own name, as an image's name guess; the repository's for the root. */
const folderName = (root, folder) => (folder === "." || folder === "" ? path.basename(root) : path.posix.basename(folder));

/** Windows containers are not collected (skill design §4): the unit is listed, with no route. */
const WINDOWS_ROUTE_BASIS = "a Windows container: Windows containers are not collected";

/** Where an image runs is the person's answer, so its route follows it (amendment §10.3). */
const IMAGE_ROUTE_BASIS = "it follows where the person says the image runs: on a Docker host they reach, B; on Amazon ECS, J; on another cloud container service (Cloud Run, Azure Container Apps, App Runner), none yet";

/**
 * The deployable units the files show (amendment §10.1): each Compose
 * service, each platform application, and each image built from a
 * Dockerfile that no file deploys, "built here, deployed where?" (§2.3 rule
 * 1). Never an app instance: the person makes those. A deploy script joins an
 * image when it is in the Dockerfile's folder or below; for a Dockerfile at
 * the root, in the root folder only. A script is never read (K15 reads them).
 */
function unitsOf(root, { stacks, compose, dockerfiles, deployScripts, platformBuilds }) {
  const units = [];
  const claimed = new Set();
  for (const file of compose) {
    for (const service of file.services) {
      const built = service.build ? builtDockerfile(file.path, service.build) : null;
      if (built) claimed.add(built);
      const stack = stacks.find((each) => each.from === file.path);
      if (file.services.length > 0 && stack) {
        // Its image, or the Dockerfile it builds, is a Windows one (the sweep, fault 4).
        const windows = windowsImage(service.image) || (built !== null && dockerfiles.some((each) => each.path === built && each.windows));
        units.push({
          key: unitKey("container", [file.path, service.name]), name: service.name, kind: "container", from: file.path, service: service.name, group: file.path,
          evidence: [file.path], confidence: "declared", routes: windows ? [] : routesFor("container", "host"), routeBasis: windows ? WINDOWS_ROUTE_BASIS : null, builds: built,
          ...(stack.purpose ? { purpose: stack.purpose } : {}),
        });
      }
    }
  }
  for (const stack of stacks) {
    const platform = stack.parts.find((part) => part.kind === "application");
    if (!platform) continue;
    if (stack.from === "the lockfiles") {
      // No platform file: one application, named by no file; its key is fixed, so a new lockfile is the same unit (Codex, K14 plan review).
      units.push({ key: unitKey("application", ["the lockfiles"]), name: "the application", kind: "application", from: "the lockfiles", service: null, group: null, evidence: platform.lockfiles, confidence: "inferred", routes: routesFor("application"), routeBasis: "the files name no platform: ask where it runs", folder: null, platform: null, ...(platform.doubts ? { doubts: platform.doubts } : {}) });
      continue;
    }
    for (const built of platformBuilds.get(stack.from) ?? []) {
      const resolved = builtDockerfile(stack.from, { context: ".", dockerfile: built });
      if (resolved) claimed.add(resolved);
    }
    units.push({
      key: unitKey("application", [stack.from]), name: platform.folder === "." ? `the application on ${platform.platform}` : `the application on ${platform.platform}, ${platform.folder}`, kind: "application", from: stack.from, service: null, group: stack.from,
      evidence: [stack.from], confidence: "declared", routes: routesFor("application"), routeBasis: null, folder: platform.folder, platform: platform.platform,
    });
  }
  // A Compose file read in part, or a platform file not read, may build a Dockerfile this script did not see it build (Codex, K14 round 1, K14b round 5).
  const unread = [...compose.filter((file) => file.partial !== null).map((file) => file.path), ...[...platformBuilds].filter(([, builds]) => builds === null).map(([file]) => file)];
  for (const file of dockerfiles) {
    if (claimed.has(file.path)) continue;
    const folder = path.posix.dirname(file.path);
    const scripts = deployScripts.filter((script) => (folder === "." ? path.posix.dirname(script) === "." : script.startsWith(`${folder}/`)));
    const beside = dockerfiles.filter((other) => other.path !== file.path && path.posix.dirname(other.path) === folder && claimed.has(other.path)).map((other) => other.path);
    units.push({
      key: unitKey("image", [file.path]), name: folderName(root, folder), guess: folderName(root, folder), kind: "image", from: file.path, service: null, group: null,
      evidence: [file.path, ...scripts], confidence: "inferred", routes: file.windows ? [] : routesFor("container"), routeBasis: file.windows ? WINDOWS_ROUTE_BASIS : IMAGE_ROUTE_BASIS, claimedBeside: beside, readInPart: unread,
    });
  }
  uniqueImageNames(units);
  return units;
}

/**
 * Every image's name unique within one run (the sweep, fault 3): two images
 * named by the same folder name each take the shortest end of their folder
 * path that tells them apart (`alpine/hotspot`,
 * `windows/windowsservercore/hotspot`); an image still sharing a name, with
 * another image in the same folder or with a container, is "the image of
 * <its Dockerfile>". Names that do not collide stay. The key is the
 * Dockerfile's path and never changes with the name; `guess`, the folder's
 * own name, is what the doubts compare.
 */
function uniqueImageNames(units) {
  const images = units.filter((unit) => unit.kind === "image");
  const folderParts = (unit) => {
    const folder = path.posix.dirname(unit.from);
    return folder === "." ? [] : folder.split("/");
  };
  for (const image of images) {
    const others = images.filter((other) => other !== image && other.guess === image.guess);
    if (others.length === 0) continue;
    const parts = folderParts(image);
    const ending = (list, size) => list.slice(-size).join("/");
    const size = [...Array(parts.length).keys()].map((at) => at + 1).find((each) => others.every((other) => ending(folderParts(other), each) !== ending(parts, each)));
    image.name = size === undefined ? `the image of ${image.from}` : ending(parts, size);
  }
  const others = new Set(units.filter((unit) => unit.kind !== "image").map((unit) => unit.name));
  for (const image of images) {
    if (others.has(image.name) || images.some((other) => other !== image && other.name === image.name)) image.name = `the image of ${image.from}`;
  }
}

/** `cybershield-prod` → ["cybershield", "prod"]: the words of a name, three letters or more, to compare names that differ. */
const words = (name) => String(name).toLowerCase().split(/[^a-z0-9]+/).filter((word) => word.length >= 3);
const ENVIRONMENT_WORDS = { production: ["prod", "production", "prd"], staging: ["staging", "stage", "stg"], development: ["dev", "development"] };

/**
 * Why a saved unit with no link may be the detected unit: the same name, a
 * shared word, the same Dockerfile built, the same platform folder. Each says
 * what is built or named, not where it runs, so it is never more than "may
 * be" (Codex, K14 plan review). Null when nothing points to it.
 */
function doubtOf(detected, saved) {
  // An image is named by its folder: a saved container of that name, or with a word of it, may be the image (Codex, K14b round 3).
  if (detected.kind === "image" && saved.kind === "container") {
    // The folder's own name, not the name made unique (fault 3): the person names a unit by what it is, not by its path.
    const guess = detected.guess ?? detected.name;
    if (saved.name === guess) return `the same name as the image's folder, ${guess}`;
    const shared = words(guess).filter((word) => words(saved.name).includes(word));
    return shared.length > 0 ? `a name that shares ${shared.length === 1 ? "the word" : "the words"} ${shared.join(", ")} with the image's folder` : null;
  }
  if (detected.kind === "container" && saved.kind === "container") {
    if (saved.name === detected.name) return "the same name";
    if (detected.builds && saved.dockerfile === detected.builds) return `both built from ${detected.builds}`;
    const shared = words(detected.name).filter((word) => words(saved.name).includes(word));
    return shared.length > 0 ? `names that share ${shared.length === 1 ? "the word" : "the words"} ${shared.join(", ")}` : null;
  }
  if (detected.kind === "application" && saved.kind === "application") {
    if (detected.folder === null) return "an application, and the files name no platform";
    if (saved.folder === detected.folder) return `the same folder, ${detected.folder}`;
    // A folder renamed or moved keeps its name: the folder's name against the unit's (Codex, K14b round 4).
    const folder = detected.folder === "." ? null : path.posix.basename(detected.folder);
    const shared = folder ? words(folder).filter((word) => words(saved.name).includes(word)) : [];
    if (shared.length > 0) return `a name that shares ${shared.length === 1 ? "the word" : "the words"} ${shared.join(", ")} with the folder ${detected.folder}`;
    // The platform alone only when the saved unit names no folder: two folders on one platform are two applications (Codex, K14b round 2).
    return !saved.folder && saved.where?.platform === detected.platform ? `the same platform, ${detected.platform}, and no folder saved` : null;
  }
  return null;
}

/**
 * An image's doubt from a Compose file read in part that may build it: every
 * saved container with no link, since a service this script did not read may
 * be any of them (Codex, K14b round 2). More questions, never a new asset that
 * is already saved.
 */
function builderDoubts(image, savedUnits, unlinked) {
  const file = image.readInPart?.[0];
  if (!file) return [];
  return savedUnits.filter(({ unit }) => unit.kind === "container" && unlinked(unit)).map((entry) => ({ ...entry, basis: `${file} was read in part, and may build it` }));
}

/** The saved answers, when there are any: the app instances, the keys the person said are not theirs, or why they cannot be compared. */
function readSaved(root) {
  const folder = path.join(root, FOLDER);
  const file = path.join(folder, "stack.json");
  let text;
  try {
    // A link is never followed: a repository could point stack.json at a .env file (Codex, K14 round 5).
    if (lstatSync(folder).isSymbolicLink() || !lstatSync(folder).isDirectory()) return { problem: "the saved-answers folder is a link or not a folder: it was not read" };
  } catch {
    return null;
  }
  try {
    const stat = lstatSync(file);
    if (!stat.isFile()) return { problem: "the saved answers are a link or not a file: they were not read" };
    if (stat.size > MAX_FILE_BYTES) return { problem: "the saved answers are too large: they were not read" };
    text = readFileSync(file, "utf8");
  } catch {
    return null;
  }
  let stack;
  try {
    stack = JSON.parse(text);
  } catch {
    return { problem: "the saved answers are not JSON: run scripts/answers.mjs show" };
  }
  if (!isObject(stack) || !Array.isArray(stack.instances)) return { problem: "the saved answers are not a saved-answers file: run scripts/answers.mjs show" };
  if (fileProblems(stack).length > 0 || stack.instances.some((_, index) => savedProblems(stack.instances, index).length > 0)) {
    return { problem: "the saved answers are not valid: run scripts/answers.mjs show, and fix them first" };
  }
  return { instances: stack.instances, notMine: stack.not_mine ?? [] };
}

/**
 * Each detected unit set beside the saved units (amendment §10.2): `linked`
 * when a saved unit holds its key; `built_for` when a saved unit names the
 * image's Dockerfile; `not_mine`; `maybe` when a saved unit with no link may
 * be it; else `not_linked`. Then the saved units: `gone` when their link
 * names no detected unit, `unexplained` when no detected unit is or may be
 * them. A host has no file, so it is neither. Nothing is removed.
 */
function compare(units, saved, readInPart = false) {
  if (saved === null) return { compared: false, problem: null, gone: [], unexplained: [] };
  if (saved.problem) return { compared: false, problem: saved.problem, gone: [], unexplained: [] };
  const savedUnits = saved.instances.flatMap((instance) => instance.units.map((unit) => ({ appInstance: instance.name, environment: instance.environment, unit })));
  const ref = ({ appInstance, unit }) => ({ appInstance, unit: unit.name });
  const touched = new Set();
  const touch = (entry) => touched.add(`${entry.appInstance}\n${entry.unit.name}`);
  const keys = new Set(units.map((unit) => unit.key));
  // A saved unit whose link names no detected unit any more is unlinked for the doubts: its file may now be a Compose service (Codex, K14b round 1).
  const unlinked = (unit) => !unit.detected || !keys.has(unit.detected);
  const dangling = savedUnits.filter(({ unit }) => unit.detected && !keys.has(unit.detected));
  // The services first: an image a Compose file read in part may build follows what its services are.
  for (const detected of [...units.filter((unit) => unit.kind !== "image"), ...units.filter((unit) => unit.kind === "image")]) {
    const linked = savedUnits.filter(({ unit }) => unit.detected === detected.key);
    const builtFor = detected.kind === "image" ? savedUnits.filter(({ unit }) => unit.kind === "container" && unit.dockerfile === detected.from) : [];
    const maybe = [
      ...savedUnits.filter(({ unit }) => unlinked(unit)).map((entry) => ({ ...entry, basis: doubtOf(detected, entry.unit) })).filter((entry) => entry.basis !== null),
      ...(detected.kind === "image" ? builderDoubts(detected, savedUnits, unlinked) : []),
      ...dangling.filter(({ unit }) => unit.kind === UNIT_KIND_OF[detected.kind]).map((entry) => ({ ...entry, basis: "its saved link names a unit the files no longer show: it may be this one" })),
    ].filter((entry, index, all) => all.findIndex((other) => other.appInstance === entry.appInstance && other.unit === entry.unit) === index);
    // Last, when nothing else points anywhere: an app instance's environment in a container's name, as a doubt for its containers with no link (Codex, K14b round 4).
    if (maybe.length === 0 && detected.kind !== "application") {
      const named = (environment) => (ENVIRONMENT_WORDS[environment] ?? []).find((word) => words(detected.guess ?? detected.name).includes(word));
      maybe.push(...savedUnits.filter(({ unit, environment }) => unit.kind === "container" && unlinked(unit) && named(environment))
        .map((entry) => ({ ...entry, basis: `its deployment target's environment, ${entry.environment}, is in the name ${detected.guess ?? detected.name}` })));
    }
    if (linked.length > 0) detected.status = { status: "linked", units: linked.map(ref) };
    else if (builtFor.length > 0) detected.status = { status: "built_for", units: builtFor.map(ref) };
    else if (saved.notMine.includes(detected.key)) detected.status = { status: "not_mine" };
    else if (maybe.length > 0) detected.status = { status: "maybe", units: maybe.map((entry) => ({ ...ref(entry), basis: entry.basis })) };
    else detected.status = { status: "not_linked" };
    for (const entry of [...linked, ...builtFor]) touch(entry);
    // A unit the person said is not theirs explains no saved unit (Codex, K14 round 2).
    if (detected.status.status !== "not_mine") for (const entry of maybe) touch(entry);
  }
  return {
    compared: true,
    problem: null,
    // With the repository read in part, a file not found may be in the part not read (Codex, K14b round 3).
    gone: savedUnits.filter(({ unit }) => unit.detected && !keys.has(unit.detected)).map((entry) => ({ ...ref(entry), detected: entry.unit.detected, readInPart })),
    unexplained: savedUnits.filter(({ appInstance, unit }) => unit.kind !== "host" && !(unit.kind === "application" && isObject(unit.where) && (unit.where.source === true || isObject(unit.where.release))) && !unit.detected && !touched.has(`${appInstance}\n${unit.name}`)).map(ref),
  };
}

/**
 * The tool-state files and the git remotes (TA1 §3.3, rule 9): `.vercel/project.json`
 * and `.netlify/state.json` in any folder the walk reached, `.git/config` at
 * the root only, each read through real folders inside the repository.
 */
function readToolState(root, state, notRead) {
  const out = { linked: [], remotes: [], ignoredRemotes: 0 };
  for (const entry of state) {
    const where = entry.folder === "." ? entry.name : `${entry.folder}/${entry.name}`;
    if (entry.name === ".git") {
      if (entry.kind !== "folder") {
        notRead.push({ file: ".git", problem: entry.kind === "link" ? "a link: the git remotes were not read" : "a file, as in a git worktree or a submodule: the git remotes were not read" });
        continue;
      }
      const read = readInside(root, ".git/config");
      if (read?.problem) notRead.push({ file: ".git/config", problem: read.problem });
      else if (read) {
        const { remotes, ignored } = readGitRemotes(read.text);
        out.remotes = remotes;
        out.ignoredRemotes = ignored;
      }
      continue;
    }
    const { file, platform } = TOOL_STATE[entry.name];
    if (entry.kind !== "folder") {
      notRead.push({ file: where, problem: "a link or not a folder: not read" });
      continue;
    }
    const read = readInside(root, `${where}/${file}`);
    if (!read) continue;
    const parsed = read.problem ? read : entry.name === ".vercel" ? readVercelProject(read.text) : readNetlifyState(read.text);
    if (parsed.problem) notRead.push({ file: `${where}/${file}`, problem: parsed.problem });
    else out.linked.push({ path: `${where}/${file}`, folder: entry.folder, platform, ids: parsed });
  }
  return out;
}

/** Render's runtimes, one for each service of the blueprint: `docker` and `image` run an image, the others build from source. */
function renderRuntimes(text) {
  const indent = text.match(/^( *)-\s+\S/m)?.[1];
  if (indent === undefined) return [];
  return text.split(new RegExp(`^${indent}-\\s+`, "m")).slice(1).map((block) => block.match(/^\s*(?:runtime|env):\s*["']?([a-z]+)/m)?.[1]).filter(Boolean);
}

/**
 * Whether a platform file runs the person's image or builds from source
 * (TA1 rule 8; review checklist, finding 9): `container`, `source`, `both`
 * (a Render blueprint with each), or null when the file cannot say.
 */
function platformMode(platform, text, dockerfileBeside, herokuBeside) {
  if (platform === PLATFORM_FILES.Procfile) return herokuBeside ? "container" : "source";
  if (platform === "Vercel" || platform === "Netlify") return "source";
  if (text === null) return null;
  if (platform === "Fly.io") return /^\s*(?:builder|buildpacks)\s*=/m.test(text) && !/^\s*(?:image|dockerfile)\s*=/m.test(text) ? "source" : "container";
  if (platform === "Render") {
    const runtimes = renderRuntimes(text);
    const image = runtimes.some((runtime) => runtime === "docker" || runtime === "image");
    const source = runtimes.some((runtime) => runtime !== "docker" && runtime !== "image");
    return image && source ? "both" : image ? "container" : source ? "source" : null;
  }
  if (platform === "Railway") {
    const builder = text.match(/builder["']?\s*[:=]\s*["']?([A-Za-z_]+)/)?.[1];
    if (builder) return builder.toUpperCase() === "DOCKERFILE" ? "container" : "source";
    if (/dockerfilePath["']?\s*[:=]/.test(text)) return "container";
    // No builder named: Railway builds a Dockerfile it finds, else from source.
    return dockerfileBeside ? "container" : "source";
  }
  return null;
}

/** A platform's short name in a proposed target name. */
const PLATFORM_WORD = { Vercel: "vercel", Netlify: "netlify", Railway: "railway", "Fly.io": "fly", Render: "render", [PLATFORM_FILES.Procfile]: "app", Heroku: "heroku", "Cloudflare Workers": "cloudflare", "Amazon ECS": "ecs" };
const TYPE_RANK = { host: 0, managed_container: 1, platform_application: 2 };
/** Whether a lockfile the application route reads is in a folder or any folder above it (review checklist, finding 5). */
const readableLockfile = (lockfiles, folder) => {
  const paths = new Set(lockfiles.filter((lock) => lock.read).map((lock) => lock.path));
  return lockfileCandidates(folder).map(({ lockfile }) => lockfile).find((candidate) => paths.has(candidate)) ?? null;
};
const inFolder = (file, folder) => (folder === "." ? path.posix.dirname(file) === "." : path.posix.dirname(file) === folder);

/**
 * The deployment targets the files show (target design §1, §4; TA1 §3.2):
 * one place you deploy to, with everything that runs there. Each clue ends in
 * one of four places (clues §7.2, TA1 rule 12): under a target `proposed`,
 * `not_collectable` ("found, not collectable yet"), `not_a_deployment`, or
 * `unexplained`. A clue proposes; the probe confirms; the person decides
 * (rule 4). The units are the detected units' keys, unchanged: a clue adds to
 * a target and never makes a unit (rule 2).
 */
function targetsOf(root, ctx) {
  const { compose, units, alternatives, platforms, lockfiles, deployScripts, proxies, wranglers, taskDefinitions, herokuFiles, tools, saved } = ctx;
  const repository = path.basename(root);
  const targets = [];
  const unexplained = [];
  const notDeployment = [];
  const accounted = new Set();
  const add = (fields) => {
    const target = { id: `target-${targets.length + 1}`, type: null, folder: null, platform: null, environment: null, units: [], clues: [], ask: [], route: null, route_built: false, missing: null, purpose: null, suggestion: null, what: null, ...fields };
    targets.push(target);
    for (const clue of target.clues) accounted.add(clue.file);
    return target;
  };
  const clue = (target, file, strength, fills) => {
    target.clues.push({ file, strength, fills });
    accounted.add(file);
  };

  // A Host: each Compose file with services. Its services are candidates; the host says which run (rule 5).
  for (const file of compose.filter((each) => each.services.length > 0)) {
    const members = units.filter((unit) => unit.kind === "container" && unit.from === file.path);
    const group = alternatives.find((each) => each.files.includes(file.path));
    add({
      type: "host", folder: path.posix.dirname(file.path), environment: fileEnvironment(file.path, units), units: members.map((unit) => unit.key), purpose: members[0]?.purpose ?? purposeOf(file.path, file.services),
      clues: [{ file: file.path, strength: "strong", fills: `the declared services, as candidates: ${file.services.map((service) => service.name).join(", ")}; the host says which run` }],
      ask: ["which host runs it: an ssh alias, user@host, or this machine", ...(group ? [`which of the alternative files runs there (${group.files.filter((other) => other !== file.path).join(", ")} too)`] : [])],
      route: "D for the host, B for its containers", route_built: true, what: null,
    });
  }

  // A platform file: a platform application, or a managed container when it runs an image (rule 8).
  const byPlatform = new Map();
  for (const platform of platforms) {
    const folder = path.posix.dirname(platform.path);
    const unit = units.find((each) => each.kind === "application" && each.from === platform.path);
    const purpose = purposeOf(platform.path, []);
    const modes = platform.mode === "both" ? ["source", "container"] : [platform.mode];
    for (const mode of modes) {
      if (mode === "container") {
        add({ type: "managed_container", platform: platform.platform, folder, environment: environmentOf(platform.path), units: platform.mode === "both" || !unit ? [] : [unit.key], purpose,
          clues: [{ file: platform.path, strength: "strong", fills: `${platform.platform}, running your image` }], ask: [], route: null, route_built: false, what: PLATFORM_WORD[platform.platform] });
        continue;
      }
      const target = add({ type: "platform_application", platform: platform.platform, folder, environment: environmentOf(platform.path), units: unit ? [unit.key] : [], purpose,
        clues: [{ file: platform.path, strength: platform.path.endsWith("Procfile") ? "medium" : "strong", fills: `${platform.platform}; the folder ${folder}` }],
        ask: ["the commit it serves now, from the platform's dashboard"], route: "A", route_built: true, missing: mode === null ? "whether it builds from source or runs an image cannot be read from the file" : null, what: PLATFORM_WORD[platform.platform] });
      byPlatform.set(`${platform.platform}\n${folder}`, target);
    }
  }
  // `.vercel/project.json`, `.netlify/state.json`: the linked project of that folder.
  for (const linked of tools.linked) {
    const ids = Object.entries(linked.ids).map(([key, value]) => `${key} ${value}`).join(", ");
    const target = byPlatform.get(`${linked.platform}\n${linked.folder}`) ?? add({ type: "platform_application", platform: linked.platform, folder: linked.folder, environment: null, ask: ["the commit it serves now, from the platform's dashboard"], route: "A", route_built: true, what: PLATFORM_WORD[linked.platform] });
    byPlatform.set(`${linked.platform}\n${linked.folder}`, target);
    clue(target, linked.path, "strong", `${linked.platform}, the linked project (${ids})`);
  }
  for (const wrangler of wranglers) {
    const folder = path.posix.dirname(wrangler.path);
    add({ type: "platform_application", platform: "Cloudflare Workers", folder, environment: environmentOf(wrangler.path), purpose: purposeOf(wrangler.path, []),
      clues: [{ file: wrangler.path, strength: "strong", fills: `Cloudflare Workers or Pages; the project ${wrangler.name}` }], ask: ["the commit it serves now, from the platform's dashboard"], route: "A", route_built: true, what: PLATFORM_WORD["Cloudflare Workers"] });
  }
  for (const file of herokuFiles) {
    if (platforms.some((platform) => platform.path === path.posix.join(path.posix.dirname(file), "Procfile"))) {
      clue(targets.find((target) => target.clues.some((each) => each.file === path.posix.join(path.posix.dirname(file), "Procfile"))), file, "strong", "Heroku, building and running your image");
      continue;
    }
    add({ type: "managed_container", platform: "Heroku", folder: path.posix.dirname(file), environment: environmentOf(file), purpose: purposeOf(file, []), clues: [{ file, strength: "strong", fills: "Heroku, building and running your image" }], route: null, route_built: false, what: PLATFORM_WORD.Heroku });
  }
  // An ECS task definition file: the containers, never the service, schedule or stack that runs them (rule 7).
  for (const definition of taskDefinitions) {
    add({ type: "managed_container", platform: "Amazon ECS", folder: path.posix.dirname(definition.path), environment: environmentOf(definition.path), purpose: purposeOf(definition.path, []),
      clues: [{ file: definition.path, strength: "strong", fills: `Amazon ECS; the task family ${definition.family ?? "not named"}; its containers ${definition.containers.map((each) => each.name).join(", ")}` }],
      ask: ["the AWS CLI profile and region", "the ECS service (with its cluster), the schedule or the stack that runs this task: the file does not name it"],
      route: "J", route_built: true, what: definition.family ?? "ecs", containers: definition.containers.map((each) => each.name) });
  }
  // Git remotes: a Dokku host, a Heroku application; any other remote is where the source is kept.
  for (const remote of tools.remotes) {
    const said = `remote ${remote.name}, ${remote.transport} ${privateKinds(remote.host).length > 0 ? `the host at .git/config line ${remote.line}` : remote.host}${remote.path ? `/${remote.path}` : ""}`;
    if (remote.kind === "dokku" || remote.name === "dokku") {
      // Offered as `ssh_host` only when the saved answers would take it: a name with a dot, never a flagged address (review checklist, finding 8).
      const host = privateKinds(remote.host).length > 0 || !remote.host.includes(".") ? null : remote.host;
      add({ type: "host", platform: "Dokku", folder: ".", clues: [{ file: ".git/config", strength: "strong", fills: `a Dokku host: ${said}` }], ask: ["which host runs it: an ssh alias, user@host, or this machine", ...(host ? [`propose ${host}, found in .git/config: save it as ssh_host only on the person's yes`] : [])],
        route: "D for the host, B for its containers", route_built: true, suggestion: host ? { ssh_host: host } : null, what: remote.path ? path.posix.basename(remote.path) : "dokku" });
    } else if (remote.name === "heroku" || remote.host === "git.heroku.com") {
      const target = byPlatform.get(`${PLATFORM_FILES.Procfile}\n.`) ?? add({ type: "platform_application", platform: "Heroku", folder: ".", ask: ["the commit it serves now, from the platform's dashboard"], route: "A", route_built: true, what: PLATFORM_WORD.Heroku });
      clue(target, ".git/config", "strong", `Heroku: ${said}`);
    } else notDeployment.push({ file: ".git/config", what: said, why: "where the source is kept, not where it runs" });
  }

  // The application of lockfiles alone joins the one platform a tool's file names; else where it runs is asked.
  const lockfileApp = units.find((unit) => unit.kind === "application" && unit.from === "the lockfiles");
  if (lockfileApp) {
    const platformTargets = targets.filter((target) => target.type === "platform_application" && target.units.length === 0);
    if (platformTargets.length === 1) platformTargets[0].units.push(lockfileApp.key);
    else unexplained.push({ file: "the lockfiles", units: [lockfileApp.key], question: "an application found by its lockfiles alone: where does it run, on a platform (which) or from source on a host?" });
  }
  // A platform application gives a first result only with a lockfile the route reads (rule 11).
  for (const target of targets.filter((each) => each.type === "platform_application" && !each.missing)) {
    const lockfile = readableLockfile(lockfiles, target.folder ?? ".");
    if (lockfile) target.lockfile = lockfile;
    else target.missing = "no pnpm-lock.yaml or package-lock.json in its folder or above: the route reads only those";
  }
  // Route A collects an application unit: a platform target with none detected cannot give a first result either (rule 11; Codex, TA1 round 1).
  // A clue never makes the unit (rule 2). A host target's unit is the host the person names; a Managed container's come from the deployed task.
  for (const target of targets.filter((each) => each.type === "platform_application" && !each.missing && each.units.length === 0)) {
    target.missing = "no application was detected for it to collect: ask which application it serves, and its folder, before it can be collected";
  }
  // An image built here that no file deploys: built here, deployed where? (clues §7.2)
  for (const unit of units.filter((each) => each.kind === "image")) {
    for (const file of unit.evidence) accounted.add(file);
    unexplained.push({ file: unit.from, units: [unit.key], question: "built here, deployed where: on a host you reach, on Amazon ECS, or on another container service?" });
  }
  // Deploy scripts and reverse-proxy files: a target's when beside its file, else asked once.
  for (const file of [...deployScripts, ...proxies.map((proxy) => proxy.path)]) {
    if (accounted.has(file)) continue;
    const target = targets.find((each) => each.folder !== null && inFolder(file, each.folder));
    if (target) clue(target, file, deployScripts.includes(file) ? "medium" : "weak", deployScripts.includes(file) ? "a deploy script beside it (its name only was read)" : "a reverse-proxy file beside it: evidence for exposure");
  }
  const scripts = deployScripts.filter((file) => !accounted.has(file));
  if (scripts.length > 0) unexplained.push({ file: scripts.join(", "), units: [], question: "deploy scripts nothing here accounts for (their names only were read): ask once what they deploy, and where" });
  const proxyFiles = proxies.map((proxy) => proxy.path).filter((file) => !accounted.has(file));
  if (proxyFiles.length > 0) unexplained.push({ file: proxyFiles.join(", "), units: [], question: "reverse-proxy files beside no deployment target: ask once which one they are in front of" });

  // Each target's place, the saved one it matches, and a name to propose.
  const savedNames = saved.map((instance) => instance?.name).filter((name) => typeof name === "string");
  const taken = [...savedNames];
  for (const target of targets) {
    target.place = target.purpose ? "not_a_deployment" : !target.route_built ? "not_collectable" : target.missing ? "not_collectable" : "proposed";
    if (target.place === "not_a_deployment") target.why = `it ${PURPOSE_WORDS[target.purpose.purpose]} (${target.purpose.basis})`;
    else if (!target.route_built) target.why = `no route reads ${target.platform ?? "this kind of deployment target"} yet`;
    else if (target.missing) target.why = target.missing;
    target.matches = matchesOf(target, units, saved);
    target.name = proposeName({ repository, environment: target.environment, what: target.what ?? (target.type === "host" ? "host" : null), taken });
    taken.push(target.name);
  }
  mergeHosts(targets, saved);
  return { targets: targets.map(({ what: _what, missing: _missing, purpose: _purpose, ...rest }) => rest), unexplained: unexplained.map((entry) => ({ ...entry, matches: [...new Set(entry.units.flatMap((key) => savedOf(units.find((unit) => unit.key === key))))] })), notDeployment };
}

/** The saved targets a detected unit is in, by its link or its Dockerfile. */
const savedOf = (unit) => (unit && (unit.status?.status === "linked" || unit.status?.status === "built_for") ? unit.status.units.map((entry) => entry.appInstance) : []);

/** The saved targets a proposed one may be: by a unit linked there; for a clue alone, by its platform and folder, or its host. */
function matchesOf(target, units, saved) {
  const linked = target.units.flatMap((key) => savedOf(units.find((unit) => unit.key === key)));
  if (linked.length > 0) return [...new Set(linked)];
  return saved.filter((instance) => Array.isArray(instance?.units) && instance.units.some((unit) => {
    if (target.type === "platform_application") return unit.kind === "application" && typeof unit.where?.platform === "string" && unit.where.platform.toLowerCase().includes(String(PLATFORM_WORD[target.platform] ?? target.platform).toLowerCase()) && (unit.folder ?? ".") === target.folder;
    if (target.suggestion?.ssh_host) return unit.kind === "host" && String(unit.where?.ssh_host ?? "").split("@").pop().toLowerCase() === target.suggestion.ssh_host;
    return false;
  })).map((instance) => instance.name);
}

/** Two Compose files whose units the person saved on one host are one target (TA1 §3.2): the later joins the first. */
function mergeHosts(targets, saved) {
  const hostOf = (name) => {
    const instance = saved.find((entry) => entry?.name === name);
    const target = instance ? targetOf(instance) : null;
    return target?.type === "host" && target.known ? target.key : null;
  };
  const seen = new Map();
  for (const target of [...targets]) {
    if (target.type !== "host" || target.matches.length !== 1) continue;
    const key = hostOf(target.matches[0]);
    if (!key) continue;
    const first = seen.get(key);
    if (!first) {
      seen.set(key, target);
      continue;
    }
    first.units.push(...target.units);
    first.clues.push(...target.clues);
    targets.splice(targets.indexOf(target), 1);
  }
}

/**
 * The fast path (clues §7.1, TA1 rule 11): only a target that can give a
 * first result, from a strong clue with a built route and what it needs
 * found; production first, then no environment named, then the rest; then a
 * host, a managed container, a platform application. A tie is asked once;
 * none is "what do you want to add first".
 */
function fastPathOf(targets) {
  const pool = targets.filter((target) => target.place === "proposed" && target.clues.some((each) => each.strength === "strong"));
  if (pool.length === 0) return { pick: null, tied: [], ask: "nothing found here can give a first result alone: ask what to add first, a server, an app on a platform, or a container service" };
  const rank = (target) => [ENVIRONMENT_RANK[target.environment] ?? 2, TYPE_RANK[target.type]];
  const best = pool.map(rank).sort((a, b) => a[0] - b[0] || a[1] - b[1])[0];
  const top = pool.filter((target) => rank(target)[0] === best[0] && rank(target)[1] === best[1]);
  return top.length === 1 ? { pick: top[0].id, tied: [], ask: null } : { pick: null, tied: top.map((target) => target.id), ask: "these are alike: ask once which comes first" };
}

/** A Compose file's environment: by its path, else by its services' names, production when any says so. */
function fileEnvironment(file, units) {
  const named = [...new Set(units.filter((unit) => unit.from === file).map((unit) => environmentOf(unit.kind === "image" ? unit.from : unit.service ?? "")).filter(Boolean))];
  return environmentOf(file) ?? (named.includes("production") ? "production" : named.length === 1 ? named[0] : null);
}

/** Every string the output holds, with a value the privacy check flags replaced by its kinds. */

function printText(root, out) {
  const lines = [`Repository: ${plain(redacted(root))}`];
  if (out.partial) lines.push(`Read in part: ${plain(out.partial)}.`);
  const list = (title, items, show) => {
    if (items.length === 0) return;
    lines.push("", `${title}:`, ...items.map((item) => `  - ${plain(show(item))}`));
  };
  list("Lockfiles", out.lockfiles, (lock) => `${lock.path} (${lock.tool}; ${lock.compared ? "compared today" : "not compared today"}${lock.read ? "" : "; this skill reads it only inside an image, through Syft"}${lock.exactVersions ? "" : "; may hold ranges, not the versions that run"})`);
  list("Dockerfiles", out.dockerfiles, (file) => (file.partial ? `${file.path}: ${file.partial}`
    : `${file.path}: ${file.stages} stage(s), built on ${file.base ?? "nothing named"}${file.fromBuild.length > 0 ? ` (set at build time: ${file.fromBuild.join(", ")})` : ""}`));
  list("Platform files", out.platforms, (file) => `${file.path}: ${file.platform}`);
  list("Reverse-proxy files", out.proxies, (file) => `${file.path}: ${file.kind}`);
  list("Deploy scripts", out.deployScripts, (file) => file);
  list(`Copied from the skill's old name, ${OLD_NAME} (replace each with the new copy in assets/; this script changed nothing)`, out.oldCopies, (file) => file);
  if (out.stacks.length === 0) lines.push("", "No stack proposed: no Compose file with services and no platform file.");
  for (const stack of out.stacks) {
    const doubt = stack.purpose ? ` (${PURPOSE_WORDS[stack.purpose.purpose]}: ${plain(stack.purpose.basis)}; listed last, and the person can still pick it)` : "";
    lines.push("", `Proposed stack, from ${plain(stack.from)}${stack.partial ? ` (read in part: ${plain(stack.partial)})` : ""}${doubt}:`);
    for (const part of stack.parts) {
      if (part.kind === "host") lines.push(`  - ${plain(part.name)} (host): ${plain(part.proposal)}`);
      else if (part.kind === "application") {
        const where = part.platform.startsWith("not named") ? "application; the files name no platform: ask where it runs" : `application on ${part.platform}`;
        lines.push(`  - ${plain(part.name)} (${plain(where)}), folder ${part.folder === null ? "not known: ask which folder it is built from" : plain(part.folder)}: lockfiles ${part.lockfiles.length > 0 ? part.lockfiles.map(plain).join(", ") : "none beside it"}`);
        for (const doubt of part.doubts ?? []) lines.push(`    Doubt: ${plain(doubt)}.`);
      } else {
        const ports = part.ports.map((port) => `${port.published ?? "?"}→${port.target ?? "?"} on ${port.bound}`).join(", ");
        lines.push(`  - ${plain(part.name)} (container): image ${plain(part.image ?? "none")}; you build it? ${part.imageSource} (${plain(part.imageSourceBasis)}); ${plain(part.portsBasis)}${ports ? `: ${plain(ports)}` : ""}`);
      }
    }
    if (stack.managedServices.length > 0) {
      lines.push("  Services the variables name (by kind, from variable names only). A managed one is out of scope:");
      for (const service of stack.managedServices) {
        const where = service.inFile
          ? `${service.inFile.map(plain).join(", ")} in this file may be ${service.inFile.length === 1 ? "it" : "them"}`
          : "managed, out of scope";
        lines.push(`    - ${plain(service.kind)}: ${where} (${service.from.map(plain).join(", ")})`);
      }
    }
    if (stack.envFiles > 0) lines.push(`  ${stack.envFiles} env_file entr${stack.envFiles === 1 ? "y" : "ies"} not read: the variables they set, and the services those name, are not listed.`);
  }
  printUnits(lines, out);
  lines.push("", "These are proposals. Ask the person to confirm each part.");
  console.log(lines.join("\n"));
}

/** What each route letter needs, said once for the letter: a host's three rows are one choice. */
function routeLine(routes, basis) {
  const byLetter = new Map();
  for (const row of routes) byLetter.set(row.route, [...(byLetter.get(row.route) ?? []), row]);
  const said = [...byLetter].map(([letter, rows]) => `${letter} (needs ${rows.map((row) => row.needs).join("; or ")})`).join(", ");
  return basis ? `Route: ${plain(basis)}${said ? `. ${plain(said)}` : ""}.` : `Route: ${plain(said)}.`;
}

const HOST_ROUTES = ROUTES.filter((row) => row.kind === "host").map((row) => ({ route: row.route, needs: row.needs }));
const refText = (entry) => `unit ${plain(entry.unit)} of deployment target ${plain(entry.appInstance)}`;

/** The four places every clue ends in (clues §7.2, TA1 rule 12), and the fast path's pick. */
function printTargets(lines, out) {
  const byPlace = (place) => out.targets.filter((target) => target.place === place);
  const unitName = (key) => out.detectedUnits.find((unit) => unit.key === key)?.name ?? key;
  const show = (target) => {
    const environment = target.environment ? `, ${target.environment}` : "";
    lines.push(`  - [${target.id}] ${TARGET_TYPES[target.type]}${target.platform ? ` (${plain(target.platform)})` : ""}${environment}: proposed name ${plain(target.name)}${target.matches.length > 0 ? `; may be the saved deployment target ${target.matches.map(plain).join(", or ")}` : ""}`);
    for (const each of target.clues) lines.push(`      clue: ${plain(each.file)} (${each.strength}): ${plain(each.fills)}`);
    if (target.units.length > 0) lines.push(`      units${target.type === "host" ? " (candidates: the host says which run)" : ""}: ${target.units.map((key) => plain(unitName(key))).join(", ")}`);
    if (target.why) lines.push(`      why: ${plain(target.why)}`);
    if (target.place !== "not_a_deployment") for (const question of target.ask) lines.push(`      still to ask: ${plain(question)}`);
  };
  if (out.targets.length > 0 || out.unexplained.length > 0) lines.push("", "Deployment targets (a deployment target is one place you deploy to, with everything that runs there; each is one asset in AppSec Watch):");
  for (const [place, title] of [["proposed", "Proposed"], ["not_collectable", "Found, not collectable yet"], ["not_a_deployment", "Not a deployment (the person can still pick one)"]]) {
    const listed = byPlace(place);
    if (listed.length === 0) continue;
    lines.push(` ${title}:`);
    listed.forEach(show);
  }
  if (out.notDeployment.length > 0) for (const entry of out.notDeployment) lines.push(`  - ${plain(entry.file)}: ${plain(entry.what)}: ${plain(entry.why)}`);
  if (out.unexplained.length > 0) {
    lines.push(" Unexplained (ask each once):");
    for (const entry of out.unexplained) lines.push(`  - ${plain(entry.file)}${entry.units.length > 0 ? ` (${entry.units.map((key) => plain(unitName(key))).join(", ")})` : ""}: ${entry.matches.length > 0 ? `in the saved deployment target ${entry.matches.map(plain).join(", and in ")}` : plain(entry.question)}`);
  }
  for (const entry of out.notRead) lines.push(` Not read: ${plain(entry.file)}: ${plain(entry.problem)}.`);
  const pick = out.targets.find((target) => target.id === out.fastPath.pick);
  if (pick) lines.push("", `Fast path: start with [${pick.id}], ${TARGET_TYPES[pick.type]}${pick.environment ? `, ${pick.environment}` : ""}, from ${pick.clues.filter((each) => each.strength === "strong").map((each) => plain(each.file)).join(", ")}. Ask: ${pick.ask.map(plain).join("; ") || "nothing more"}. Offer the other deployment targets in one line, after the first result.`);
  else if (out.fastPath.tied.length > 0) lines.push("", `Fast path: no single deployment target. Ask once which comes first: ${out.fastPath.tied.map((id) => `[${id}]`).join(", ")}.`);
  else lines.push("", `Fast path: ${plain(out.fastPath.ask)}.`);
}

function printUnits(lines, out) {
  printTargets(lines, out);
  for (const group of out.alternatives) {
    lines.push("", `These ${group.files.length} files look like alternative ways to run one stack: ask once which of them the person runs, one or more, before their units: files of two separate apps can share service names too. Each unit below is still offered.`);
    lines.push(`  All of them run: ${group.shared.length > 0 ? group.shared.map(plain).join(", ") : "no service in common"}.`);
    for (const { file, also, only } of group.adds) {
      const more = also.length > 0 ? `: also ${also.map(plain).join(", ")}` : ": nothing more";
      lines.push(`  - ${plain(file)}${more}${only.length > 0 ? `; only this file: ${only.map(plain).join(", ")}` : ""}`);
    }
  }
  // The saved units are said even when the files show no unit any more (Codex, K14b round 1).
  if (out.detectedUnits.length > 0) lines.push("", "Deployable units found (proposals: a unit belongs to the deployment target it runs on, and only the person names a host, an EC2 instance or a VM):");
  const groups = [...new Set(out.detectedUnits.map((unit) => unit.group))];
  for (const group of groups) {
    const members = out.detectedUnits.filter((unit) => unit.group === group);
    if (group === null) lines.push("  Images built here that no file deploys, and units no file places:");
    else if (members[0].kind === "container") {
      const alternative = out.alternatives.find((each) => each.files.includes(group));
      const doubt = members[0].purpose ? ` It ${PURPOSE_WORDS[members[0].purpose.purpose]} (${plain(members[0].purpose.basis)}): offer its units last, after the others, with this reason; the person can still pick them.`
        : alternative ? ` One of the ${alternative.files.length} alternatives above.` : "";
      lines.push(`  From ${plain(group)}: containers this file runs together, often on one host.${doubt} Which host or hosts is not in the files: ask. The host's ${routeLine(HOST_ROUTES, null).replace(/^Route/, "route")}`);
    }
    else lines.push(`  From ${plain(group)}:`);
    for (const unit of members) {
      const scripts = unit.evidence.filter((file) => file !== unit.from);
      const from = unit.kind === "image" ? `, from ${plain(unit.from)}${scripts.length > 0 ? `; deploy script${scripts.length === 1 ? "" : "s"} in its folder, not read: ${scripts.map(plain).join(", ")}` : ""}` : "";
      lines.push(`    - ${plain(unit.name)} (${KIND_WORDS[unit.kind]}; ${unit.confidence})${from}`);
      for (const doubt of unit.doubts ?? []) lines.push(`        Doubt: ${plain(doubt)}. Ask before it is saved as the application.`);
      if (unit.readInPart?.length > 0) lines.push(`        ${unit.readInPart.map(plain).join(", ")} ${unit.readInPart.length === 1 ? "was" : "were"} read in part, and may build it: ask.`);
      if (unit.claimedBeside?.length > 0) lines.push(`        Beside it, ${unit.claimedBeside.map(plain).join(", ")} is built by a Compose service or a platform; this one is built by none.`);
      lines.push(`        ${routeLine(unit.routes, unit.routeBasis)}`);
      const status = unit.status;
      if (status?.status === "linked") lines.push(`        In ${status.units.map(refText).join("; and in ")}.`);
      else if (status?.status === "built_for") lines.push(`        Built for ${status.units.map(refText).join("; and for ")} (its saved Dockerfile).`);
      else if (status?.status === "not_mine") lines.push("        The person said it is not theirs: do not offer it.");
      else if (status?.status === "maybe") lines.push(`        May be ${status.units.map((entry) => `${refText(entry)} (${plain(entry.basis)})`).join(", or ")}. Ask; never offer it as new.`);
      else if (status?.status === "not_linked") lines.push("        In no saved deployment target yet: ask once (add it to the deployment target it runs on, make a new one, not now, or not mine).");
      lines.push(`        Key: ${plain(unit.key)}`);
    }
  }
  const saved = out.savedUnits;
  if (saved.problem) lines.push("", `Units not set beside the saved deployment targets: ${plain(saved.problem)}.`);
  for (const entry of saved.gone) {
    const said = entry.readInPart ? "its file was not found, but the repository was read in part: it may be in the part not read" : "its file is gone";
    lines.push("", `${refText(entry).replace(/^unit/, "Unit")}: ${said} (it was found as ${plain(entry.detected)}). Ask whether it still runs; nothing was removed.`);
  }
  for (const entry of saved.unexplained) lines.push("", `${refText(entry).replace(/^unit/, "Unit")}: no file seems to describe it, and it is linked to none. Ask whether it is one of the units above; nothing was removed.`);
}

function main(argv) {
  const json = argv.includes("--json");
  const rest = argv.filter((arg) => arg !== "--json");
  const argument = onlyArgument(rest, USAGE);
  const root = path.resolve(argument);
  try {
    if (!lstatSync(root).isDirectory()) fail(`${plain(redacted(argument))} is not a folder.`);
  } catch {
    // The path the person gave passes the privacy check, on a failure too (Codex, K14 round 2).
    fail(`Cannot read ${plain(redacted(argument))}.`);
  }
  const out = redacted(detect(root));
  // The repository's own path passes the privacy check too (Codex, K14 round 1).
  if (json) console.log(JSON.stringify({ repository: redacted(root), ...out }, null, 2));
  else printText(root, out);
  // A clue the new readers found counts too: never "nothing found" when only they found something (TA1 rule 12).
  const found = out.lockfiles.length + out.dockerfiles.length + out.compose.length + out.platforms.length + out.targets.length + out.unexplained.length;
  process.exitCode = found > 0 ? 0 : 1;
}

main(process.argv.slice(2));
