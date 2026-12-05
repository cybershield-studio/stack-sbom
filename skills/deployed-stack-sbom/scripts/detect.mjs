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
 * saved-answers file it reads is `.deployed-stack-sbom/stack.json`.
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
import { UNIT_KIND_OF, fileProblems, isObject, savedProblems } from "./stack.mjs";
import { coverageFor } from "./reader.mjs";
import { readDockerfile } from "./dockerfile.mjs";
import { LOCKFILE_NAMES } from "./lockfile.mjs";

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



/** Every file of the repository worth reading, as paths relative to it. Symbolic links are not followed. */
function walk(root) {
  const files = [];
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
        return { files, partial };
      }
      const relative = folder ? `${folder}/${name}` : name;
      let stat;
      try {
        stat = lstatSync(path.join(root, relative));
      } catch {
        continue;
      }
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
  return { files, partial };
}

function readText(root, file) {
  if (file.size > MAX_FILE_BYTES) return null;
  try {
    return readFileSync(path.join(root, file.path), "utf8");
  } catch {
    return null;
  }
}

/** The text before an unquoted `#` that starts a comment. */
function stripComment(line) {
  let quote = null;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (quote) {
      if (char === quote) quote = null;
    } else if (char === '"' || char === "'") quote = char;
    else if (char === "#" && (index === 0 || /\s/.test(line[index - 1]))) return line.slice(0, index);
  }
  return line;
}

const unquote = (value) => value.trim().replace(/^(['"])(.*)\1$/, "$2");

/** `[a, "b"]` → ["a", "b"]: a YAML flow list of plain values. */
function flowList(value) {
  const inner = value.trim().replace(/^[[{]/, "").replace(/[\]}]$/, "");
  // Split at each comma outside quotes: `{ FOO: "a,b" }` is one entry.
  const items = [];
  let quote = null;
  let start = 0;
  for (let at = 0; at < inner.length; at += 1) {
    const char = inner[at];
    if (quote) {
      if (char === "\\" && quote === '"') at += 1;
      else if (char === quote) quote = null;
    } else if (char === '"' || char === "'") quote = char;
    else if (char === ",") {
      items.push(inner.slice(start, at));
      start = at + 1;
    }
  }
  items.push(inner.slice(start));
  return items.map(unquote).filter((item) => item !== "");
}

/**
 * The parts of a Compose file this script needs: each service's image, build,
 * ports and environment names. A small reader of block YAML, not a YAML
 * parser (the skill has no dependency): it reads the usual layout, and a file
 * that uses anchors, merge keys or `extends` is marked as read in part.
 */
function readCompose(text) {
  const lines = text.split(/\r?\n/).map((raw) => stripComment(raw).replace(/\s+$/, ""));
  // `services: { api: { build: . } }`, the flow form, is not read: said, so its builds are not taken as none (Codex, K14 round 4).
  const partial = /(?:^|\s)(?:&|\*)[\w-]+|<<:|^\s*extends:/m.test(lines.join("\n")) ? "uses YAML anchors, merge keys or extends"
    : lines.some((line) => /^services:\s*\S/.test(line)) ? "lists its services in flow form, which this reader does not read" : null;
  let flowService = false;
  const services = [];
  let inServices = false;
  let serviceIndent = null;
  let service = null;
  let section = null;
  let sectionIndent = null;
  let item = null;
  const indentOf = (line) => line.length - line.trimStart().length;
  for (const line of lines) {
    if (line.trim() === "") continue;
    const indent = indentOf(line);
    const content = line.trim();
    if (indent === 0) {
      inServices = /^services:\s*$/.test(content);
      serviceIndent = null;
      service = null;
      section = null;
      continue;
    }
    if (!inServices) continue;
    serviceIndent ??= indent;
    if (indent === serviceIndent) {
      // `"web":` is a service too (Codex, K14b round 3).
      const name = content.match(/^(["']?)([\w.-]+)\1:\s*$/)?.[2];
      // `api: { build: ./api }`, one service in flow form: not read, so said (Codex, K14 round 6).
      if (!name && /^(["']?)[\w.-]+\1:\s*\{/.test(content)) flowService = true;
      service = name ? { name, image: null, build: null, ports: [], environment: [], envFiles: 0 } : null;
      if (service) services.push(service);
      section = null;
      continue;
    }
    if (!service) continue;
    const key = content.match(/^([\w-]+):\s*(.*)$/);
    if (section && indent > sectionIndent) {
      readSectionLine(service, section, content, indent, () => item, (next) => (item = next));
      continue;
    }
    if (!key) continue;
    section = null;
    item = null;
    const [, name, value] = key;
    if (name === "image") service.image = unquote(value) || null;
    else if (name === "env_file") {
      // Counted, never opened: the file holds the values.
      if (value.trim()) service.envFiles += value.trim().startsWith("[") ? flowList(value).length : 1;
      else section = "env_file";
    }
    else if (name === "build") {
      service.build = { context: value.trim() ? unquote(value) : null, dockerfile: null };
      // `build: { context: ./api, dockerfile: Dockerfile.prod }`, the flow form (Codex, K14 round 1).
      if (value.trim().startsWith("{")) {
        service.build.context = null;
        for (const entry of flowList(value)) readSectionLine(service, "build", entry, 0, () => null, () => {});
      }
      if (!value.trim()) section = "build";
    } else if (name === "ports" || name === "environment") {
      if (value.trim().startsWith("[")) {
        for (const entry of flowList(value)) {
          if (name === "ports") service.ports.push(shortPort(entry));
          else service.environment.push(entry.split("=")[0]);
        }
      } else if (value.trim().startsWith("{")) {
        for (const entry of flowList(value)) service.environment.push(entry.split(":")[0].trim());
      } else section = name;
    }
    if (section) sectionIndent = indent;
  }
  for (const entry of services) {
    entry.ports = entry.ports.filter(Boolean);
    entry.environment = [...new Set(entry.environment.filter((name) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(name)))].sort();
  }
  return { services, partial: partial ?? (flowService ? "writes a service in flow form, which this reader does not read" : null) };
}

function readSectionLine(service, section, content, indent, getItem, setItem) {
  if (section === "build") {
    const key = content.match(/^([\w-]+):\s*(.*)$/);
    if (key?.[1] === "context") service.build.context = unquote(key[2]);
    if (key?.[1] === "dockerfile") service.build.dockerfile = unquote(key[2]);
    // An inline Dockerfile is in the Compose file: it claims no file on disk (Codex, K14 round 4).
    if (key?.[1] === "dockerfile_inline") service.build.inline = true;
    return;
  }
  if (section === "env_file") {
    if (/^-\s*\S/.test(content) || /^path:/.test(content)) service.envFiles += /^path:/.test(content) ? 0 : 1;
    return;
  }
  if (section === "environment") {
    const listed = content.match(/^-\s*(.+)$/);
    if (listed) service.environment.push(unquote(listed[1]).split("=")[0]);
    else {
      const key = content.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*:/);
      if (key) service.environment.push(key[1]);
    }
    return;
  }
  // ports: the short syntax (`- "127.0.0.1:8001:8000"`) or the long one (`- target: 80` and its keys).
  const listed = content.match(/^-\s*(.*)$/);
  if (listed) {
    const long = listed[1].match(/^(target|published|host_ip|protocol):\s*(.*)$/);
    if (long) {
      const port = { published: null, target: null, bound: "all addresses" };
      service.ports.push(port);
      setItem({ port, indent });
      setLong(port, long[1], long[2]);
    } else {
      service.ports.push(shortPort(unquote(listed[1])));
      setItem(null);
    }
    return;
  }
  const long = content.match(/^(target|published|host_ip|protocol):\s*(.*)$/);
  const current = getItem();
  if (long && current) setLong(current.port, long[1], long[2]);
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

function servicesFrom(names) {
  const kinds = new Map();
  for (const name of names) {
    for (const { kind, test } of SERVICE_KINDS) {
      if (test.test(name.toUpperCase())) kinds.set(kind, [...(kinds.get(kind) ?? []), name]);
    }
  }
  return [...kinds].map(([kind, from]) => ({ kind, from: [...new Set(from)].sort() }));
}

/** The repository's description, and the proposed parts of each stack. */
function detect(root) {
  const { files, partial } = walk(root);
  const lockfiles = [];
  const dockerfiles = [];
  const compose = [];
  const platforms = [];
  const proxies = [];
  const deployScripts = [];
  const platformBuilds = new Map();
  for (const file of files) {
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
        ? { path: file.path, stages: 0, finalFrom: null, base: null, fromBuild: [], partial: "not read: too large or unreadable" }
        : { path: file.path, ...readDockerfile(text), partial: null });
    } else {
      const proxy = PROXY_FILES.find(({ test }) => test(file.name, file.folder));
      if (proxy) proxies.push({ path: file.path, kind: proxy.kind });
      else if (DEPLOY_SCRIPT.test(file.name) && !TEST_FILE.test(file.name) && (/\.(?:sh|mjs|js|ts|py)$/.test(file.name) || /^\.github\/workflows\//.test(file.path))) deployScripts.push(file.path);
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
    stacks.push({ from: file.path, partial: file.partial, parts, managedServices: servicesFrom(file.services.flatMap((service) => service.environment)), envFiles });
  }
  for (const platform of platforms) {
    const folder = path.posix.dirname(platform.path);
    const near = lockfiles.filter((lock) => path.posix.dirname(lock.path) === folder);
    stacks.push({
      from: platform.path,
      partial: null,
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
    stacks.push({
      from: "the lockfiles",
      partial: null,
      parts: [{ name: "the application", kind: "application", platform: "not named in the files: ask where it runs", folder: null, lockfiles: lockfiles.map((lock) => lock.path), from: "the lockfiles" }],
      managedServices: [],
      envFiles: 0,
    });
  }
  const units = unitsOf(root, { stacks, compose, dockerfiles, deployScripts, platformBuilds });
  // A Compose file read in part may hold a linked service this script did not read (Codex, K14b round 4).
  const savedUnits = compare(units, readSaved(root), partial !== null || compose.some((file) => file.partial !== null));
  return { partial, lockfiles, dockerfiles, compose: compose.map(({ path: where, services, partial: part }) => ({ path: where, services: services.length, partial: part })), platforms, proxies, deployScripts, stacks, detectedUnits: units.map(({ builds: _builds, folder: _folder, platform: _platform, ...rest }) => rest), savedUnits };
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
      if (file.services.length > 0 && stacks.some((stack) => stack.from === file.path)) {
        units.push({
          key: unitKey("container", [file.path, service.name]), name: service.name, kind: "container", from: file.path, service: service.name, group: file.path,
          evidence: [file.path], confidence: "declared", routes: routesFor("container", "host"), routeBasis: null, builds: built,
        });
      }
    }
  }
  for (const stack of stacks) {
    const platform = stack.parts.find((part) => part.kind === "application");
    if (!platform) continue;
    if (stack.from === "the lockfiles") {
      // No platform file: one application, named by no file; its key is fixed, so a new lockfile is the same unit (Codex, K14 plan review).
      units.push({ key: unitKey("application", ["the lockfiles"]), name: "the application", kind: "application", from: "the lockfiles", service: null, group: null, evidence: platform.lockfiles, confidence: "inferred", routes: routesFor("application"), routeBasis: "the files name no platform: ask where it runs", folder: null, platform: null });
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
      key: unitKey("image", [file.path]), name: folderName(root, folder), kind: "image", from: file.path, service: null, group: null,
      evidence: [file.path, ...scripts], confidence: "inferred", routes: routesFor("container"), routeBasis: IMAGE_ROUTE_BASIS, claimedBeside: beside, readInPart: unread,
    });
  }
  return units;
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
    if (saved.name === detected.name) return `the same name as the image's folder, ${detected.name}`;
    const shared = words(detected.name).filter((word) => words(saved.name).includes(word));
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
  const folder = path.join(root, ".deployed-stack-sbom");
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
      const named = (environment) => (ENVIRONMENT_WORDS[environment] ?? []).find((word) => words(detected.name).includes(word));
      maybe.push(...savedUnits.filter(({ unit, environment }) => unit.kind === "container" && unlinked(unit) && named(environment))
        .map((entry) => ({ ...entry, basis: `its app instance's environment, ${entry.environment}, is in the name ${detected.name}` })));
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
    unexplained: savedUnits.filter(({ appInstance, unit }) => unit.kind !== "host" && !unit.detected && !touched.has(`${appInstance}\n${unit.name}`)).map(ref),
  };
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
  if (out.stacks.length === 0) lines.push("", "No stack proposed: no Compose file with services and no platform file.");
  for (const stack of out.stacks) {
    lines.push("", `Proposed stack, from ${plain(stack.from)}${stack.partial ? ` (read in part: ${plain(stack.partial)})` : ""}:`);
    for (const part of stack.parts) {
      if (part.kind === "host") lines.push(`  - ${plain(part.name)} (host): ${plain(part.proposal)}`);
      else if (part.kind === "application") {
        const where = part.platform.startsWith("not named") ? "application; the files name no platform: ask where it runs" : `application on ${part.platform}`;
        lines.push(`  - ${plain(part.name)} (${plain(where)}), folder ${part.folder === null ? "not known: ask which folder it is built from" : plain(part.folder)}: lockfiles ${part.lockfiles.length > 0 ? part.lockfiles.map(plain).join(", ") : "none beside it"}`);
      } else {
        const ports = part.ports.map((port) => `${port.published ?? "?"}→${port.target ?? "?"} on ${port.bound}`).join(", ");
        lines.push(`  - ${plain(part.name)} (container): image ${plain(part.image ?? "none")}; you build it? ${part.imageSource} (${plain(part.imageSourceBasis)}); ${plain(part.portsBasis)}${ports ? `: ${plain(ports)}` : ""}`);
      }
    }
    if (stack.managedServices.length > 0) {
      lines.push("  Managed services, out of scope (named by kind, from variable names only):");
      for (const service of stack.managedServices) lines.push(`    - ${plain(service.kind)}: ${service.from.map(plain).join(", ")}`);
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
const refText = (entry) => `unit ${plain(entry.unit)} of app instance ${plain(entry.appInstance)}`;

function printUnits(lines, out) {
  // The saved units are said even when the files show no unit any more (Codex, K14b round 1).
  if (out.detectedUnits.length > 0) lines.push("", "Deployable units found (proposals: only the person puts a unit in an app instance, and only the person names a host, an EC2 instance or a VM):");
  const groups = [...new Set(out.detectedUnits.map((unit) => unit.group))];
  for (const group of groups) {
    const members = out.detectedUnits.filter((unit) => unit.group === group);
    if (group === null) lines.push("  Images built here that no file deploys, and units no file places:");
    else if (members[0].kind === "container") lines.push(`  From ${plain(group)}: containers this file runs together, often on one host. Which host or hosts is not in the files: ask. The host's ${routeLine(HOST_ROUTES, null).replace(/^Route/, "route")}`);
    else lines.push(`  From ${plain(group)}:`);
    for (const unit of members) {
      const scripts = unit.evidence.filter((file) => file !== unit.from);
      const from = unit.kind === "image" ? `, from ${plain(unit.from)}${scripts.length > 0 ? `; deploy script${scripts.length === 1 ? "" : "s"} in its folder, not read: ${scripts.map(plain).join(", ")}` : ""}` : "";
      lines.push(`    - ${plain(unit.name)} (${KIND_WORDS[unit.kind]}; ${unit.confidence})${from}`);
      if (unit.readInPart?.length > 0) lines.push(`        ${unit.readInPart.map(plain).join(", ")} ${unit.readInPart.length === 1 ? "was" : "were"} read in part, and may build it: ask.`);
      if (unit.claimedBeside?.length > 0) lines.push(`        Beside it, ${unit.claimedBeside.map(plain).join(", ")} is built by a Compose service or a platform; this one is built by none.`);
      lines.push(`        ${routeLine(unit.routes, unit.routeBasis)}`);
      const status = unit.status;
      if (status?.status === "linked") lines.push(`        In ${status.units.map(refText).join("; and in ")}.`);
      else if (status?.status === "built_for") lines.push(`        Built for ${status.units.map(refText).join("; and for ")} (its saved Dockerfile).`);
      else if (status?.status === "not_mine") lines.push("        The person said it is not theirs: do not offer it.");
      else if (status?.status === "maybe") lines.push(`        May be ${status.units.map((entry) => `${refText(entry)} (${plain(entry.basis)})`).join(", or ")}. Ask; never offer it as new.`);
      else if (status?.status === "not_linked") lines.push("        In no app instance yet: ask once (add it to an app instance, make a new app instance, not now, or not mine).");
      lines.push(`        Key: ${plain(unit.key)}`);
    }
  }
  const saved = out.savedUnits;
  if (saved.problem) lines.push("", `Units not set beside the saved app instances: ${plain(saved.problem)}.`);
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
  const found = out.lockfiles.length + out.dockerfiles.length + out.compose.length + out.platforms.length;
  process.exitCode = found > 0 ? 0 : 1;
}

main(process.argv.slice(2));
