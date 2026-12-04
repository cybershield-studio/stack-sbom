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
 * Never read: a `.env` file, or the value of any environment variable. Of a
 * Compose file's `environment`, only the names are kept, to name the managed
 * services the stack uses by kind (design §12, decision 18). Every string it
 * prints passes the privacy check first, as in check.mjs.
 *
 * Exit: 0 something found, 1 nothing found, 2 a usage or read error.
 */

import { lstatSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fail, onlyArgument, plain, redacted } from "./cli.mjs";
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
  const partial = /(?:^|\s)(?:&|\*)[\w-]+|<<:|^\s*extends:/m.test(lines.join("\n")) ? "uses YAML anchors, merge keys or extends" : null;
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
      const name = content.match(/^([\w.-]+):\s*$/)?.[1];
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
  return { services, partial };
}

function readSectionLine(service, section, content, indent, getItem, setItem) {
  if (section === "build") {
    const key = content.match(/^([\w-]+):\s*(.*)$/);
    if (key?.[1] === "context") service.build.context = unquote(key[2]);
    if (key?.[1] === "dockerfile") service.build.dockerfile = unquote(key[2]);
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
  for (const file of files) {
    const lock = Object.hasOwn(LOCKFILES, file.name) ? LOCKFILES[file.name] : null;
    if (lock) {
      // `read`: this skill reads it for an application or a bundled app (lockfile.mjs); any other is read only where Syft finds it in an image.
      lockfiles.push({ path: file.path, tool: lock.tool, exactVersions: lock.exact, compared: coverageFor(lock.type, null).compared, read: LOCKFILE_NAMES.includes(file.name) });
      continue;
    }
    if (Object.hasOwn(PLATFORM_FILES, file.name)) platforms.push({ path: file.path, platform: PLATFORM_FILES[file.name] });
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
  return { partial, lockfiles, dockerfiles, compose: compose.map(({ path: where, services, partial: part }) => ({ path: where, services: services.length, partial: part })), platforms, proxies, deployScripts, stacks };
}

/** Every string the output holds, with a value the privacy check flags replaced by its kinds. */

function printText(root, out) {
  const lines = [`Repository: ${plain(root)}`];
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
  lines.push("", "These are proposals. Ask the person to confirm each part.");
  console.log(lines.join("\n"));
}

function main(argv) {
  const json = argv.includes("--json");
  const rest = argv.filter((arg) => arg !== "--json");
  const argument = onlyArgument(rest, USAGE);
  const root = path.resolve(argument);
  try {
    if (!lstatSync(root).isDirectory()) fail(`${plain(argument)} is not a folder.`);
  } catch {
    fail(`Cannot read ${plain(argument)}.`);
  }
  const out = redacted(detect(root));
  if (json) console.log(JSON.stringify({ repository: root, ...out }, null, 2));
  else printText(root, out);
  const found = out.lockfiles.length + out.dockerfiles.length + out.compose.length + out.platforms.length;
  process.exitCode = found > 0 ? 0 : 1;
}

main(process.argv.slice(2));
