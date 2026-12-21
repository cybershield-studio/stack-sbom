/**
 * The production closure of an npm or pnpm lockfile (skill design §5.7 route
 * A, guide §6.5 and §6.7): the packages that run, their direct packages and
 * their edges. Pure; `collect.mjs` reads the lockfile at the live commit,
 * `build.mjs` writes the packages.
 *
 * pnpm: the rules of `lockfile_graph` in the retired builder (app_stack/inventory/build-stack-inventory.py, last in 6c3c299),
 * rule for rule: the root importer's `dependencies` and `optionalDependencies`,
 * then each snapshot's own, by (name, version) with the peer suffix cut, and
 * for a version with several peer variants only the edges every variant has.
 * npm: `package-lock.json` (lockfile version 2 or 3) by its `packages`
 * entries, every one but those marked `dev`, peers included, each dependency resolved the way
 * Node resolves it, up the `node_modules` folders.
 */

/** `next@16.4.5(react@19.2.3)` → ["next", "16.4.5"]: the peer suffix first, since it holds `@` too. */
export function pairOf(key) {
  const bare = key.split("(", 1)[0];
  const at = bare.lastIndexOf("@");
  return at <= 0 ? [bare, ""] : [bare.slice(0, at), bare.slice(at + 1)];
}

const pairKey = ([name, version]) => `${name}@${version}`;

/**
 * The block YAML pnpm writes, as nested objects: two-space indents, `key:` or
 * `key: value`, keys and values quoted with `'` when they need it, and block
 * lists of `- item`. Flow values (`{integrity: …}`, `[x64]`) stay as text:
 * the closure reads none of them, nor the lists. Not a YAML parser: pnpm's
 * own layout only.
 */
export function readPnpmYaml(text) {
  const root = {};
  const stack = [{ indent: -1, value: root }];
  const unquote = (value) => {
    const trimmed = value.trim();
    if (/^'.*'$/.test(trimmed)) return trimmed.slice(1, -1).replace(/''/g, "'");
    if (/^".*"$/.test(trimmed)) return trimmed.slice(1, -1);
    return trimmed;
  };
  for (const raw of text.split(/\r?\n/)) {
    if (raw.trim() === "" || raw.trimStart().startsWith("#")) continue;
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    while (stack.length > 1 && stack.at(-1).indent >= indent) stack.pop();
    const parent = stack.at(-1);
    // A block list (`transitivePeerDependencies`) holds nothing the closure reads.
    if (line.startsWith("- ")) continue;
    // The key ends at the first `: ` or a final `:` outside quotes.
    let key;
    let rest;
    if (line.startsWith("'")) {
      const end = line.indexOf("':", 1);
      if (end === -1) continue;
      key = line.slice(1, end).replace(/''/g, "'");
      rest = line.slice(end + 2);
    } else if (line.startsWith('"')) {
      // A double-quoted key, as another YAML writer may give it: `\"` and `\\` are its only escapes in a package name.
      const end = line.search(/(?<!\\)":/);
      if (end < 1) continue;
      key = line.slice(1, end).replace(/\\(["\\])/g, "$1");
      rest = line.slice(end + 2);
    } else {
      const at = line.search(/:(?:\s|$)/);
      if (at === -1) continue;
      key = line.slice(0, at);
      rest = line.slice(at + 1);
    }
    if (rest.trim() === "") {
      const child = {};
      parent.value[key] = child;
      stack.push({ indent, value: child });
    } else parent.value[key] = unquote(rest);
  }
  return root;
}

const GROUPS = ["dependencies", "optionalDependencies"];
/**
 * A package's own groups in `package-lock.json`: npm 7 and later installs its
 * peers too, and marks them `peer`, not `dev` (Codex, K6 round 6). pnpm's
 * snapshots already list resolved peers under `dependencies`.
 */
const NPM_PACKAGE_GROUPS = [...GROUPS, "peerDependencies"];

/** One dependency group of an entry; pnpm's flow `{}` stays text, and is no group. */
const groupOf = (entry, group) => (entry && typeof entry === "object" && entry[group] && typeof entry[group] === "object" ? entry[group] : {});

/** A `link:`, `file:` or `workspace:` version is the repository's own folder, not a package from the registry. */
const LOCAL = /^(?:link|file|workspace):/;

/** @typedef {{ os: string | null, cpu: string | null, libc: string | null }} Target */

/** Docker's architecture names → npm's `cpu` values. */
const NPM_CPU = { amd64: "x64", arm64: "arm64", arm: "arm", 386: "ia32", ppc64le: "ppc64", s390x: "s390x", riscv64: "riscv64" };

/**
 * The target a closure is for, from an image's platform (`linux/amd64`) and
 * its C library (`musl`, `glibc`, or null when not known). Each field null
 * when not known: that constraint is then not applied.
 *
 * @param {string | null | undefined} platform
 * @param {string | null} [libc]
 * @returns {Target}
 */
export function targetOf(platform, libc = null) {
  const [os, arch] = String(platform ?? "").split("/");
  return { os: os || null, cpu: NPM_CPU[arch] ?? null, libc: libc ?? null };
}

/** pnpm's flow list `[x64]`, or npm's array, as values. */
const listOf = (value) => (Array.isArray(value) ? value : typeof value === "string" ? value.replace(/^\[|\]$/g, "").split(",").map((item) => item.trim().replace(/^'(.*)'$/, "$1")).filter(Boolean) : []);

/**
 * Whether a package with these `os`, `cpu` and `libc` lists installs on the
 * target: a package for another platform (`@esbuild/win32-x64`) does not run
 * there (guide §6.5 step 3; Codex, K6 round 4). `!x` excludes x.
 *
 * @param {Target | null} target
 */
export function installsOn(entry, target) {
  if (!target || !entry || typeof entry !== "object") return true;
  return ["os", "cpu", "libc"].every((field) => {
    const value = target[field];
    const list = listOf(entry[field]);
    if (!value || list.length === 0) return true;
    if (list.includes(`!${value}`)) return false;
    const allowed = list.filter((item) => !item.startsWith("!"));
    return allowed.length === 0 || allowed.includes(value);
  });
}

/**
 * pnpm's production closure: `{ direct, edges, missing }`, pairs as `name@version`.
 *
 * A dependency's snapshot key is `name@version`, or the version itself for an
 * alias (`alias: real@1.0.0`), as pnpm's lockfile format writes it (Codex, K6
 * round 3). A local folder is left out itself and its dependencies are the
 * app's: a `link:` through its importer, a `file:` (an injected workspace
 * package, a local tarball) through its snapshot.
 *
 * @param importer the app's folder relative to the lockfile (`.`, or `apps/web` in a workspace)
 * @param devShipped development dependencies the person says ship in the app (guide §6.5), by name
 * @param {Target | null} [target] the platform it runs on (`targetOf`); a package that does not install there is left out
 * @returns null for a layout this reader does not read: only pnpm's lockfile version 9, with its `snapshots`.
 *   `unresolved`: reachable packages the lockfile has no snapshot for; such a closure is not complete.
 */
export function pnpmClosure(text, importer = ".", devShipped = [], target = null) {
  const lock = readPnpmYaml(text);
  // An older layout keeps the dependencies elsewhere: read in part, it would miss packages (Codex, K6 round 1).
  if (!/^'?9\./.test(String(lock.lockfileVersion ?? "")) || !lock.snapshots || typeof lock.snapshots !== "object") return null;
  const importers = lock.importers && typeof lock.importers === "object" ? lock.importers : {};
  const root = importers[importer];
  if (!root || typeof root !== "object") return null;
  const snapshots = lock.snapshots;
  const metadata = lock.packages && typeof lock.packages === "object" ? lock.packages : {};
  const missing = devShipped.filter((name) => !root.devDependencies?.[name]);
  const unresolved = [];
  const snapshotOf = (key) => (snapshots[key] && typeof snapshots[key] === "object" ? snapshots[key] : {});
  /**
   * The registry snapshot keys one dependency stands for: itself, or, for a
   * local folder, what that folder depends on. `from` is the importer a
   * `link:` is relative to; inside a snapshot, the lockfile's own folder.
   * `path`: the local folders this expansion is inside (`importer:`, `file:`),
   * so a cycle ends; per path, so a second parent keeps its edges (Codex, K6 round 8).
   */
  const keysOf = (from, name, version, path = new Set([`importer:${importer}`])) => {
    // A dependency with no resolved version: the closure would end there without a word (Codex, K6 round 9).
    if (typeof version !== "string") {
      unresolved.push(`${name} (no version)`);
      return [];
    }
    if (!LOCAL.test(version)) {
      const key = version.split("(", 1)[0].lastIndexOf("@") > 0 ? version : `${name}@${version}`;
      // `packages` holds each version's platform lists, keyed without the peer suffix.
      return installsOn(metadata[pairKey(pairOf(key))], target) ? [key] : [];
    }
    const link = version.match(/^link:(.+)$/)?.[1];
    if (link) {
      const target = joinFolder(from ?? ".", link);
      if (target !== null && path.has(`importer:${target}`)) return [];
      // A workspace package the lockfile has no importer for: its dependencies would be left out without a word (Codex, K6 round 7).
      if (target === null || !importers[target]) {
        unresolved.push(`${name}@${version}`);
        return [];
      }
      const inside = new Set([...path, `importer:${target}`]);
      return GROUPS.flatMap((group) => Object.entries(groupOf(importers[target], group)).flatMap(([child, inner]) => keysOf(target, child, typeof inner === "object" ? inner.version : null, inside)));
    }
    const key = `${name}@${version}`;
    if (!version.startsWith("file:") || path.has(`file:${key}`)) return [];
    if (!snapshots[key]) {
      unresolved.push(key);
      return [];
    }
    return childKeysOf(key, new Set([...path, `file:${key}`]));
  };
  const childKeysOf = (key, path = new Set([`importer:${importer}`])) => GROUPS.flatMap((group) => Object.entries(groupOf(snapshotOf(key), group)).flatMap(([name, version]) => keysOf(null, name, version, path)));
  const directKeys = [
    ...GROUPS.flatMap((group) => Object.entries(groupOf(root, group)).flatMap(([name, entry]) => keysOf(importer, name, typeof entry === "object" ? entry.version : null))),
    ...devShipped.filter((name) => !missing.includes(name)).flatMap((name) => keysOf(importer, name, root.devDependencies[name]?.version)),
  ];
  const seen = new Set();
  const variants = new Map();
  const stack = [...directKeys];
  while (stack.length > 0) {
    const key = stack.pop();
    if (seen.has(key)) continue;
    seen.add(key);
    // A reachable package the lockfile has no snapshot for: the closure would end there without a word (Codex, K6 round 4).
    if (!snapshots[key]) unresolved.push(pairKey(pairOf(key)));
    const children = childKeysOf(key);
    const pair = pairKey(pairOf(key));
    variants.set(pair, [...(variants.get(pair) ?? []), new Set(children.map((child) => pairKey(pairOf(child))))]);
    stack.push(...children);
  }
  // The edges every peer variant has: a union would join one variant's parent to another's child.
  const edges = new Map();
  for (const [pair, sets] of variants) {
    edges.set(pair, new Set([...sets[0]].filter((child) => sets.every((set) => set.has(child)))));
  }
  // `workspace`: the lockfile holds several apps, so which one is the app's folder to say (Codex, K6 round 8).
  return { direct: new Set(directKeys.map((key) => pairKey(pairOf(key)))), edges, missing, unresolved, workspace: Object.keys(importers).length > 1 };
}

/** `apps/web` and `../lib` → `apps/lib`; null when it leaves the repository. */
function joinFolder(from, relative) {
  const parts = from === "." ? [] : from.split("/");
  for (const part of relative.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (parts.length === 0) return null;
      parts.pop();
    } else parts.push(part);
  }
  return parts.length === 0 ? "." : parts.join("/");
}

/**
 * npm's production closure from `package-lock.json`: `{ direct, edges, missing }`, pairs as `name@version`.
 *
 * Each dependency is resolved as Node resolves it: in `node_modules` of the
 * folder, then of every folder above, `node_modules` folders themselves
 * skipped (Codex, K6 round 2). A workspace package (`link: true`) is left
 * out itself, and its own dependencies are followed from its folder.
 *
 * @param importer the app's folder relative to the lockfile (`.`, or a workspace's `apps/web`)
 * @param devShipped development dependencies the person says ship in the app (guide §6.5), by name;
 *   their whole closure ships, dev-marked or not. A name the app does not list is `missing`.
 * @param {Target | null} [target] the platform it runs on (`targetOf`); a package that does not install there is left out
 * @returns `unresolved`: names in `dependencies` the lockfile installs nowhere Node would look; such a closure is not complete
 */
export function npmClosure(text, importer = ".", devShipped = [], target = null) {
  let lock;
  try {
    lock = JSON.parse(text);
  } catch {
    return null;
  }
  const packages = lock?.packages;
  const start = importer === "." ? "" : importer;
  if (!packages || typeof packages !== "object" || !packages[start]) return null;
  const nameOf = (folder) => packages[folder].name ?? folder.slice(folder.lastIndexOf("node_modules/") + "node_modules/".length);
  const pair = (folder) => `${nameOf(folder)}@${packages[folder].version}`;
  /** The folders Node looks in from `folder`, nearest first. */
  const lookups = (folder) => {
    const parts = folder ? folder.split("/") : [];
    const out = [];
    for (let size = parts.length; size >= 0; size -= 1) {
      if (parts[size - 1] === "node_modules") continue;
      out.push(parts.slice(0, size).join("/"));
    }
    return out;
  };
  const resolve = (folder, dependency) => lookups(folder).map((base) => (base ? `${base}/node_modules/${dependency}` : `node_modules/${dependency}`)).find((candidate) => packages[candidate]) ?? null;
  /**
   * What a folder depends on, as registry folders: a workspace package (`link`)
   * stands for its target's own dependencies. `shipped`: reached from a dev
   * package the person said ships, so dev-marked ones count.
   */
  const unresolved = new Set();
  const dependenciesOf = (folder, groups, shipped, seenLinks = new Set()) =>
    groups.flatMap((group) => Object.keys(groupOf(packages[folder], group)).flatMap((name) => nodesOf(folder, name, shipped, seenLinks, group)));
  /** The registry folders one dependency of `folder` stands for: its own, or a link target's dependencies. */
  const nodesOf = (folder, name, shipped, seenLinks = new Set(), group = "dependencies") => {
    const found = resolve(folder, name);
    const entry = found ? packages[found] : null;
    // An optional dependency or a peer npm did not install (`legacy-peer-deps`) is not there to run; a required one missing makes the closure incomplete (Codex, K6 round 4).
    if (!entry) {
      if (group === "dependencies") unresolved.add(`${name} (from ${folder || "the root"})`);
      return [];
    }
    if (entry.link) {
      const target = typeof entry.resolved === "string" ? entry.resolved : null;
      if (target && seenLinks.has(target)) return [];
      // A link whose folder the lockfile does not hold: its dependencies would be left out without a word (Codex, K6 round 7).
      if (!target || !packages[target]) {
        unresolved.add(`${name} (a link from ${folder || "the root"})`);
        return [];
      }
      // Per path, so a second link to one folder keeps its edges (Codex, K6 round 8).
      return dependenciesOf(target, NPM_PACKAGE_GROUPS, shipped, new Set([...seenLinks, target]));
    }
    if (!(shipped || !entry.dev) || !installsOn(entry, target)) return [];
    // An installed package with no version: the closure would end there without a word (Codex, K6 round 9).
    if (typeof entry.version !== "string") {
      unresolved.add(`${name} (no version, at ${found})`);
      return [];
    }
    return [{ folder: found, shipped }];
  };
  // A name the app does not list, or that the lockfile does not install, is `missing`; a linked one ships its target's dependencies (Codex, K6 round 3).
  const missing = devShipped.filter((name) => packages[start]?.devDependencies?.[name] === undefined || !resolve(start, name));
  const directs = [
    // The app's own peers are installed too, as a package's are (Codex, K6 round 7).
    ...dependenciesOf(start, NPM_PACKAGE_GROUPS, false),
    ...devShipped.filter((name) => !missing.includes(name)).flatMap((name) => nodesOf(start, name, true)),
  ];
  // By pair, each installed copy's edges: two copies of one version can resolve a child differently (Codex, K6 round 7).
  const copies = new Map();
  const seen = new Set();
  const stack = [...directs];
  while (stack.length > 0) {
    const node = stack.pop();
    const key = `${node.folder}\0${node.shipped}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const children = dependenciesOf(node.folder, NPM_PACKAGE_GROUPS, node.shipped);
    const byFolder = copies.get(pair(node.folder)) ?? new Map();
    byFolder.set(node.folder, new Set([...(byFolder.get(node.folder) ?? []), ...children.map((child) => pair(child.folder))]));
    copies.set(pair(node.folder), byFolder);
    stack.push(...children);
  }
  // The edges every copy has, as for pnpm's peer variants: a union would show a path no copy has.
  const edges = new Map([...copies].map(([key, byFolder]) => {
    const sets = [...byFolder.values()];
    return [key, new Set([...sets[0]].filter((child) => sets.every((set) => set.has(child))))];
  }));
  return { direct: new Set(directs.map((node) => pair(node.folder))), edges, missing, unresolved: [...unresolved], workspace: Array.isArray(packages[""]?.workspaces) || Object.values(packages).some((entry) => entry?.link === true) };
}

export const LOCKFILE_NAMES = ["pnpm-lock.yaml", "package-lock.json"];

/**
 * Where an app's lockfile can be: in its own folder, else in each folder
 * above, up to the repository's root, as a workspace keeps it. Each with the
 * importer, the app's folder relative to the lockfile's. One rule for the
 * probe and for collection.
 */
export function lockfileCandidates(folder, names = LOCKFILE_NAMES) {
  const parts = folder === "." ? [] : folder.split("/");
  const out = [];
  for (let depth = parts.length; depth >= 0; depth -= 1) {
    const base = parts.slice(0, depth).join("/");
    const importer = parts.slice(depth).join("/") || ".";
    for (const name of names) out.push({ lockfile: base ? `${base}/${name}` : name, importer });
  }
  return out;
}

/** `@radix-ui/react-slot` → `pkg:npm/%40radix-ui/react-slot@1.1.2`, as the builder writes it. */
export function npmPurl(pair) {
  const [name, version] = pairOf(pair);
  return `pkg:npm/${encodeURIComponent(name).replace(/%2F/g, "/")}@${version}`;
}
