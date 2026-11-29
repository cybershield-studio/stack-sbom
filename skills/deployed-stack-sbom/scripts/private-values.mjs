/**
 * What a private value looks like (skill design §5.11, asset inventory guide
 * §7): the checks `privacy.mjs` runs on every string of a file, and
 * `check.mjs` runs on every string it would print. Standard library only.
 * `findPrivate` is the whole-file walk both scripts use.
 */

/** Properties the asset inventory builder already refuses to write (`PRIVATE_PROPERTIES`, the retired builder (app_stack/inventory/build-stack-inventory.py, last in 6c3c299)). */
export const PRIVATE_PROPERTIES = new Set(["cybershield:address"]);
/** The property whose secrets get their own kind: a container's start command, where a token typed on the command line ends up. */
export const START_COMMAND = "cybershield:start_command";

/**
 * What is looked for in every string value, in order. Each pattern finds a
 * kind of value, never a list of known values.
 *
 * Every check runs in time linear in the value, with no length cap: a file
 * can be 64 MB of one string, so a pattern that backtracks would stall on it,
 * and a cap would let a long secret through (Codex, K1 rounds 1 and 2). A
 * pattern is used only where nothing in it can repeat across a separator; the
 * rest are scans, each over parts of the value that do not overlap.
 */
const PATTERNS = [
  // An Amazon ECR host names the AWS account number (`PRIVATE_REGISTRY` in the builder).
  { kind: "private registry host", pattern: /\b\d{12}\.dkr\.ecr\./ },
  // RFC 1918 networks and link-local (169.254/16 is also the cloud metadata address); checked by `privateIPv4` below.
  { kind: "private address", test: (value) => privateIPv4(value) },
  // IPv6 unique local (fc00::/7) and link-local (fe80::/10): the first group, written in full, and at least one more.
  { kind: "private address", pattern: /(?<![\w:.])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{0,4}(?![\w:])/i },
  // Names that only resolve inside a network: cloud-internal, mDNS, and the usual office suffixes; checked by `internalHost` below.
  { kind: "internal host name", test: (value) => internalHost(value) },
  // AWS access key ids: long-term (AKIA) and temporary (ASIA).
  { kind: "secret-like value", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  // GitHub tokens: classic (ghp_, gho_, ghu_, ghs_, ghr_) and fine-grained (github_pat_).
  { kind: "secret-like value", pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/ },
  // Slack tokens: bot, user, app and the rest share the xox?- shape.
  { kind: "secret-like value", pattern: /\bxox[a-z]-[A-Za-z0-9-]{10,}/ },
  // Stripe secret and restricted keys, live and test.
  { kind: "secret-like value", pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}/ },
  // A PEM private key, of any algorithm.
  { kind: "secret-like value", pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/ },
  // A URL with a password in it: scheme://user:password@host. Checked by `urlPassword` below.
  { kind: "secret-like value", test: (value) => urlPassword(value) },
  // NAME=value where the name says it is a secret (`DB_PASSWORD=…`, `--api-key=…`). Checked by `namedSecret` below.
  { kind: "secret-like value", test: (value) => namedSecret(value) },
];

function privateIPv4(value) {
  for (const match of value.matchAll(/(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)/g)) {
    const [a, b, c, d] = match.slice(1).map(Number);
    if ([a, b, c, d].some((part) => part > 255)) continue;
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)) return true;
  }
  return false;
}

const INTERNAL_SUFFIXES = ["internal", "local", "lan", "corp", "intra", "home.arpa"];
const HOST_CHARS = /^[a-z0-9.-]+$/;

/** A host name in the value whose last labels are an internal suffix: `db7.internal`, `printer.local.` */
function internalHost(value) {
  for (const token of value.toLowerCase().split(/[^a-z0-9.-]+/)) {
    const host = token.replace(/\.+$/, "");
    for (const suffix of INTERNAL_SUFFIXES) {
      if (!host.endsWith(`.${suffix}`)) continue;
      const name = host.slice(0, -(suffix.length + 1));
      // A real label before the suffix: not `..local`, not `-.local`.
      if (HOST_CHARS.test(name) && /[a-z0-9]$/.test(name) && /^[a-z0-9]/.test(name)) return true;
    }
  }
  return false;
}

const SCHEME_CHAR = /[a-z0-9+.-]/i;

/** `scheme://user:password@`: the part after each `://`, up to the first space or `/`, holds `:` before `@`. */
function urlPassword(value) {
  for (let at = value.indexOf("://"); at !== -1; at = value.indexOf("://", at + 3)) {
    let start = at;
    while (start > 0 && SCHEME_CHAR.test(value[start - 1])) start -= 1;
    if (start === at || !/[a-z]/i.test(value[start])) continue;
    // The authority ends at the next space or `/`: the next `://` starts after it, so no two scans overlap.
    let colon = -1;
    for (let index = at + 3; index < value.length && !/[\s/]/.test(value[index]); index += 1) {
      if (value[index] === ":" && colon === -1) colon = index;
      if (value[index] === "@") {
        if (colon > at + 3 && colon < index - 1) return true;
        break;
      }
    }
  }
  return false;
}

const NAME_CHAR = /[A-Za-z0-9_-]/;
const SECRET_NAME = /PASSWORD|SECRET|TOKEN|KEY/i;

/** `NAME=value` where the name holds a secret word and the value is not empty or a `$` reference. */
function namedSecret(value) {
  for (let at = value.indexOf("="); at !== -1; at = value.indexOf("=", at + 1)) {
    const next = value[at + 1];
    if (next === undefined || next === "$" || /\s/.test(next)) continue;
    let start = at;
    while (start > 0 && NAME_CHAR.test(value[start - 1])) start -= 1;
    if (start < at && SECRET_NAME.test(value.slice(start, at))) return true;
  }
  return false;
}

/** The kinds of private value a string holds, each once, in PATTERNS order; empty when none. */
export function privateKinds(value) {
  const kinds = [];
  for (const { kind, pattern, test } of PATTERNS) {
    if (!kinds.includes(kind) && (test ? test(value) : pattern.test(value))) kinds.push(kind);
  }
  return kinds;
}

/** Whether a string holds anything PATTERNS looks for. */
export const looksPrivate = (value) => PATTERNS.some(({ pattern, test }) => (test ? test(value) : pattern.test(value)));

/**
 * `.name` for a plain key, else `[#n]`, the key's position in its object: a
 * key is file text too, and an odd one, or one that looks private, is not printed.
 */
function step(key, index) {
  return /^[A-Za-z_$][\w$:-]{0,63}$/.test(key) && !looksPrivate(key) ? `.${key}` : `[#${index}]`;
}

const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);

/** Every place in the document that looks private: `{ path, kind }`, in document order. */
export function findPrivate(document) {
  const found = [];
  const seen = new Set();
  const hit = (where, kind) => {
    const key = `${where}\0${kind}`;
    if (!seen.has(key)) found.push({ path: where, kind });
    seen.add(key);
  };
  if (isObject(document) && Object.hasOwn(document, "services")) hit("$.services", "services list");
  // A loop with its own stack: a deeply nested file cannot overflow the call stack. Pushed in reverse, so read in order.
  // `property`: the value is an entry of a `properties` list, the only place a property name means one (Codex, K1 round 5).
  const stack = [{ value: document, where: "$", startCommand: false, property: false }];
  while (stack.length > 0) {
    const { value, where, startCommand, property } = stack.pop();
    if (typeof value === "string") {
      for (const kind of privateKinds(value)) hit(where, startCommand && kind === "secret-like value" ? "secret in start command" : kind);
    } else if (Array.isArray(value)) {
      const inProperties = where.endsWith(".properties");
      for (let index = value.length - 1; index >= 0; index -= 1) {
        stack.push({ value: value[index], where: `${where}[${index}]`, startCommand: false, property: inProperties });
      }
    } else if (isObject(value)) {
      if (property && typeof value.name === "string" && PRIVATE_PROPERTIES.has(value.name)) hit(where, "private property");
      const inStartCommand = property && value.name === START_COMMAND;
      const keys = Object.keys(value);
      for (let index = keys.length - 1; index >= 0; index -= 1) {
        const key = keys[index];
        stack.push({ value: value[key], where: `${where}${step(key, index)}`, startCommand: inStartCommand && key === "value", property: false });
      }
    }
  }
  return found;
}
