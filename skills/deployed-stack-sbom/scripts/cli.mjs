/**
 * What every script's command line shares: one copy, so no script prints a
 * control character, a flagged value or a usage error its own way.
 * Standard library only.
 */

import { privateKinds } from "./private-values.mjs";

/** A value as one line of text: no control character can move the cursor or start a new line. */
export const plain = (value) => String(value).replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");

/** A count and its noun, singular for one: "1 unit", "2 units". */
export const counted = (n, noun) => `${plain(n)} ${noun}${Number(n) === 1 ? "" : "s"}`;

/** A usage or read error: the message on standard error, exit 2. */
export function fail(message) {
  console.error(message);
  process.exit(2);
}

/** Every string, with a value the privacy check flags replaced by its kinds. */
export function redacted(value) {
  if (typeof value === "string") {
    const kinds = privateKinds(value);
    return kinds.length > 0 ? `[hidden: ${kinds.join(", ")}]` : value;
  }
  if (Array.isArray(value)) return value.map(redacted);
  if (value !== null && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, redacted(inner)]));
  return value;
}

/** A bom-ref as a file name: `unit:web app` → `unit-web-app`. */
export const fileName = (ref) => String(ref).replace(/[^a-z0-9.-]+/gi, "-");

/**
 * The one positional argument left after the flags were taken, or the usage
 * error: a flag the script does not know (`--typo`) is never read as the
 * repository or the file.
 */
export function onlyArgument(rest, usage) {
  if (rest.length !== 1 || rest[0].startsWith("-")) fail(usage);
  return rest[0];
}

/**
 * `--target <name>`, the person's word for a saved target (TA1 §3.7), read
 * as `--instance <name>`, which still works: the saved answers keep the key
 * `instance`. Both together are refused, never one picked.
 */
export function targetArgs(argv, usage) {
  if (argv.includes("--target") && argv.includes("--instance")) fail(`Give --target or --instance, not both.\n${usage}`);
  return argv.map((arg) => (arg === "--target" ? "--instance" : arg));
}
