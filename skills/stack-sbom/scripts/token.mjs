/**
 * Where the upload token comes from (design §5.12, K18).
 *
 * 1. `APPSEC_WATCH_TOKEN` in the environment: a deploy hook, CI, or a person
 *    who set it in the shell that started the agent.
 * 2. The system's secret store, one item for each AppSec Watch address:
 *    the macOS Keychain (`security`), or the Secret Service on Linux
 *    (`secret-tool`). The person stores it once, in their own terminal, at a
 *    prompt that hides what they type. The address is part of the item, so a
 *    token stored for production is never sent to another address.
 *
 * The token stays inside the upload's process: it is never printed, logged
 * or written. A store that is absent, locked or has no item gives no token.
 */

import { spawnSync } from "node:child_process";

/** The item's service name, in both stores. */
export const TOKEN_SERVICE = "appsec-watch-token";
/** A locked Keychain asks the person to unlock it: time to answer, then no token. */
const STORE_TIMEOUT_MS = 120_000;

/** The address as one shell word: quoted when it holds anything but the plain characters of an address. */
function shellWord(value) {
  return /^[A-Za-z0-9:/._-]+$/.test(value) ? value : `'${value.replace(/'/g, "'\\''")}'`;
}

/**
 * The command the person runs once, in their own terminal, to store the token for this address.
 * @param {string} watch
 * @param {string} [platform] any `process.platform` value; the default is this machine's
 * @returns {string | null}
 */
export function storeCommand(watch, platform = process.platform) {
  const address = shellWord(watch);
  // -w last, with no value: the store asks for the token and hides what the person types.
  if (platform === "darwin") return `security add-generic-password -U -s ${TOKEN_SERVICE} -a ${address} -w`;
  if (platform === "linux") return `secret-tool store --label="AppSec Watch upload token" service ${TOKEN_SERVICE} address ${address}`;
  return null;
}

/**
 * The lookup in this platform's store, as [command, arguments]; null where there is none.
 * @param {string} watch
 * @param {string} platform
 * @returns {[string, string[]] | null}
 */
function lookupCommand(watch, platform) {
  if (platform === "darwin") return ["security", ["find-generic-password", "-s", TOKEN_SERVICE, "-a", watch, "-w"]];
  if (platform === "linux") return ["secret-tool", ["lookup", "service", TOKEN_SERVICE, "address", watch]];
  return null;
}

/**
 * The token for this address, and where it came from: `environment`, `keychain`
 * (either store), or none. The store's own output on error is never read: it
 * can name the item, never the value, but nothing of it is needed.
 * @param {string} watch
 * @param {{ env?: Record<string, string | undefined>, platform?: string }} [options] the environment and platform; the defaults are this process's
 * @returns {{ token: string, source: "environment" | "keychain" | null }}
 */
export function findToken(watch, { env = process.env, platform = process.platform } = {}) {
  const fromEnv = env.APPSEC_WATCH_TOKEN ?? "";
  if (fromEnv) return { token: fromEnv, source: "environment" };
  const lookup = lookupCommand(watch, platform);
  if (!lookup) return { token: "", source: null };
  const [command, args] = lookup;
  const result = spawnSync(command, args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: STORE_TIMEOUT_MS, env });
  if (result.error || result.status !== 0) return { token: "", source: null };
  // One trailing newline only: a token is one line, and a value with inner whitespace is not one.
  const token = (result.stdout ?? "").replace(/\r?\n$/, "");
  if (!token || /\s/.test(token)) return { token: "", source: null };
  return { token, source: "keychain" };
}
