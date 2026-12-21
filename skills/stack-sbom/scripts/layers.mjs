/**
 * The layer facts of an image the person builds (guide §6.3 step 7; skill
 * design §5.7 route H): which layers came from the base and which from the
 * Dockerfile's final stage, and the layer that added each package. Pure; the
 * rules of `layer_origins` and `origin_layer` in
 * the retired builder (app_stack/inventory/build-stack-inventory.py, last in 6c3c299), rule for rule.
 */

import { finalStageKeywords } from "./dockerfile.mjs";

const DIFF_ID = /^sha256:[0-9a-f]{64}$/;
// The legacy builder's marker for an instruction that is not a RUN: `/bin/sh -c #(nop)  ENV …`.
const NOP = /^\/bin\/sh -c #\(nop\)\s+/;
// A legacy RUN: the shell, after the build arguments it used (`|1 V=1 /bin/sh -c …`).
const LEGACY_RUN = /^(?:\|\d+ (?:\S+=\S* )*)?\/bin\/sh -c /;
export const STEP_CHARS = 300;

/** A history entry's instruction keyword: BuildKit writes `RUN /bin/sh -c …`, the legacy builder `/bin/sh -c …`. */
export function historyKeyword(createdBy) {
  const text = createdBy.trim();
  const bare = text.replace(NOP, "");
  if (bare !== text) return bare ? bare.split(/\s+/, 1)[0].toUpperCase() : "";
  if (LEGACY_RUN.test(text)) return "RUN";
  return text ? text.split(/\s+/, 1)[0].toUpperCase() : "";
}

/** The instruction as a person reads it, whole: no BuildKit marker, no shell prefix, one line; null when empty. */
export function stepLine(createdBy) {
  let text = createdBy.trim().replace(NOP, "").replace(/\s+# buildkit$/, "");
  text = text.replace(/^RUN (?:\|\d+ (?:\S+=\S* )*)?\/bin\/sh -c /, "RUN ").replace(LEGACY_RUN, "RUN ");
  text = text.split(/\s+/).filter(Boolean).join(" ");
  return text.length > 0 ? text : null;
}

/**
 * The step as the page shows it: a longer one is clipped, not dropped, so the
 * card still names the step (a RUN that downloads and checks a release runs
 * past the limit). Check a step for private values whole, before the clip.
 */
export function clipStep(line) {
  return line.length > STEP_CHARS ? `${line.slice(0, STEP_CHARS - 1)}…` : line;
}

/** `stepLine`, clipped. */
export function stepText(createdBy) {
  const line = stepLine(createdBy);
  return line === null ? null : clipStep(line);
}

/**
 * The split of an image's layers, or why there is none.
 *
 * @param image `{ history, layers }`: the image config's history and the layer diff IDs, in order
 * @param dockerfile the Dockerfile's text at the commit that built the image
 * @param {{ layers: string[] } | null} [base] what the base's tag names now: its layer IDs;
 *   omitted, the split is not checked against it
 * @returns `{ base: [diffId], own: [{ id, created_by }] }`, or `{ why }`
 */
export function splitLayers(image, dockerfile, base = null) {
  const keywords = finalStageKeywords(dockerfile);
  if (keywords === null) return { why: "the Dockerfile's final stage cannot be counted as written: it is built on an earlier stage or a variable, or uses a heredoc or another escape character" };
  const history = Array.isArray(image?.history) ? image.history : null;
  const layers = Array.isArray(image?.layers) ? image.layers : null;
  if (!history || !layers || history.length < keywords.length || !layers.every((id) => typeof id === "string" && DIFF_ID.test(id))) return { why: "the image's history or layers could not be read" };
  // The reader ignores a layer listed twice: the packages of that layer would lose their origin without a word (Codex, K10 round 1).
  if (new Set(layers).size !== layers.length) return { why: "two of the image's layers have the same ID, which the page cannot tell apart" };
  // An empty list is a final stage of one FROM: every layer is the base's.
  const ours = history.slice(history.length - keywords.length);
  if (ours.some((entry, index) => !entry || typeof entry !== "object" || historyKeyword(String(entry.created_by ?? "")) !== keywords[index])) return { why: "the image's last steps are not the Dockerfile's final stage at that commit" };
  const filled = (entries) => entries.filter((entry) => !entry.empty_layer);
  const baseCount = filled(history.slice(0, history.length - keywords.length)).length;
  const own = filled(ours);
  if (baseCount + own.length !== layers.length) return { why: "the image's history does not account for each of its layers" };
  // The base the image was built on, not only the tag's build now (Codex, K10 rounds 2 to 4): its layers are the
  // image's first layers. Equal steps are not enough: an older build's ONBUILD RUN x and a newer build's own RUN x read
  // the same (owner, 2026-11-29: strict). After a rebuild of the tag, the facts come back when the image is rebuilt.
  if (base && !(base.layers.length === baseCount && base.layers.every((id, index) => id === layers[index]))) {
    return { why: "the base image's tag now names another build than the one this image was built on: rebuild the image to get its layer facts" };
  }
  return { base: layers.slice(0, baseCount), own: own.map((entry, index) => ({ id: layers[baseCount + index], created_by: String(entry.created_by ?? "") })) };
}

// A package manager's database: every install step rewrites it, so its layer is the last step that installed anything.
const PACKAGE_DATABASE = /^(?:\/var\/lib\/dpkg\/status|\/lib\/apk\/db\/installed|\/var\/lib\/rpm\/.*|\/usr\/lib\/sysimage\/rpm\/.*)$/;
const SYFT_LOCATION = /^syft:location:(\d+):(path|layerID)$/;

/**
 * The layer that added a package: the earliest layer among its own files;
 * dpkg's own records of it, when there are any; with only the package
 * database to go by, the database's layer only when it is a base layer.
 * Null when none of these holds.
 *
 * @param properties the package's Syft properties (`syft:location:N:path`, `syft:location:N:layerID`)
 * @param order each layer's position in the image
 * @param base the base layers
 */
export function originLayer(properties, order, base) {
  const found = new Map();
  for (const entry of Array.isArray(properties) ? properties : []) {
    const match = typeof entry?.name === "string" ? entry.name.match(SYFT_LOCATION) : null;
    if (match) found.set(match[1], { ...found.get(match[1]), [match[2]]: String(entry.value ?? "") });
  }
  const locations = [...found.values()].filter((location) => order.has(location.layerID));
  const files = locations.filter((location) => !PACKAGE_DATABASE.test(location.path ?? "")).map((location) => location.layerID);
  // dpkg's record of the package (/var/lib/dpkg/info/<name>.list …) is rewritten by every install or upgrade of it, and by nothing else.
  const records = locations.filter((location) => (location.path ?? "").startsWith("/var/lib/dpkg/info/")).map((location) => location.layerID);
  const own = records.length > 0 ? records : files;
  // The earliest: a later step that only changes a file (chown, chmod) moves that file up, not the package.
  if (own.length > 0) return own.reduce((earliest, id) => (order.get(id) < order.get(earliest) ? id : earliest));
  return locations.find((location) => base.has(location.layerID) && PACKAGE_DATABASE.test(location.path ?? ""))?.layerID ?? null;
}

/** The history and layers of Syft's JSON output, the only parts kept: `source.metadata.config` (base64 or an object) and `.layers`. */
export function imageLayers(syftJson) {
  const metadata = syftJson?.source?.metadata;
  let config = metadata?.config;
  if (typeof config === "string") {
    try {
      config = JSON.parse(Buffer.from(config, "base64").toString("utf8"));
    } catch {
      return null;
    }
  }
  const history = config && typeof config === "object" ? config.history : null;
  const layers = Array.isArray(metadata?.layers) ? metadata.layers.map((layer) => layer?.digest) : null;
  return Array.isArray(history) && layers ? { history: history.map((entry) => ({ created_by: String(entry?.created_by ?? ""), ...(entry?.empty_layer ? { empty_layer: true } : {}) })), layers } : null;
}
