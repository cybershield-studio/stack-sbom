/**
 * The Dockerfile reader, shared by `detect.mjs` (what the repository says)
 * and `build.mjs` (the base of an image you build, at the commit that built
 * it; guide §6.3 step 6). Pure.
 */

/**
 * A Dockerfile's stages and what the final one is built on. A `FROM` that
 * names an earlier stage is followed to that stage's base; an `ARG` declared
 * before the first `FROM` is resolved from its default, and one with no
 * default is said to come from the build.
 */
export function readDockerfile(text) {
  const lines = text.replace(/\\\r?\n/g, " ").split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
  const args = new Map();
  const stages = [];
  for (const line of lines) {
    const arg = line.match(/^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(\S*))?/i);
    if (arg && stages.length === 0) args.set(arg[1], arg[2] ?? null);
    const from = line.match(/^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i);
    if (from) stages.push({ from: from[1], name: from[2]?.toLowerCase() ?? null });
  }
  if (stages.length === 0) return { stages: 0, finalFrom: null, base: null, fromBuild: [], fromArgs: false };
  const fromBuild = new Set();
  let usedArgs = false;
  const resolve = (image) =>
    image.replace(/\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g, (whole, name) => {
      usedArgs = true;
      const value = args.get(name);
      if (value === undefined || value === null) {
        fromBuild.add(name);
        return whole;
      }
      return value;
    });
  let base = resolve(stages.at(-1).from);
  for (let guard = 0; guard < stages.length; guard += 1) {
    const earlier = stages.find((stage) => stage.name === base.toLowerCase());
    if (!earlier) break;
    base = resolve(earlier.from);
  }
  // `fromArgs`: the base came through an ARG. Its default is only a proposal: a build can set another value (Codex, K3 round 1).
  return { stages: stages.length, finalFrom: stages.at(-1).from, base, fromBuild: [...fromBuild].sort(), fromArgs: usedArgs };
}

const FROM_LINE = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$/i;

/**
 * The keywords of the final stage's instructions after its `FROM`, in order
 * (guide §6.3 step 7.2), as the builder's `final_stage_instructions` reads
 * them. Null when the Dockerfile cannot be counted as written (no `FROM`, a
 * heredoc, a parser directive that changes the escape character), or when the
 * final stage is built on an earlier stage or through a variable: those
 * layers are the person's, but would sit on the base side.
 */
export function finalStageKeywords(text) {
  if (/^\s*#\s*escape\s*=/im.test(text) || /<<-?\s*['"]?\w+/.test(text)) return null;
  // One instruction per entry: a line ending in a backslash continues, and a comment or blank line inside a continuation is dropped, as Docker does.
  const instructions = [];
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    const stripped = line.trim();
    if (!stripped || stripped.startsWith("#")) continue;
    const part = stripped.endsWith("\\") ? stripped.slice(0, -1) : stripped;
    current = current === null ? part : `${current} ${part}`;
    if (!stripped.endsWith("\\")) {
      instructions.push(current);
      current = null;
    }
  }
  if (current !== null) instructions.push(current);
  let keywords = null;
  const stages = new Set();
  for (const instruction of instructions) {
    const word = instruction.split(/\s+/, 1)[0].toUpperCase();
    if (word === "FROM") {
      const match = instruction.match(FROM_LINE);
      const onStage = match !== null && (stages.has(match[1].toLowerCase()) || match[1].includes("$"));
      if (match?.[2]) stages.add(match[2].toLowerCase());
      keywords = match === null || onStage ? null : [];
    } else if (keywords !== null) keywords.push(word);
  }
  return keywords;
}
