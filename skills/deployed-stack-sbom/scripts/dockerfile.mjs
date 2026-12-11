/**
 * The Dockerfile reader, shared by `detect.mjs` (what the repository says)
 * and `build.mjs` (the base of an image you build, at the commit that built
 * it; guide §6.3 step 6). Pure.
 */

/** The file's escape character: a backslash, or the one its `# escape=` directive names (a backtick in Windows Dockerfiles). */
const escapeOf = (text) => text.match(/^\s*#\s*escape\s*=\s*(\S)/im)?.[1] ?? "\\";

/**
 * A Dockerfile's instructions, one entry each, as Docker reads them: a line
 * ending in the escape character continues, and a comment or blank line
 * inside a continuation is dropped. One splitter for both readers below, so
 * the two cannot read one file two ways.
 */
export function instructions(text) {
  const escape = escapeOf(text);
  const out = [];
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    const stripped = line.trim();
    if (!stripped || stripped.startsWith("#")) continue;
    const continues = stripped.endsWith(escape);
    const part = continues ? stripped.slice(0, -1).trim() : stripped;
    current = current === null ? part : `${current} ${part}`;
    if (!continues) {
      out.push(current);
      current = null;
    }
  }
  if (current !== null) out.push(current);
  return out;
}

/**
 * One word of a Dockerfile as Docker's lexer reads it: quotes are removed
 * (`"docker.io"/ruby:"4.0.10"` is `docker.io/ruby:4.0.10`), a single-quoted
 * part is literal, and `$NAME` or `${NAME}` takes an argument's value, with
 * Docker's modifiers: `${NAME:-word}` and `${NAME-word}` give the word when
 * the argument is unset (`:-` when empty too), `${NAME:+word}` and
 * `${NAME+word}` give it when the argument is set. An argument with no value
 * may be set by the build: it is added to `missing` when the result depends
 * on it, and a plain reference to it is kept as written. `escape` is
 * the file's escape character (`\\`, or the one its `# escape=` directive
 * names).
 */
function lexWord(text, args, missing, escape) {
  let out = "";
  let quote = null;
  let used = false;
  for (let at = 0; at < text.length; at += 1) {
    const char = text[at];
    if (quote === "'") {
      if (char === "'") quote = null;
      else out += char;
      continue;
    }
    if (char === escape && at + 1 < text.length) {
      at += 1;
      out += text[at];
      continue;
    }
    if (char === '"') {
      quote = quote === '"' ? null : '"';
      continue;
    }
    if (char === "'") {
      quote = "'";
      continue;
    }
    const variable = char === "$" ? text.slice(at).match(/^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-+])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))/) : null;
    if (variable) {
      used = true;
      const name = variable[1] ?? variable[4];
      const [, , modifier, word] = variable;
      const arg = args.get(name);
      const unset = arg === undefined || arg === null;
      const value = unset ? null : arg.value;
      // Only what the result depends on is said to be set by the build: a fallback word that supplies the value is not (Codex, fixes round 3).
      const depends = () => (unset ? missing.add(name) : arg.missing.forEach((from) => missing.add(from)));
      if (modifier === undefined) {
        depends();
        out += unset ? variable[0] : value;
      } else {
        const empty = value === null || (modifier.startsWith(":") && value === "");
        const fallback = modifier.endsWith("-");
        // An unset argument's fallback supplies the value; an empty one may be empty only for want of an argument the build sets (Codex, fixes round 4).
        if (!(fallback && empty && unset)) depends();
        // The word is read here, and may name an argument; a value is already read, and is not read again (Codex, fixes round 5).
        if (fallback && !empty) out += value;
        else if (fallback || !empty) out += lexWord(word, args, missing, escape).text;
      }
      at += variable[0].length - 1;
      continue;
    }
    out += char;
  }
  return { text: out, used };
}

/** An instruction's words: split at blanks outside quotes, the quotes kept for `lexWord`. */
function words(text, escape) {
  const out = [];
  let current = "";
  let quote = null;
  for (let at = 0; at < text.length; at += 1) {
    const char = text[at];
    if (quote === null && /\s/.test(char)) {
      if (current) out.push(current);
      current = "";
      continue;
    }
    if (char === escape && quote !== "'" && at + 1 < text.length) {
      current += char + text[at + 1];
      at += 1;
      continue;
    }
    if ((char === '"' || char === "'") && (quote === null || quote === char)) quote = quote === null ? char : null;
    current += char;
  }
  if (current) out.push(current);
  return out;
}

/**
 * A Dockerfile's stages and what the final one is built on. A `FROM` that
 * names an earlier stage is followed to that stage's base; an `ARG` declared
 * before the first `FROM` is resolved from its default, as Docker reads it:
 * `ARG A="x"`, `ARG A='x'` and `ARG A=x` are all `x`, a default may name an
 * earlier argument, and one with no default is said to come from the build.
 */
export function readDockerfile(text) {
  const escape = escapeOf(text);
  const args = new Map();
  const stages = [];
  for (const line of instructions(text)) {
    const keyword = line.match(/^(ARG|FROM)\s+(.*)$/i);
    if (!keyword) continue;
    if (keyword[1].toUpperCase() === "ARG") {
      if (stages.length > 0) continue;
      for (const declaration of words(keyword[2], escape)) {
        const arg = declaration.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$/s);
        if (!arg) continue;
        if (arg[2] === undefined) {
          args.set(arg[1], null);
          continue;
        }
        const missing = new Set();
        args.set(arg[1], { value: lexWord(arg[2], args, missing, escape).text, missing: [...missing] });
      }
      continue;
    }
    // Any `--flag=value` before the image (`--platform`), as FROM_LINE below reads it.
    const parts = words(keyword[2], escape);
    let platform = null;
    while (parts[0]?.startsWith("--")) {
      const flag = parts.shift().match(/^--platform=(.*)$/i);
      if (flag) platform = flag[1];
    }
    if (parts.length === 0) continue;
    stages.push({ from: parts[0], name: parts.length >= 3 && /^AS$/i.test(parts[1]) ? parts[2].toLowerCase() : null, platform });
  }
  if (stages.length === 0) return { stages: 0, finalFrom: null, base: null, fromBuild: [], fromArgs: false, windows: false };
  const fromBuild = new Set();
  let usedArgs = false;
  const resolve = (image) => {
    const { text: resolved, used } = lexWord(image, args, fromBuild, escape);
    usedArgs ||= used;
    return resolved;
  };
  let base = resolve(stages.at(-1).from);
  // A `--platform=windows/…` on any FROM of the final stage's line of stages.
  let windows = /^windows\b/i.test(lexWord(stages.at(-1).platform ?? "", args, new Set(), escape).text);
  for (let guard = 0; guard < stages.length; guard += 1) {
    const earlier = stages.find((stage) => stage.name === base.toLowerCase());
    if (!earlier) break;
    windows ||= /^windows\b/i.test(lexWord(earlier.platform ?? "", args, new Set(), escape).text);
    base = resolve(earlier.from);
  }
  // `fromArgs`: the base came through an ARG. Its default is only a proposal: a build can set another value (Codex, K3 round 1).
  return { stages: stages.length, finalFrom: stages.at(-1).from, base, fromBuild: [...fromBuild].sort(), fromArgs: usedArgs, windows: windows || windowsImage(base) };
}

/**
 * Whether an image reference names a Windows image: Microsoft's Windows
 * registry path (`mcr.microsoft.com/windows/servercore`), or `nanoserver` or
 * `servercore` as a word of its name or tag
 * (`mcr.microsoft.com/dotnet/aspnet:8.0-nanoserver-ltsc2022`). "windows" in
 * a longer name of a Linux image is not one.
 */
export function windowsImage(image) {
  if (typeof image !== "string") return false;
  if (/^mcr\.microsoft\.com\/windows(?:[/:@]|$)/i.test(image)) return true;
  return image.toLowerCase().split(/[^a-z0-9]+/).some((word) => word === "nanoserver" || word === "servercore" || word === "windowsservercore");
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
  let keywords = null;
  const stages = new Set();
  for (const instruction of instructions(text)) {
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
