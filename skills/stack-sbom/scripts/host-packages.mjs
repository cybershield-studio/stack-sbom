/**
 * A host's own packages (skill design §5.7 route D, guide §6.4 option B): the
 * fixed script that lists them from the package database, the parser, and
 * the package URLs. Pure; `collect.mjs` runs the script, `build.mjs` writes
 * the unit, the tests read both.
 *
 * The package database is chosen by the OS family that /etc/os-release
 * names (`ID`, `ID_LIKE`): dpkg for Debian and Ubuntu, apk for Alpine, rpm
 * for Amazon Linux and the RHEL family. The package URLs are written as Syft and
 * our builder write them (`pkg:deb/debian/libstdc%2B%2B6@14.2.0-19?arch=…`,
 * `pkg:rpm/amzn/<name>@<v>-<r>?arch=…&epoch=1&distro=amzn-2023`), so a host
 * package compares like an image's.
 */

/**
 * The package database a host keeps, by the OS family /etc/os-release names
 * (`ID`, `ID_LIKE`), read as text, never sourced: an rpm host with
 * dpkg-query installed is still an rpm host (Codex, K4 round 2). Sets
 * `database` to dpkg, apk, rpm or none. One snippet, used by the probe and
 * by this script, so the two choose alike (Codex, K4 round 3).
 */
export const DATABASE_BY_FAMILY = `family=$(grep -E '^(ID|ID_LIKE)=' /etc/os-release 2>/dev/null | tr -d '"' | tr '\\n' ' ')
case " $family " in
  *" ID=debian "*|*" ID=ubuntu "*|*" ID_LIKE=debian"*|*"ID_LIKE=ubuntu"*|*" debian "*|*" ubuntu "*) database=dpkg ;;
  *" ID=alpine "*) database=apk ;;
  *" ID=amzn "*|*" ID=fedora "*|*" ID=rhel "*|*" ID=centos "*|*" ID=rocky "*|*" ID=almalinux "*|*rhel*|*fedora*) database=rpm ;;
  *) database=none ;;
esac
`;

/**
 * The script (guide §6.4): read-only, no sudo. The dnf facts only where dnf
 * is (Amazon Linux 2023): its release lock, whether a dnf-automatic timer is
 * active (`is-active`, never `is-enabled`: guide §6.4 rule 1), and
 * `apply_updates`. Each list ends with its own status line, so a failed
 * listing is never read as an empty one.
 */
export const HOST_PACKAGES_SCRIPT = `set +e
echo "## os"; grep -E '^(ID|VERSION_ID|PRETTY_NAME)=' /etc/os-release 2>/dev/null
echo "## debian version"; cat /etc/debian_version 2>/dev/null
echo "## kernel"; uname -r
${DATABASE_BY_FAMILY}if [ "$database" = dpkg ] && command -v dpkg-query >/dev/null 2>&1; then
  echo "## dpkg"
  dpkg-query -W -f '\${db:Status-Abbrev}\\t\${binary:Package}\\t\${Version}\\t\${Architecture}\\t\${source:Package}\\t\${source:Version}\\n' 2>/dev/null
  echo "status $?"
elif [ "$database" = apk ] && [ -r /lib/apk/db/installed ]; then
  echo "## apk"
  cat /lib/apk/db/installed
  echo "status $?"
elif [ "$database" = rpm ] && command -v rpm >/dev/null 2>&1; then
  echo "## rpm"
  rpm -qa --qf '%{NAME}\\t%{EPOCH}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n' 2>/dev/null
  echo "status $?"
fi
if command -v dnf >/dev/null 2>&1; then
  echo "## releasever"
  # "(none)" only when the file is absent; a file that cannot be read says so (Codex, K4 round 1).
  if [ -e /etc/dnf/vars/releasever ]; then cat /etc/dnf/vars/releasever 2>/dev/null || echo "(unreadable)"; else echo "(none)"; fi
  if command -v systemctl >/dev/null 2>&1; then
    echo "## dnf-automatic"
    echo "install-timer: $(systemctl is-active dnf-automatic-install.timer 2>/dev/null)"
    echo "timer: $(systemctl is-active dnf-automatic.timer 2>/dev/null)"
    # No file: dnf's default, which does not install. A file that cannot be read establishes nothing (Codex, K4 round 2).
    if [ ! -e /etc/dnf/automatic.conf ]; then echo "apply_updates: (absent)"
    elif [ -r /etc/dnf/automatic.conf ]; then echo "apply_updates: $(sed -n 's/^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*//p' /etc/dnf/automatic.conf | head -1)"
    else echo "apply_updates: (unreadable)"; fi
  fi
fi
echo "## end"
`;

/** The script ran to its end. */
export const packagesComplete = (result) => result.status === 0 && /^## end$/m.test(result.stdout);

const unquote = (value) => value.trim().replace(/^(['"])(.*)\1$/, "$2");

function sections(text, { blank = false } = {}) {
  const out = {};
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    const header = line.match(/^## (.+)$/);
    if (header) out[(current = header[1])] = [];
    else if (current && (blank || line !== "")) out[current].push(line);
  }
  return out;
}

/** The status line a list ends with, removed; null when there is none. */
function withStatus(lines) {
  const last = lines.at(-1);
  const status = last?.match(/^status (\d+)$/)?.[1];
  return { lines: status === undefined ? lines : lines.slice(0, -1), ok: status === "0" };
}

/** `/lib/apk/db/installed`: records of `X:value` lines, a blank line between (guide §6.4). Never `apk info -v`, whose names and versions both hold `-`. */
function apkRecords(raw) {
  const records = [];
  let current = {};
  for (const line of raw.split(/\r?\n/)) {
    if (line === "") {
      if (current.P) records.push(current);
      current = {};
    } else if (/^[A-Za-z]:/.test(line)) current[line[0]] = line.slice(2);
  }
  if (current.P) records.push(current);
  return records;
}

/**
 * The script's output as facts. `manager` null: no package database the
 * route reads. `listed` false: the listing failed, so the packages are not
 * known.
 */
export function parseHostPackages(text) {
  const part = sections(text);
  const release = {};
  for (const line of part.os ?? []) {
    const pair = line.match(/^(ID|VERSION_ID|PRETTY_NAME)=(.*)$/);
    if (pair) release[pair[1]] = unquote(pair[2]);
  }
  const kernel = (part.kernel?.[0] ?? "").trim();
  const facts = { os: { id: (release.ID ?? "").toLowerCase(), version_id: release.VERSION_ID ?? "", pretty: release.PRETTY_NAME ?? "", debian_version: (part["debian version"]?.[0] ?? "").trim() },
    kernel: /^[0-9A-Za-z._+-]{1,100}$/.test(kernel) ? kernel : null, manager: null, listed: false, packages: [], host_facts: /** @type {HostFacts} */ ({}) };
  facts.host_facts = hostFacts(part, facts.os);
  if (part.dpkg) {
    const { lines, ok } = withStatus(part.dpkg);
    facts.manager = "dpkg";
    facts.listed = ok;
    for (const line of lines) {
      const [status = "", binary = "", version = "", arch = "", source = "", sourceVersion = ""] = line.split("\t");
      // `ii`: installed; `rc` is a removed package whose configuration was left.
      if (!status.startsWith("ii") || !binary || !version) continue;
      facts.packages.push({ type: "deb", name: binary.split(":")[0], version, arch, source: source || null, source_version: sourceVersion || null });
    }
  } else if (part.apk) {
    const { ok } = withStatus(part.apk);
    facts.manager = "apk";
    facts.listed = ok;
    // The records need their blank lines, which `sections` drops unless asked; the status line is not a record's.
    const raw = sections(text, { blank: true }).apk.filter((line) => !/^status \d+$/.test(line));
    for (const record of apkRecords(raw.join("\n"))) {
      if (!record.V) continue;
      facts.packages.push({ type: "apk", name: record.P, version: record.V, arch: record.A ?? null, source: record.o ?? null, source_version: null });
    }
  } else if (part.rpm) {
    const { lines, ok } = withStatus(part.rpm);
    facts.manager = "rpm";
    facts.listed = ok;
    for (const line of lines) {
      const [name = "", epoch = "", version = "", arch = ""] = line.split("\t");
      if (!name || !version) continue;
      facts.packages.push({ type: "rpm", name, version, arch, epoch: epoch === "(none)" || epoch === "0" || epoch === "" ? null : epoch, source: null, source_version: null });
    }
  }
  return facts;
}

/** What `systemctl is-active` answers for a timer it could read; anything else establishes nothing. */
const TIMER_STATES = new Set(["active", "inactive", "failed", "activating", "deactivating"]);

/**
 * The host facts of guide §6.4, each only when its command gave a value, on
 * Amazon Linux 2023 only (the guide's hosts for these two). The builder's
 * `host_facts`, rule for rule; a value the commands could not establish is
 * left out, never guessed (Codex, K4 round 1).
 */
/** @typedef {{ os_release_lock?: string, auto_update?: "on" | "off" }} HostFacts */

/** @returns {HostFacts} */
function hostFacts(part, os) {
  /** @type {HostFacts} */
  const out = {};
  if (os.id !== "amzn" || !/^2023(?:\.|$)/.test(os.version_id)) return out;
  const release = (part.releasever?.[0] ?? "").trim();
  // "(none)": no lock file, so dnf follows the installed system-release package.
  if (/^(?:latest|\d{4}(?:\.\d+){0,2}|\(none\))$/.test(release)) out.os_release_lock = release === "(none)" ? "system-release" : release;
  if (part["dnf-automatic"]) {
    const seen = Object.fromEntries(part["dnf-automatic"].map((line) => {
      const at = line.indexOf(":");
      return at === -1 ? [line, ""] : [line.slice(0, at), line.slice(at + 1).trim()];
    }));
    // Each timer on its own (Codex, K4 round 6): `on` when either proves that updates install;
    // `off` only when both states are known and, for an active dnf-automatic.timer, its setting is too.
    const known = (state) => TIMER_STATES.has(state);
    const setting = seen.apply_updates ?? "";
    const applies = ["yes", "true", "1", "on"].includes(setting.toLowerCase());
    const install = seen["install-timer"] === "active";
    const checks = seen.timer === "active";
    if (install || (checks && applies)) out.auto_update = "on";
    else if (known(seen["install-timer"]) && known(seen.timer) && !(checks && setting === "(unreadable)")) out.auto_update = "off";
  }
  return out;
}

const enc = (value) => encodeURIComponent(value);

/** The `distro` qualifier's release: `VERSION_ID` (guide §6.4). */
const distroOf = (os) => `${os.id}-${os.version_id}`;

/** The purl namespace for an `os-release` ID where Syft writes another: a RHEL host is `pkg:rpm/redhat/…` (distribution plan §11). */
const PURL_VENDOR = { rhel: "redhat" };

/** One package's URL, as Syft and the builder write it. */
export function purlOf(pkg, os) {
  if (pkg.type === "rpm") {
    // The builder's form: arch, then epoch when set and not 0, then distro.
    // The version percent-encoded as for deb and apk: rpm allows `^` and `~`, which a purl must escape (Codex, K4 round 7).
    return `pkg:rpm/${Object.hasOwn(PURL_VENDOR, os.id) ? PURL_VENDOR[os.id] : os.id}/${enc(pkg.name)}@${enc(pkg.version)}?arch=${enc(pkg.arch ?? "")}${pkg.epoch ? `&epoch=${enc(pkg.epoch)}` : ""}&distro=${distroOf(os)}`;
  }
  const vendor = pkg.type === "apk" ? "alpine" : os.id;
  let qualifiers = `arch=${enc(pkg.arch ?? "")}&distro=${distroOf(os)}`;
  // `upstream` when the source differs, with its version when that differs too (guide §3.5 rule 7).
  if (pkg.source && (pkg.source !== pkg.name || (pkg.source_version && pkg.source_version !== pkg.version))) {
    qualifiers += `&upstream=${enc(pkg.source_version && pkg.source_version !== pkg.version ? `${pkg.source}@${pkg.source_version}` : pkg.source)}`;
  }
  return `pkg:${pkg.type}/${vendor}/${enc(pkg.name)}@${enc(pkg.version)}?${qualifiers}`;
}

/**
 * The operating system component's name and version, as guide §3.2 rule 8
 * names them: `amazonlinux 2023.12.20261102` (the release in PRETTY_NAME),
 * `debian 13.7` (from /etc/debian_version), else `VERSION_ID`.
 */
export function osComponent(os) {
  const name = os.id === "amzn" ? "amazonlinux" : os.id;
  const precise = os.id === "amzn" ? os.pretty.match(/(\d{4}(?:\.\d+)+)/)?.[1] : os.id === "debian" && /^\d+(?:\.\d+)*$/.test(os.debian_version) ? os.debian_version : null;
  return { name, version: precise ?? os.version_id };
}
