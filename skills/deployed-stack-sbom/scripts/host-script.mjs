/**
 * What a probe runs, as data (skill design §5.8 items 3 and 6): the fixed
 * script each host runs, the local commands, the list the person approves
 * and its hash, and the parser that turns the script's output into facts.
 * Pure; `probe.mjs` runs it, the tests read it.
 */

import { createHash } from "node:crypto";
import { AWS_COMMANDS } from "./aws-ecs.mjs";
import { DATABASE_BY_FAMILY, HOST_PACKAGES_SCRIPT } from "./host-packages.mjs";

/**
 * The script each host runs (design §5.8 item 3). Each line prints a
 * category, a count or a name the person gave: the `ID` and `VERSION_ID`
 * lines of /etc/os-release, read as text (sourcing it would run it; Codex,
 * K2b round 1), which package database exists, whether docker runs for this
 * user and is Docker, not Podman's shim, and for each running container its
 * name, its Compose project and service names and how many registry digests
 * its image has. The names are what the parts are matched by (design §14, identity);
 * no image name, no package and no value comes back. Nothing is written,
 * nothing installed, no sudo.
 */
export const HOST_SCRIPT = `set +e
echo "## os"; grep -E '^(ID|VERSION_ID)=' /etc/os-release 2>/dev/null
echo "## package manager"
${DATABASE_BY_FAMILY}if [ "$database" = dpkg ] && command -v dpkg-query >/dev/null 2>&1; then echo dpkg-query
elif [ "$database" = apk ] && [ -r /lib/apk/db/installed ]; then echo apk
elif [ "$database" = rpm ] && command -v rpm >/dev/null 2>&1; then echo rpm; fi
echo "## docker"
if command -v docker >/dev/null 2>&1 && docker --version 2>&1 | grep -qi podman; then echo podman-shim
elif command -v docker >/dev/null 2>&1; then
  out=$(docker info --format '{{.ServerVersion}}' 2>&1)
  if [ $? -eq 0 ]; then echo allowed; elif printf '%s' "$out" | grep -qi 'permission denied'; then echo denied; else echo not-running; fi
else echo absent; fi
echo "## podman"; command -v podman >/dev/null 2>&1 && echo present || echo absent
echo "## containers"
# Each command's failure is said, never read as "none" (Codex, K2b round 6): the listing's status first, then "?" for a digest count not read.
# Names and labels as JSON strings, a tab between: JSON has no raw tab or newline, so no label can split a line (Codex, K3 round 4).
ids=$(docker ps -q 2>/dev/null)
echo "status $?"
for id in $ids; do
  names=$(docker inspect --format '{{json .Name}}{{"\\t"}}{{json (index .Config.Labels "com.docker.compose.project")}}{{"\\t"}}{{json (index .Config.Labels "com.docker.compose.service")}}' "$id" 2>/dev/null)
  image=$(docker inspect --format '{{.Image}}' "$id" 2>/dev/null) && digests=$(docker image inspect --format '{{len .RepoDigests}}' "$image" 2>/dev/null) || digests='?'
  printf '%s\\t%s\\n' "$names" "\${digests:-?}"
done
echo "## outside"
if command -v snap >/dev/null 2>&1; then snap list 2>/dev/null | tail -n +2 | wc -l; else echo -; fi
ls -1 /opt 2>/dev/null | wc -l
ls -1 /usr/local/bin 2>/dev/null | wc -l
`;

/**
 * The script each host runs to collect its containers (design §5.7 route B,
 * guide §6.3 steps 1, 2, 4 and 5): for each running container, its names,
 * the image reference it was started from, the image's registry digests and
 * platform, its start command and two labels: who built it
 * (`org.opencontainers.image.source`) and from which commit
 * (`org.opencontainers.image.revision`). One `key=value` line each, the lists
 * and the labels as JSON, so no field can run into another. These do name images and
 * registries: they stay on this machine, in `.deployed-stack-sbom/parts/`,
 * and reach the agent only through the privacy check. Read-only, no sudo.
 */
export const COLLECT_SCRIPT = `set +e
ids=$(docker ps -q 2>/dev/null)
echo "status $?"
for id in $ids; do
  image=$(docker inspect --format '{{.Image}}' "$id" 2>/dev/null)
  echo "## container"
  echo "name=$(docker inspect --format '{{json .Name}}' "$id" 2>/dev/null)"
  echo "project=$(docker inspect --format '{{json (index .Config.Labels "com.docker.compose.project")}}' "$id" 2>/dev/null)"
  echo "service=$(docker inspect --format '{{json (index .Config.Labels "com.docker.compose.service")}}' "$id" 2>/dev/null)"
  echo "configured=$(docker inspect --format '{{json .Config.Image}}' "$id" 2>/dev/null)"
  echo "digests=$(docker image inspect --format '{{json .RepoDigests}}' "$image" 2>/dev/null)"
  echo "platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}{{if .Variant}}/{{.Variant}}{{end}}' "$image" 2>/dev/null)"
  echo "entrypoint=$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image" 2>/dev/null)"
  echo "cmd=$(docker image inspect --format '{{json .Config.Cmd}}' "$image" 2>/dev/null)"
  echo "source=$(docker image inspect --format '{{json (index .Config.Labels "org.opencontainers.image.source")}}' "$image" 2>/dev/null)"
  echo "revision=$(docker image inspect --format '{{json (index .Config.Labels "org.opencontainers.image.revision")}}' "$image" 2>/dev/null)"
done
`;

/** The commands run on this machine, as the list the person approves names them. */
export const LOCAL_COMMANDS = ["node scripts/detect.mjs <repository> --json (reads the repository's files)", "syft version (the installed Syft, if there is one)", "node scripts/syft.mjs --download, only when no Syft is here at the tested version and only after its own yes: an https download of the pinned Syft release archive for this machine, checked against its SHA-256, then tar -xzf to unpack only the syft program into deployed-stack-sbom/syft/<version>/ in your cache folder", "ssh -G <alias>, and ssh -G <a random name> to tell a Host entry from a wildcard, for a host named by an alias (read your ssh configuration; connect nowhere)", "ssh -o BatchMode=yes -o ConnectTimeout=10 <alias or [user@]host> sh -s, with each script below", "sh -s with each script below, for a host that is this machine",
  "syft scan registry:<image>@<digest> --platform <os/arch> -q -o cyclonedx-json=<file in .deployed-stack-sbom/parts/> (and -o syft-json=<file there> for an image you build: its history and layers), for each container to collect (reads the image from its registry with the login this machine holds). The installed Syft, or the copy the skill downloaded with your yes to deployed-stack-sbom/syft/<version>/ in your cache folder, checked against its pinned SHA-256 before each use",
  "git show <revision>:<Dockerfile> in the repository, for each image you build, to read the base it was built on and its steps",
  "docker buildx imagetools inspect <base> --format '{{json .Image}}', for each image you build: whether its base has ONBUILD steps (reads the base's config from its registry; pulls nothing)",
  "git config --get remote.origin.url in the repository, to compare with each image's source label",
  "git show <commit>: in the repository, to check that this checkout has the commit; then git show <commit>:<lockfile>: an application's lockfile at its live commit, and the lockfile of an app an image bundles, at the commit the image names"];

/**
 * The list, as printed, and its hash: what the person approves. The hosts are
 * part of it, so an approval covers these aliases only: a host added later is
 * asked about again (Codex, K2b round 1).
 *
 * An app instance with a container on ECS adds its AWS profiles and the
 * AWS calls (amendment 2026-12-04 §3.4); one with none has the list, and the
 * hash, it had before route J.
 *
 * @param hosts the hosts it will reach: each one's alias or `[user@]host`, or "this machine"
 * @param aws the AWS targets it will read: each one's profile and region, and its stack, service or schedule (`awsLabel`)
 */
export function commandList(hosts = [], aws = []) {
  const reached = [...new Set(hosts)].sort();
  const profiles = [...new Set(aws)].sort();
  const text = [
    `Hosts: ${reached.length > 0 ? reached.join(", ") : "none"}`,
    ...(profiles.length > 0 ? [`AWS: ${profiles.join(", ")}`] : []),
    "",
    "On this machine:", ...LOCAL_COMMANDS.map((line) => `  ${line}`),
    "",
    "On each host, to check it (read-only, no sudo, nothing written):", ...HOST_SCRIPT.trimEnd().split("\n").map((line) => `  ${line}`),
    "",
    "On each host, to collect its containers (read-only, no sudo, nothing written):", ...COLLECT_SCRIPT.trimEnd().split("\n").map((line) => `  ${line}`),
    "",
    "On each host, to collect its own packages (read-only, no sudo, nothing written):", ...HOST_PACKAGES_SCRIPT.trimEnd().split("\n").map((line) => `  ${line}`),
    ...(profiles.length > 0 ? ["", "With each AWS profile, for a container on ECS (describe, get and list calls only; nothing changed in AWS):", ...AWS_COMMANDS.map((line) => `  ${line}`),
      "  syft scan registry:<image>@<digest> --platform <os/arch> -q -o cyclonedx-json=<file in .deployed-stack-sbom/parts/> -o syft-json=<file there>, with the registry token in its environment for an image in ECR (the installed Syft, or the downloaded copy)"] : []),
  ].join("\n");
  return { text, hash: createHash("sha256").update(text).digest("hex") };
}

/** The host script's output, as facts. Lines it does not expect are ignored. */
export function parseHostOutput(text) {
  const sections = {};
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    const header = line.match(/^## (.+)$/);
    if (header) {
      current = header[1];
      sections[current] = [];
    } else if (current && line.trim() !== "") sections[current].push(line);
  }
  const release = {};
  for (const line of sections.os ?? []) {
    const pair = line.match(/^(ID|VERSION_ID)=(.*)$/);
    if (pair) release[pair[1]] = pair[2].trim().replace(/^(['"])(.*)\1$/, "$2");
  }
  const id = release.ID ?? "";
  const version = release.VERSION_ID ?? "";
  const raw = sections.docker?.[0];
  // Podman's docker shim answers docker commands: it is Podman, which has no route yet.
  const shim = raw === "podman-shim";
  const docker = shim ? "absent" : raw;
  const counts = (sections.outside ?? []).map((line) => line.trim());
  const number = (value) => (/^\d+$/.test(value ?? "") ? Number(value) : null);
  return {
    probed: sections.os !== undefined,
    os: id ? { id: id.toLowerCase(), version } : null,
    package_manager: sections["package manager"]?.[0] ?? null,
    docker: docker === "absent" ? "absent" : docker ? "present" : undefined,
    docker_without_sudo: docker === "allowed" ? true : docker === "denied" ? false : docker === "absent" ? undefined : null,
    docker_running: docker === "not-running" ? false : docker === "allowed" ? true : null,
    podman: shim || sections.podman?.[0] === "present",
    // The listing's own status: anything but 0 means the containers are not known.
    containers_listed: (sections.containers ?? []).find((line) => line.startsWith("status "))?.slice(7) === "0",
    containers: (sections.containers ?? []).filter((line) => !line.startsWith("status ")).map((line) => {
      const fields = line.split("\t");
      const [name, project, service] = fields.slice(0, 3).map(jsonText);
      return { name: name.replace(/^\//, ""), project, service, digests: number(fields[3]) };
    }),
    outside: { snaps: number(counts[0]), opt: number(counts[1]), usr_local_bin: number(counts[2]) },
  };
}

/** A JSON string from the script, or "" for anything else. */
function jsonText(value) {
  try {
    const parsed = JSON.parse(value ?? "");
    return typeof parsed === "string" ? parsed : "";
  } catch {
    return "";
  }
}

/** A JSON value from the script, or null: `<no value>` and an empty line are none. */
function jsonOrNull(text) {
  if (!text || text === "<no value>" || text === "null") return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** The collection script's output: whether the listing ran, and each container's facts. */
export function parseCollectOutput(text) {
  const containers = [];
  let listed = null;
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("status ")) listed = line.slice(7).trim() === "0";
    else if (line === "## container") containers.push((current = {}));
    else if (current) {
      const at = line.indexOf("=");
      if (at > 0) current[line.slice(0, at)] = line.slice(at + 1);
    }
  }
  // Labels come as JSON, so a newline in one cannot start a line of its own (Codex, K3 round 3).
  const label = (value) => {
    const parsed = jsonOrNull(value);
    return typeof parsed === "string" && parsed.trim() !== "" ? parsed : null;
  };
  return {
    listed,
    containers: containers.map((entry) => {
      const digests = jsonOrNull(entry.digests);
      const entrypoint = jsonOrNull(entry.entrypoint);
      const cmd = jsonOrNull(entry.cmd);
      return {
        name: jsonText(entry.name).replace(/^\//, ""),
        project: jsonText(entry.project),
        service: jsonText(entry.service),
        configured: jsonText(entry.configured),
        digests: Array.isArray(digests) ? digests.filter((digest) => typeof digest === "string") : null,
        platform: /^[a-z0-9]+\/[a-z0-9_]+(?:\/[a-z0-9]+)?$/.test(entry.platform ?? "") ? entry.platform : null,
        entrypoint: Array.isArray(entrypoint) && entrypoint.every((word) => typeof word === "string") ? entrypoint : entrypoint === null ? [] : null,
        cmd: Array.isArray(cmd) && cmd.every((word) => typeof word === "string") ? cmd : cmd === null ? [] : null,
        source: label(entry.source),
        revision: label(entry.revision),
      };
    }),
  };
}
