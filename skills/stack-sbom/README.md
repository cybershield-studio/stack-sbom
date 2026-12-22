# stack-sbom

An agent skill that makes a CycloneDX SBOM (software bill of materials) of
what you actually run: the server, its containers and your app. Then it can
check that file for known vulnerabilities, on your machine with Grype or with
AppSec Watch. It can also check an SBOM you already have.

You talk to your coding agent, and the agent runs the scripts in this
folder. Try one of these:

- "Make an SBOM of the deployed stack."
- "Make an SBOM of this repo. It isn't deployed yet."
- "Check this SBOM file: `<path>`."

To install it, see [Install](#install).

## What happens on a first run

1. **It reads your repo.** Compose files, Dockerfiles, lockfiles and
   platform files such as `vercel.json` show what you probably run. It never
   reads a `.env` file.
2. **It picks one place to start,** production if your files show it, and
   asks what they can't answer. For a Compose stack that is one question:
   which host?
3. **It asks you to approve the commands.** Nothing runs on your servers
   before that. See [What it runs](#what-it-runs).
4. **It collects the packages and writes one CycloneDX file.** If it
   couldn't read a part, the file says "not collected" and why.
5. **It checks the file,** including for private IP addresses, internal host
   names and values that look like secrets. You see where each one is and
   what kind it is, never the value.
6. **It asks how you want to check for vulnerabilities:** with
   [AppSec Watch](https://cybershieldstudio.com/appsec), every day, or
   [here with Grype](#check-for-vulnerabilities-on-your-machine), once. Or
   just keep the file.

Your answers are saved in `.stack-sbom/stack.json` in your repo, so the next
run asks only about what changed.

The skill calls each place you deploy to a *deployment target*: a host and
everything on it, an app on a platform, or an Amazon ECS service. Each one
gets its own SBOM, and becomes one asset if you upload it. After the first,
the skill offers the others it found.

## What it can read

| What you run | What it reads | What it needs |
|---|---|---|
| A Linux server | The packages in its dpkg, apk or rpm database | SSH to the server |
| Containers on a Docker host | Each running image, by digest, from its registry | Docker usable without `sudo` on that host, and a login to any private registry |
| Containers on Amazon ECS | The image each task runs, or will start next | The AWS CLI, signed in to a profile that can read the service. Use a read-only one |
| An app on Vercel, Netlify or a similar platform | Its npm or pnpm lockfile, at the commit that is live | That commit |
| An app run from source on a server | Its npm or pnpm lockfile, on that server | The folder it runs from |
| Docker Desktop, or an image built on this machine | The running containers. An image with no registry digest is saved to a file, read and removed, after you say yes | Docker |
| A release file: a program, `.zip`, `.tar.gz` or `.tgz` | Its contents, checked against the release's checksum file if it has one. Nothing in it is run | A clean checkout at the release's tag, and the file's path or https address |
| A repo that isn't deployed | Its npm or pnpm lockfiles, at the current commit | Nothing else |

A lockfile lists what was declared, not what is installed. For a deployed
stack, the running image is the better evidence, so the skill reads that
first and falls back to a release file, then to the source.

For an image you build, the file can also say which packages came from the
base image and which from your own Dockerfile steps. That tells you whether
to fix a vulnerability with a new base image or a change of your own. It
needs Docker with buildx, and it is left out when the image's history
doesn't match your Dockerfile. If your build bundles npm packages into its
own files, Syft can't see them: tell the skill, and it adds them from the
app's lockfile.

### What it can't read yet

- Lockfiles other than npm's and pnpm's
- An image built on a remote host that was never pushed to a registry
- Podman and Windows containers
- Cloud Run and other cloud container services, apart from ECS
- A platform that runs your Dockerfile, such as Fly.io, Render or Railway

For a part it can't collect, it can write a short gap report with no names
or addresses in it. Email it to us if you want that part supported. The
skill doesn't send it.

## What it runs

Before it touches a server, the skill makes a list of the commands and asks
you to approve it. To read the whole list, say "show the full list first",
or run this once your answers are saved:

```bash
node scripts/probe.mjs <repository> --target <name> --dry-run
```

Your approval covers that exact list and those hosts. If a new version of
the skill changes the list, it asks again.

**On each server**, over your own SSH, with no `sudo` and nothing written:

- `cat`, `grep` and `uname` for the OS release and kernel
- `dpkg-query`, `rpm -qa`, or the apk database file, for the package list
- `docker ps`, `docker info`, `docker inspect` and `docker image inspect`
  for each running container's name, image, labels and start command
- `systemctl is-active` and the dnf settings files, for automatic updates
- For an app run from source, a search for its lockfile, then `cat`

**On your machine:** `git` to read the repo, `ssh`, `syft` to read each
image, and `docker buildx imagetools inspect` to read a base image's config.

**In AWS, for ECS only:** describe, get and list calls. It never asks for
environment variables or secrets. The skill can't limit what your AWS
profile is allowed to do, which is why we suggest a read-only one.

Grype and the upload are not on that list. Each has its own question.

## What leaves your machine

The skill sends no telemetry, and nothing goes to AppSec Watch unless you
upload. It does download:

- each image, from its registry
- Syft, if you don't have it and say yes: about 30 MB, checked against a
  pinned SHA-256
- Grype's vulnerability database, if you pick Grype: about 220 MB, and 3.5 GB
  on disk
- Grype, if you don't have it and say yes: its Docker image (about 90 MB) if
  Docker is running, or else the program itself (about 30 MB), checked
  against a pinned SHA-256
- a release file, if you give an address and say yes

The downloaded programs and the database go in `stack-sbom/` in your cache
folder (`~/Library/Caches` on a Mac, `~/.cache` on Linux). Docker keeps the
Grype image itself. Everything else it writes
stays in `.stack-sbom/` in your repo.

## Upload to AppSec Watch

This is optional. AppSec Watch compares the file with new advisories every
day. The first upload creates an asset, and later ones update it.

You need a token. In AppSec Watch Settings, under API access, make one that
is "Upload only". Then store it from your own terminal, never in the chat.
On a Mac:

```bash
security add-generic-password -U -s appsec-watch-token -a https://cybershieldstudio.com -w
```

It asks for the token at a hidden prompt. On Linux, the first upload prints
the matching `secret-tool` line. `APPSEC_WATCH_TOKEN` in the environment also
works, and is used first.

The upload stops if the file has possible private data you haven't looked
at, or if a part that had packages last time has none now.

To try it without a token, upload the file to the free check in your
browser. It keeps nothing.

## Check for vulnerabilities on your machine

This is built in. Choose Grype when the skill asks, and it does the rest: it
prepares the file, runs [Grype](https://github.com/anchore/grype) on each
part, and opens a report in your browser. You don't need to know any Grype
commands.

The report lists each vulnerable package, how severe the vulnerability is and
which version fixes it. You can filter it to the ones known to be exploited.
Your package list and the report stay on your machine.

You don't need to install Grype. If you don't have it, the skill runs it in
Docker. If Docker isn't running either, it offers to download Grype to your
cache folder. It asks before each of these, and the first check also downloads
the vulnerability database. On Windows there is no Grype download, so you need
Docker or Grype there.

A Grype check covers what is known today. Run it again to catch new
advisories, or use AppSec Watch, which checks every day.

## Use another tool

Ask for the standard copy: one plain CycloneDX file for each part, without
our own `cybershield:*` properties or the private values. It is still a list
of everything you run, so be careful who gets it.

## Keep it current

An SBOM is out of date after the next deploy. Add this line to the end of
your deploy script:

```bash
sh <path to the skill>/assets/deploy-hook.sh <repository> --target <name>
```

It repeats the run from your saved answers and asks nothing. It never fails
the deploy.

- **To let it upload,** tell the skill not to ask before each upload, and
  give it a token as described above.
- **For an app on a platform,** add `--commit <unit>=<commit>`, with the
  commit the deploy serves.
- **For server updates between deploys,** run the same line from cron or
  launchd.
- **For an app alone on GitHub,** use `assets/github-action.yml`.

It stops and waits for you when the command list has changed or the privacy
check finds something. When a part has lost all its packages, it doesn't
upload.

## Check a file you already have

Give the agent the path of any CycloneDX JSON file. It tells you:

- whether AppSec Watch would accept it, and if not, why
- the hosts, images and apps in it, with their package counts
- which packages AppSec Watch would compare, and which it wouldn't
- where it holds private data

This is the same reader the upload uses, so you get the same answer. It runs
on your machine and sends nothing.

## Requirements

- Node.js 24 or later. There is nothing to `npm install`.
- [Syft](https://github.com/anchore/syft) 1.55.0 or later, for containers and
  release files. On macOS and Linux, the skill offers to download it.
- SSH access, for a server or its containers
- The AWS CLI, for ECS
- Optional: Docker with buildx, for the base image facts
- Room for 3.5 GB on disk, for the vulnerability check on your machine. On
  Windows, also Docker or [Grype](https://github.com/anchore/grype) 0.121.3 or
  later.

## Install

In Claude Code, the plugin is the easy way. Run these one per message:

```
/plugin marketplace add cybershield-studio/stack-sbom
```

```
/plugin install stack-sbom@stack-sbom
```

For another agent, or to install by hand, copy or link this folder to:

| Agent | Folder |
|---|---|
| Claude Code | `~/.claude/skills/stack-sbom/` |
| Codex | `~/.codex/skills/stack-sbom/` |
| Antigravity | `~/.gemini/config/skills/stack-sbom/` |
| OpenCode | `~/.config/opencode/skills/stack-sbom/` (it also reads `~/.claude/skills/`) |

Then start a new session.

## Run the scripts yourself

You don't need the agent. From this folder, in the order a run uses them:

```bash
node scripts/detect.mjs <repository>     # what does the repo say runs?
node scripts/answers.mjs show <repository>
node scripts/answers.mjs save <repository> --from <draft.json>
node scripts/syft.mjs --status           # which Syft runs here, or the download it offers
node scripts/syft.mjs --download
node scripts/probe.mjs <repository> --target <name> --dry-run          # prints the list and its hash
node scripts/probe.mjs <repository> --target <name> --approved <hash>
node scripts/steps.mjs <repository> --target <name>                    # nothing runs? what to read instead
node scripts/release-artifact.mjs <repository> --status                # is a release file an option?
node scripts/gap-report.mjs <repository> --target <name>
node scripts/collect.mjs <repository> --target <name> --approved <hash>
node scripts/build.mjs <repository> --target <name>
node scripts/check.mjs <file>            # would AppSec Watch accept it?
node scripts/privacy.mjs <file>          # does it hold private data?
node scripts/privacy.mjs <file> --write-minimised <new-file>
node scripts/grype.mjs <repository> --target <name> --status           # what Grype needs; runs no scan
node scripts/grype.mjs <repository> --target <name>
node scripts/export.mjs <repository> --target <name>                   # the standard copy
node scripts/upload.mjs <repository> --target <name> --yes
node scripts/repeat.mjs <repository> --target <name>                   # all of it, from your saved answers
```

Every script takes `--json`.

### Exit codes

Exit code 2 is a usage or read error in every script. For `probe`,
`collect`, `build`, `gap-report` and `upload` it also means an earlier step
is missing, such as an approval or a current file.

| Script | 0 | 1 |
|---|---|---|
| `detect.mjs` | Something found | Nothing found |
| `answers.mjs` | Shown or saved | None saved, or not valid |
| `syft.mjs` | Syft can run, or `--status` | The download failed |
| `probe.mjs` | Every part can be collected | A part can't be, or a running container is in no saved answer |
| `steps.mjs` | The next step is printed | |
| `release-artifact.mjs` | File taken, or its size shown before your yes | Refused, such as a checksum mismatch |
| `gap-report.mjs` | Written | Nothing to report |
| `collect.mjs` | Every part collected or left out on purpose | A part not collected |
| `build.mjs` | Written | Nothing was collected, so no file |
| `check.mjs` | Accepted | Refused |
| `privacy.mjs` | Nothing found | Something found |
| `grype.mjs` | Every part scanned, or `--status` | A part failed, Grype's download failed, or the standard copy was refused |
| `export.mjs` | Written | Refused, nothing written |
| `upload.mjs` | Accepted | Not sent, or refused |
| `repeat.mjs` | Everything done | A step stopped, or a part was not collected |

Two special cases:

- `grype.mjs` exits 3 when it needs your yes first: `--docker` to run Grype
  from its image, `--download-grype` to download Grype and its database, or
  `--download` for the database alone.
- `collect.mjs` exits 2 while a container of an ECS task is in no saved
  answer, or a host's containers couldn't be listed. To go on without one,
  add `--not-covered <name>`, with the name the probe printed. A running
  container on a host can't be skipped this way: save it as a unit.

## Other files here

| File | What it is |
|---|---|
| `SKILL.md` | The instructions the agent follows |
| `references/questions.md` | Every question the agent can ask, and the answers it takes |
| `references/coverage.md` | What AppSec Watch compares today |
| `references/privacy.md` | What the privacy check looks for |
| `routes.json` | Each kind of part, how it is read, and the checks it needs |
| `CHANGELOG.md` | What changed in each release |

`scripts/reader.mjs`, `scripts/yaml.mjs` and `references/coverage.md` are
generated. Don't edit them. `yaml.mjs` is the
[`yaml`](https://github.com/eemeli/yaml) package (ISC licence).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
