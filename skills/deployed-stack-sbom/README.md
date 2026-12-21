# deployed-stack-sbom

An agent skill that checks a CycloneDX SBOM (software bill of materials)
before you upload it to [AppSec Watch](https://cybershieldstudio.com) by
CyberShield Studio.

## What works today

**Describe your stack.** Ask your coding agent to make an SBOM of your
deployed stack. The skill reads your repository's files (Compose files,
Dockerfiles, lockfiles, platform files) and proposes the parts: a host, its
containers, the application. It asks you what no file can say: where each
part runs, whether the internet can reach each container and application,
and whether you build each image.
It saves your answers in `.deployed-stack-sbom/stack.json` in your
repository. The next run reuses them and asks only what is still open, or
what changed in the repository. It never reads a `.env` file or the
value of an environment variable.

**Start with one deployment target.** A deployment target is one place
you deploy to, with
everything that runs there, read through one way in: a host and its
containers, an application on a platform such as Vercel, or a container
service such as Amazon ECS. Each deployment target is one asset in AppSec
Watch. A first run finishes one, your production one if the files show it,
and shows you its result. On a repository with one Compose file it asks one
thing before anything runs: which host. It asks your yes before it runs
anything on your hosts and before anything leaves your machine. Everything
else starts from a default it tells you once, such as who builds each
image. Afterwards it offers, in one line, the other deployment targets
your files show.

**The deployment target decides what is in it.** A unit belongs to the
deployment target it runs on; nobody groups units by hand. The skill reads
your files for clues to each deployment target: each Compose service (a candidate: the host says which run), a
platform file (`vercel.json`, `netlify.toml`, `wrangler.toml`, and a
linked `.vercel/project.json` or `.netlify/state.json`), an ECS task
definition file, a Dokku or Heroku git remote, and each image built from a
Dockerfile that no file deploys ("built here, deployed where?"). A clue
proposes; a probe confirms; you decide. On a host, the units are made from
what the host lists running, by Compose project and service, before the
first collection: a declared service that does not run is said, and a
running container no file declares is offered. On ECS, they are made from
the deployed task's containers, a sidecar included. Each saved unit
remembers the detected unit it came from. On later runs the
skill says only what changed: a unit in no saved deployment target yet (it asks once:
add it, not now, or not mine), a unit that may be one you saved (it asks),
or a saved unit whose file is gone (said once; nothing is removed). It also
says what it doubts, and still lists it: a Compose file that looks like one
for tests or local development comes last, with the reason; Compose files
that look like alternative ways to run one stack are named together, with
what each one adds, and you are asked once which of them you run; a lockfile that may belong to a build's
tooling, not your application, is said to be; and a Windows container is
listed with no route, since Windows containers are not collected. An image
on Amazon ECS is read with your own AWS profile, by fixed, read-only AWS CLI
calls you approve: they say which image a task runs, or which one ECS starts
next, and Syft reads that image from ECR with a token the AWS CLI gives for
that one read. A platform file that runs your image (Fly.io, Render or
Railway from a Dockerfile, `heroku.yml`), and an image on another cloud
container service, such as Cloud Run, are found but cannot be collected
yet. Source you clone on a VM and run there is an application on that host:
its lockfile is read at the commit checked out there, and the host's own
packages over ssh. The machine the skill runs on gives a unit of its own
only when you say it is the stack's server; a Mac never does, and its
containers are still read when Docker answers there. When nothing of the
stack runs, the skill goes on in one order: a release artifact, then the
source, read from the lockfiles at the checkout's commit; a file made
from the source alone says that the program itself is not listed. An image
built on that machine has no registry digest: with your yes, after its
size is shown, Docker saves it to a file in the work folder, Syft reads
the file, and the skill removes it. A program found with no version is
named, with "version unknown, not compared", and a release artifact is
offered for it. A
release artifact is a file a project publishes for a tag. The skill
offers it only for a clean checkout exactly at that tag. You name the
file, by its path or by an https address; the skill downloads only after
your yes for that address, checks the file against the release's checksum
file, and unpacks it with its own reader, which refuses a path that
leaves the folder, a link and a device file. Syft then reads it. Nothing
of a release is ever run. The skill never reads anything of yours outside the
repository, such as your ssh configuration, and never prints a git remote's
user, password or query.

**Check each part.** With your approval of a printed command list, the skill
runs fixed, read-only probes here and over your own ssh: the host's release
and package database, whether Docker runs without `sudo`, which containers
run and whether their images have a registry digest. No `sudo`, nothing
written on the host. It then says, for each part, whether it can be
collected, and why not. For a part it cannot collect, it writes a short gap
report in coarse terms (no names, no addresses) that you may email to us,
or not.

**Check a file.** Give your coding agent the path of a CycloneDX JSON file,
and ask it to check the file. The skill runs two scripts on your machine and
shows you:

- whether AppSec Watch would accept the file, and why not when it would not;
- the units in the file (hosts, container images, applications), with their
  operating system and package count;
- which packages AppSec Watch will compare against its advisories, and which
  it will not;
- any private data in the file: private IP addresses, internal host names and
  values that look like secrets. The scripts give the place in the file and
  the kind of thing found, never the value.

The check is the AppSec Watch reader itself, bundled into
`scripts/reader.mjs`. The answer on your machine is the answer the upload
gives. A file over 4 MB is first made smaller the way the upload makes it
smaller, so the counts are the same.

The scripts send no inventory and no telemetry anywhere, and the skill
installs nothing. To collect containers, Syft reads each image from its
registry. With no Syft installed, the skill offers to download it once, and
only on your yes: about 30 MB (about 90 MB on disk), the tested version,
checked against the SHA-256 the skill pins and kept in
`deployed-stack-sbom/syft/` in your cache folder, never on a system path.
When the person picks Grype after the build, Grype downloads its
vulnerability database (about 220 MB, 3.5 GB on disk once unpacked), and,
in Docker, its image (about 90 MB). Nothing else is downloaded.

**Collect the hosts and containers, and make the file.** With the same
approval, the skill lists each host's own packages from its package database
(dpkg, apk or rpm) with its release, kernel and, on Amazon Linux 2023, its
dnf update settings. It asks each host which images its containers run, then
Syft, on your machine, reads each image from its registry by the digest that
runs, with the registry login your machine already holds. It merges everything into one
CycloneDX file, with each part's facts (exposure, who builds the image, the
image's base, its start command), then checks it as above. A part it could
not collect is in the file as "not collected", with the reason.

**Upload it, if you want.** With your yes, the skill uploads the file to
AppSec Watch: as a new asset the first time, as an update of that asset
after. It needs a token: make it "Upload only" under API access in AppSec
Watch Settings, since the skill only uploads. Store it once, in your own
terminal, never in the chat: the first upload without one prints the line
to run, and that line asks for the token at a hidden prompt. On a Mac:

```bash
security add-generic-password -U -s appsec-watch-token -a https://cybershieldstudio.com -w
```

On Linux, the line uses `secret-tool` (the Secret Service). The token is
kept in your system's secret store, for that AppSec Watch address only, and
only the upload script reads it. `APPSEC_WATCH_TOKEN` in the environment
works too, and is read first. It does not
send a file with privacy hits you have not looked at, or one that lost the
packages of a part the last upload had, unless you say so.

**Or check it another way.** When the file is ready, the skill asks
whether you want it checked: by AppSec Watch (uploaded with a token, or
once in your browser with its free check, which keeps nothing), here by
Grype, or not at all. Grype runs here and sends nothing of yours: it
downloads its vulnerability database (about 220 MB, 3.5 GB on disk once
unpacked) and matches locally. The skill says so before you choose, when
the database is not here yet, and asks before the download. Without Grype but with Docker, the skill offers to run
Grype once from its publisher's image, pinned by digest, after you say yes;
its database is kept once for all your repositories, in
`deployed-stack-sbom/grype-db/` in your cache folder (`~/Library/Caches` on
a Mac, `~/.cache` on Linux), the one place the skill writes outside your
repository's `.deployed-stack-sbom/`.
For Grype or any other tool it writes a standard
copy: one plain CycloneDX file for each part, with no `cybershield:*`
property and no private value (`scripts/export.mjs`). The package list in
it is still sensitive; the skill never sends it anywhere.

An application on a platform (Vercel, Netlify and the like) is read from its
npm or pnpm lockfile at the commit the platform serves, and an image that
compiles its npm packages into its own files gets its lockfile's packages
too.

For an image you build, the file also says which layers came from its base
image and which from a step of your Dockerfile, and which layer added each
package. AppSec Watch then says whether a fix is a new base image or a
change to your own step. The skill writes these facts only when the image's
history matches your Dockerfile at the commit that built it. It reads the
base image's config from its registry with `docker buildx imagetools
inspect` (nothing is pulled), to check that the base has no `ONBUILD`
steps and that its layers are your image's first layers. Without Docker
here, the file has no layer facts and says why. When the base's tag names
a newer build than the one your image was built on, the file has no layer
facts until you rebuild the image.

## What does not work yet

Lockfiles other than npm's and pnpm's, and images built on a host you
reach over ssh that have no registry digest. Such an image on this
machine is read (see above).

## Repeat after a deploy

After a first run with the skill, one line at the end of your own deploy
script keeps the file current:

```bash
sh <path to the skill>/assets/deploy-hook.sh <repository> --target <name>
```

It runs every step from your saved answers, with the command list you
approved, and asks nothing. It uploads only when you saved "do not ask
before each upload" (`stop_before_upload: false`), with
`APPSEC_WATCH_TOKEN` set where the deploy runs (or the token in the
secret store, when the deploy runs on your own machine): make that token
"Upload only". When you chose Grype or the files, it also writes the
standard copy; it never runs Grype. It stops, and keeps the file, when the list changed with a new
version of the skill, when the privacy check finds something, or when a
part the last upload held has no packages now: each of those needs you. It
never fails the deploy. For an application on a platform, add
`--commit <unit>=<commit>` with the commit the deploy serves. The same line
in cron or launchd catches the host's own package updates between deploys.
`assets/github-action.yml` is the same for an application alone, on a push
to the production branch.

## Requirements

Node.js 24 or later. The scripts use Node's standard library, and one
parser that travels inside the skill: `scripts/yaml.mjs` is the `yaml`
package (ISC), bundled unchanged, to read Compose files as Docker reads
them. Nothing is installed. To
collect containers: [Syft](https://github.com/anchore/syft) 1.55.0 or newer
on your machine, or, on macOS and Linux, the copy the skill downloads with
your yes (on Windows, install Syft); ssh to each host with your own configuration, and a login
to each private registry the images come from. For the layer facts of an
image you build: Docker with buildx on your machine (optional). To check
the file here with Grype: [Grype](https://github.com/anchore/grype) 0.121.3
or newer, or Docker (optional).

## Install

The skill is a plain folder. Copy or link this folder into the skills folder
of your coding agent:

| Agent | Folder for all projects |
|---|---|
| Claude Code | `~/.claude/skills/deployed-stack-sbom/` |
| Codex | `~/.codex/skills/deployed-stack-sbom/` |
| Antigravity | `~/.gemini/config/skills/deployed-stack-sbom/` |
| OpenCode | `~/.config/opencode/skills/deployed-stack-sbom/` (it also reads `~/.claude/skills/`) |

For example, for Claude Code:

```bash
cp -R deployed-stack-sbom ~/.claude/skills/
```

Then start a new session and ask: "check this SBOM file: <path>".

## Run the scripts yourself

From this folder:

```bash
node scripts/detect.mjs <repository>     # what does the repository say runs?
node scripts/answers.mjs show <repository>
node scripts/answers.mjs save <repository> --from <draft.json>
node scripts/syft.mjs --status           # which Syft runs here, or the download it offers
node scripts/syft.mjs --download         # the download, after your yes
node scripts/probe.mjs <repository> --target <name> --dry-run
node scripts/probe.mjs <repository> --target <name> --approved <hash>
node scripts/gap-report.mjs <repository> --target <name>
node scripts/collect.mjs <repository> --target <name> --approved <hash> [--not-covered <name>]...
node scripts/build.mjs <repository> --target <name>
node scripts/upload.mjs <repository> --target <name> --yes
node scripts/export.mjs <repository> --target <name>   # the standard copy, for other tools
node scripts/grype.mjs <repository> --target <name> --status   # what Grype needs here; runs nothing
node scripts/grype.mjs <repository> --target <name>    # Grype on the standard copy, here
node scripts/check.mjs <file>            # would AppSec Watch accept it?
node scripts/privacy.mjs <file>          # does it carry private data?
node scripts/privacy.mjs <file> --write-minimised <new-file>
```

Each script takes `--json` for output another script can read.

| Script | 0 | 1 | 2 |
|---|---|---|---|
| `detect.mjs` | something found | nothing found | usage or read error |
| `answers.mjs` | shown or saved | none saved, saved answers not valid, or the draft refused | usage or read error |
| `syft.mjs` | Syft can run here (or `--status`) | the download failed | usage error, or no download for this machine |
| `probe.mjs` | every part supported, a provisional one included (its last check runs when collecting) | a part not supported or supported in part; a host's containers not listed, a running container no unit names, or a unit two Compose projects run | usage error, list not approved, or no saved answers |
| `gap-report.mjs` | written | every part supported: nothing to report | usage error, or no probe record |
| `collect.mjs` | every host and container collected | a host or a container not collected | usage error, list not approved, no current probe, or the running units not settled (a declined container of an ECS task, or a host whose containers could not be listed, takes `--not-covered <name>`, the person's word, one for each, or the same name saved on their yes as the unit's `not_covered`, which a repeat takes too, said each run, and said as stale when the probe no longer leaves it; a running container on a host, or a unit two projects run, never does) |
| `build.mjs` | written | nothing collected: no file, offer the gap report | usage error, or no current collection |
| `upload.mjs` | accepted | not sent (no token, privacy hits, a part lost) or refused | usage error, or no current file |
| `export.mjs` | written and checked | a check refused it: nothing written | usage or read error |
| `grype.mjs` | every part read | Grype failed on a part, or the export refused | usage error, Grype too old, or neither Grype nor Docker; 3: ask first, before the database download (`--download`) or before Docker (`--docker`) |
| `repeat.mjs` | built, and the standard copy written and the file uploaded when the saved answers say so | stopped: the list changed, or a step stopped; or the standard copy not written | usage error |
| `check.mjs` | accepted | refused | usage or read error |
| `privacy.mjs` | nothing found | something found | usage or read error |

## Files

| File | What it is |
|---|---|
| `SKILL.md` | The instructions the agent follows |
| `scripts/detect.mjs` | Reads the repository and proposes the parts of the stack |
| `scripts/answers.mjs` | Shows and saves your answers |
| `scripts/questions.mjs` | The values each answer may take |
| `scripts/probe.mjs` | Runs the approved probes and prints the plan |
| `scripts/host-script.mjs` | The fixed script each host runs, and the approved list's hash |
| `scripts/capability.mjs` | Decides, from the probe facts and `routes.json`, what can be collected |
| `scripts/gap-report.mjs` | Writes the gap report |
| `scripts/steps.mjs` | Says which step of the order of collection comes next: what runs, a release artifact, the source |
| `scripts/release-artifact.mjs` | Takes a release file you name: the download after your yes, the checksum, the record |
| `scripts/unpack.mjs` | The safe unpack of a `.zip`, `.tar.gz` or `.tgz` release file |
| `scripts/syft.mjs` | Which Syft runs: the installed one, or the copy it downloads with your yes, checked by its pinned SHA-256 |
| `scripts/collect.mjs` | Collects each host's own packages, and the containers: their facts on each host, their images by Syft here |
| `scripts/host-packages.mjs` | The fixed script that lists a host's packages, and their package URLs |
| `scripts/lockfile.mjs` | The production closure of an npm or pnpm lockfile |
| `scripts/layers.mjs` | Which layers of an image you build are its base's, and which layer added each package |
| `scripts/build.mjs` | Makes the SBOM file from what was collected |
| `scripts/upload.mjs` | Uploads it to AppSec Watch, with your token and your yes |
| `scripts/export.mjs` | The standard copy: one plain CycloneDX file for each part, for Grype or another tool |
| `scripts/grype.mjs`, `assets/grype-config.yaml` | Grype on the standard copy, with none of your Grype settings; from its pinned image when Grype is not installed and Docker is |
| `scripts/repeat.mjs` | Every step again, from your saved answers: the repeat after a deploy |
| `assets/deploy-hook.sh`, `assets/github-action.yml` | The repeat, for the end of your deploy script, and for a GitHub Actions workflow |
| `scripts/session.mjs`, `files.mjs`, `dockerfile.mjs` | What the scripts share: the approval and the ssh run, the writer, the Dockerfile reader |
| `routes.json` | The support matrix: each kind of part, its route and its probes |
| `scripts/check.mjs` | The check |
| `scripts/privacy.mjs` | The privacy check |
| `scripts/private-values.mjs` | What a private value looks like: used by both scripts |
| `scripts/reader.mjs` | The AppSec Watch reader, generated. Do not edit |
| `references/coverage.md` | What AppSec Watch compares today, generated. Do not edit |
| `references/privacy.md` | What the privacy check looks for |
| `references/questions.md` | The questions the agent asks, and the values of each answer |
| `CHANGELOG.md` | What each release changed, newest first |

## Licence

Apache-2.0. See `LICENSE`.
