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

There are more under [What you can ask](#what-you-can-ask).
[Example runs](#example-runs) shows what each kind of run can and can't
tell you. To install it, see [Install](#install).

![A first run: the request, Claude Code's permission prompt, the host question, the command approval, and the Grype result](https://cybershieldstudio.com/appsec/stack-sbom/first-run.gif)

In this run, Claude Code asks before it runs a script; that depends on your
Claude Code settings. The skill asks which host, then asks once before it
reads the stack. The stack here is an example shop on Docker Desktop.

## Deployed stack, not source code

A tool that reads your repository, such as GitHub's Dependabot, checks
what your files declare. It alerts you to a vulnerable package in your
manifests and lockfiles, and it can propose a newer tag for an image your
Dockerfiles and Compose files name. It is free, and you should keep it on.
It reads the repo. It can't see what is on the server.

| | A repository check | This skill |
|---|---|---|
| Reads | The files in the repo | The server's package database, the images that run and the app's lockfile. [What it can read](#what-it-can-read) says how |
| Your app's npm packages | Yes | Yes |
| The image tag a Dockerfile or Compose file names | Yes, to propose a newer tag | No. It reads the image that runs |
| The packages inside that image, such as the OpenSSL in `node:22` | No | Yes |
| The server's own OS packages and kernel | No | Yes |
| What runs now, when it isn't what the branch says | No | Yes |

Most of what a server runs was never in your lockfile. A vulnerability in
the OS or inside a base image doesn't show in a repository check. A check
of the deployed stack finds it.

## Who it is for

- **A developer or a small team that deploys its own stack** and has no
  security team to do this.
- **Someone whose customer or auditor asked for an SBOM.** The file is
  standard CycloneDX, and it says how each part was read.
- **Someone who read about a new vulnerability** and has to know today
  whether the stack has that package.

## Why use it

- **You approve the commands before any runs on a server.** They are
  read-only, with no `sudo`, and nothing is installed or written there.
- **It says what it couldn't read.** A part it had no way into is marked
  "not collected", with the reason.
- **It looks for private data before anything is uploaded:** private IP
  addresses, internal host names and values that look like secrets.
- **The vulnerability check is built in.** You don't need to know Grype.
- **It can tell a base image's packages from your own,** for an image you
  build. So you know whether the fix is a new base image or a change of
  yours. See [What it can read](#what-it-can-read) for what that needs.
- **It asks once.** Your answers are saved, and one line in your deploy
  script keeps the file current.

## What you can ask

| Say this to your agent | What you get |
|---|---|
| **Make one** | |
| "Make an SBOM of the deployed stack." | One file for the place you deploy to: host, containers and app |
| "Make an SBOM of what runs in Docker Desktop on this machine." | The containers that run locally. Your Mac's own packages are left out on purpose |
| "Make an SBOM of our ECS service." | The images its tasks run, read through your AWS profile |
| "Make an SBOM of this repo. It isn't deployed yet." | A file from your npm or pnpm lockfiles |
| "Make an SBOM of release v1.4.0: `<path or https address>`." | The contents of a release file. Nothing in it is run. Your checkout must be clean and at that release's tag |
| "Now do the staging server." | A second file, for another deployment target |
| **Check one** | |
| "Check the SBOM you just made, here, with Grype." | A report in your browser. Nothing leaves your machine |
| "Upload the SBOM you just made to AppSec Watch." | The file is matched again each time new advisories arrive |
| "Check this SBOM file: `<path>`." | Whether AppSec Watch accepts it, what it holds and what will be compared |
| "Does this file hold private data?" | Where each possible private value is, and its kind. Never the value |
| **Keep it current** | |
| "Keep this SBOM current after each deploy." | One line for the end of your deploy script |
| **Look closer** | |
| "Show the full list first." | Every command, before you approve |
| "Details." | The full output behind a short summary |
| "Give me the standard copy." | Plain CycloneDX files for another tool |
| "Write a gap report." | After a run with a part it couldn't read: a short note on that part, with no names or addresses |

You don't need these exact words. The agent reads your request and picks
the route.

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
6. **It asks how you want to check for vulnerabilities:**
   [here with Grype](#check-for-vulnerabilities-on-your-machine), once, or
   with [AppSec Watch](https://cybershieldstudio.com/appsec), every day. Or
   just keep the file. Grype is the first choice, since it needs no account.
   If you have stored an AppSec Watch token, AppSec Watch is first.

Your answers are saved in `.stack-sbom/stack.json` in your repo, so the next
run asks only about what changed.

After the first run, the skill offers the other places it found.

### Words the skill uses

| Word | Meaning |
|---|---|
| SBOM | The file that lists your packages and their versions. AppSec Watch calls it an asset inventory. The format is CycloneDX JSON |
| Deployment target | One place you deploy to, with everything that runs there: a host and what is on it, an app on a platform, or an Amazon ECS service. Each one gets its own SBOM, and becomes one asset if you upload it |
| Unit | One part of a deployment target: a host, a container image or an application |

## Example runs

The same repository can give very different answers. It depends on what
you ask the skill to read. Start from the question you want answered:

| Your question | Say this | It reads |
|---|---|---|
| Which of my app's packages have known vulnerabilities? | "Make an SBOM of this repo. It isn't deployed yet." | Your npm or pnpm lockfile |
| What is vulnerable on the server my app runs on? | "Make an SBOM of the deployed stack." | The server's packages, each image that runs, and your app |
| What is in the images I run on this machine? | "Make an SBOM of what runs in Docker Desktop on this machine." | Each running container's image |
| Is this file I made with another tool any good? | "Check this SBOM file: `<path>`." | Only the file |

Each run ends the same way: you check the file, fix what it finds, and make
a new file after the next deploy. These examples show what each run looks
like, and where it can stop.

### 1. The quickest run: your source folder

You say: "Make an SBOM of this repo. It isn't deployed yet."

- **What happens:** the skill reads your lockfile at the current commit. It
  asks almost nothing, and it shows you the command list once. Nothing runs
  on a server. It takes seconds.
- **What you get:** your app's npm packages, without the development ones.
  A typical Next.js app has a few hundred. The check shows which have known
  vulnerabilities and which version fixes each one.
- **What it can't show:** the server's OS and kernel, the packages inside
  your images, and packages in other languages. If your app also has a
  Python back end, none of its packages are in this file.
- **Good for:** a first look in a few minutes, or an app you haven't
  deployed yet.

This answers "what does my repo declare?", the same question a repository
check such as Dependabot answers. It does not answer "what runs?".

### 2. The full run: production on a Linux server

You say: "Make an SBOM of the deployed stack."

- **What happens:** the skill picks production if your files show it, and
  asks which host: an ssh alias, or `user@host`. You approve the command
  list. It reads the server over ssh, then reads each running image from its
  registry on your machine.
- **What you get:** the server's own packages, each running image and your
  app. On a server that hasn't been updated in a while, the first result is
  often one remediation action: update the host's packages, then reboot,
  because the kernel is among them. None of those packages were in your
  lockfile.
- **What it can correct:** your files are a guess. Say the Compose file
  names five services, but the server runs one container that a deploy
  script starts. The skill sees what really runs, names the container it
  didn't expect, and offers to add it in place of the five.
- **Where it can stop, and what to do:**

  | It says | Why | Do this |
  |---|---|---|
  | ssh asked for a password, a key touch or a code | Your key isn't in the ssh agent the skill uses | Run `ssh-add <your key>` in the same terminal your agent runs in, or add a `Host` entry with an `IdentityFile` to `~/.ssh/config` and give the skill that alias. It never takes a key path |
  | Not collected (no_access): this machine could not read the image from its registry | The image is in a private registry, and your machine isn't logged in to it | Run `docker login` for that registry on your machine, then ask the skill to collect again. Or build the file without that container: the file says it was not collected, and why |

This answers "what is vulnerable in what I run?". Start here if your app is
deployed.

### 3. Production in two places: a platform and a server

A common setup: the front end on Vercel and an API on a server. That is two
deployment targets, so you get two files, and two assets if you upload
them.

- The first run does the one the skill picks. Then it offers the other.
- For the app on Vercel or Netlify, it asks which commit is live, and reads
  the lockfile at that commit.
- For the server, it is the full run above.

Say "Now do the staging server" the same way, for a third file.

### 4. Containers on your machine

You say: "Make an SBOM of what runs in Docker Desktop on this machine."

The skill reads each running image: its OS packages and your app's
packages. An image you built and never pushed is saved to a file, read and
removed, after you say yes. Your Mac's own packages are left out on
purpose. This is a good way to check an image before you push it. It tells
you nothing about production.

### 5. A file from another tool

You say: "Check this SBOM file: `<path>`."

The skill tells you whether AppSec Watch would accept the file, what it
holds and what would be compared. Watch where the file came from. A tool
pointed at a repository folder, such as `syft dir:`, lists everything in
that folder: development tools, test browsers and local virtual
environments too. Its worst match can be in a tool that never reaches your
server. For a repository, run 1 is cleaner. For what runs, point the tool at
the image you deploy, or use run 2.

### Which run to start with

- **Your app is deployed:** run 2, or run 3 if it is in two places.
- **Nothing is deployed yet:** run 1.
- **You want an answer in five minutes:** run 1 now, then run 2 when you
  have ssh to the server.

## What it can read

The skill can look at your stack in five ways. Each needs its own kind of
access, and each has its own blind spot. The table starts with the one that
needs the least. You don't have to choose: say what you want an SBOM of, and
the skill tells you what it needs.

| Way in | It reads | It needs | It can't show you |
|---|---|---|---|
| **1. Your source folder** | The npm or pnpm lockfile, at a commit. For an app on Vercel or Netlify, at the commit that is live | Your repo. No server, no Docker, no login | The OS, your images, and packages in other languages |
| **2. A release file** | The program, `.zip`, `.tar.gz` or `.tgz` you name, read with [Syft](https://github.com/anchore/syft), an open-source tool that lists packages. The file is checked against the release's checksum file if there is one. Nothing in it is run | The file's path or https address, and a clean checkout at the release's tag | The server it will run on |
| **3. Containers on this machine** | Each running image, with Syft: its OS packages and your app's packages. An image you built here is saved to a file, read and removed, after you say yes | Docker, usable without `sudo` on Linux, and a login to any private registry | Your production server |
| **4. A Linux server and its containers** | The server's own package list (dpkg, apk or rpm), each running image that has a registry digest (the `sha256:` ID an image gets when it is pushed), and the npm or pnpm lockfile of an app run from source | SSH to the server without a prompt, or run the skill on the server itself. For its containers, Docker usable without `sudo` there. For a private registry, a login on the machine you run the skill on | Over SSH, an image with no registry digest, such as one built there and never pushed. Also a program copied there by hand |
| **5. Containers on Amazon ECS** | The image each task runs, or will start next | The AWS CLI, signed in to a profile that can read it. Use a read-only one. See [Requirements](#requirements) | The machine under the container, which AWS or you manage |

Three things people often ask:

- **Is this Syft and Grype?** In part. Syft reads images and release files.
  The skill reads lockfiles and a server's package list itself, and puts
  every part in one file. Grype comes after, and only if you pick it: it
  checks the finished file, whichever way it was made, and needs no more
  access to your stack.
- **Does it run Syft on my server?** Not over SSH. The server only answers
  [read-only commands](#what-it-runs). Your machine downloads each image
  from its registry, by the digest the server reports, and reads it there.
- **Does it log in to my registry?** No. A public image needs no login. For
  a private one, run `docker login` yourself, on your machine. For an image
  in Amazon ECR that runs on ECS, the AWS CLI gives a token for that one
  read, and the skill doesn't save it.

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

### What is supported

| | Supported | Not yet |
|---|---|---|
| **Your machine** | macOS and Linux | Windows: the skill can't read containers there, and the rest is not tested |
| **The server's OS** | Debian, Ubuntu, Alpine, Amazon Linux, RHEL, CentOS, Fedora, Rocky Linux and AlmaLinux, and systems based on Debian, RHEL or Fedora | SUSE, Arch Linux, Windows Server |
| **Languages, from a lockfile** | JavaScript and TypeScript: `package-lock.json` (version 2 or 3) and `pnpm-lock.yaml` (version 9) | Yarn, Bun, Python, Go, Java, Ruby, PHP, Rust and .NET lockfiles |
| **Languages, inside an image or a release file** | What [Syft](https://github.com/anchore/syft) finds there, such as npm, Python, Go, Java, Ruby and PHP packages | A package that was compiled or bundled in and left no record |
| **Where containers run** | Docker, Docker Compose, Docker Desktop and Amazon ECS, with Linux images | Kubernetes, Podman, Cloud Run and other cloud container services, Windows containers |
| **Registries** | Any registry that your machine can pull from after `docker login`, such as Docker Hub, GitHub (`ghcr.io`) or Amazon ECR | An image built on a remote host and never pushed to a registry |
| **App platforms** | Vercel, Netlify and others that build from your source: the lockfile at the live commit | A platform that runs your Dockerfile, such as Fly.io, Render or Railway |

So a Python or Go app is covered when it runs in a container or you have its
release file, and not when all you have is its source folder.

**Listed is not the same as checked.** The file lists every package the
skill finds. Which ones are compared with known vulnerabilities depends on
the checker. Grype has its own list. AppSec Watch compares npm, Go, PyPI
(Python), Maven (Java) and Composer (PHP) packages, and some Linux releases, language runtimes and applications:
[references/coverage.md](references/coverage.md) names each one. It shows
every other package as not compared, never as clear.

A part the skill can't collect is marked "not collected" in the file, with
the reason. If it can't collect any part, it writes no file and says why. It
can also write a short gap report, with no names or addresses in it. Email
it to support@cybershieldstudio.com if you want that part supported. The
skill doesn't send it.

## What it runs

**Your server does not change.** The commands are read-only. The skill
doesn't use `sudo`, installs nothing there and never reads a `.env` file.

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

## Check for vulnerabilities on your machine

This is built in, and it needs no account. It is the first choice the skill
offers, unless you have stored an AppSec Watch token. Choose Grype when the skill asks, and it does the rest: it
prepares the file, runs [Grype](https://github.com/anchore/grype) on each
part, and opens a report in your browser. You don't need to know any Grype
commands.

![The Grype report page: totals by severity, filters, and one row for each finding](https://cybershieldstudio.com/appsec/stack-sbom/grype-report.png)

The report lists each vulnerable package, how severe the vulnerability is and
which version fixes it. You can filter it to the ones known to be exploited.
Your package list and the report stay on your machine. The report is one
HTML file, saved under `.stack-sbom/grype/` in your repo, so you can open it
again later.

You don't need to install Grype. If you don't have it, the skill runs it in
Docker. If Docker isn't running either, it offers to download Grype to your
cache folder. It asks before each of these, and the first check also downloads
the vulnerability database. On Windows there is no Grype download, so you need
Docker or Grype there.

A Grype check covers what is known today. Run it again to catch new
advisories, or use AppSec Watch, which checks every day.

## Upload to AppSec Watch

This is optional. A Grype check is of one day; AppSec Watch compares the
file with new advisories every day. The first upload creates an asset, and later ones update it.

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

AppSec Watch accounts are by invitation for now. Ask for one at
[cybershieldstudio.com/appsec](https://cybershieldstudio.com/appsec).

To try it without an account, upload the file to the
[free check](https://cybershieldstudio.com/appsec/tools/sbom-check) in your
browser. It keeps nothing.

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

| You need | When |
|---|---|
| An AI coding agent, such as Claude Code or Codex | Always, unless you [run the scripts yourself](#run-the-scripts-yourself) |
| Node.js 24 or later. There is nothing to `npm install` | Always |
| Your app's repository on your machine | You make an SBOM. Not needed to check a file you already have |
| SSH access to the server | Your stack runs on a Linux server that isn't this machine |
| Docker you can use without `sudo` on that server | Your stack runs in containers there |
| [Syft](https://github.com/anchore/syft) 1.55.0 or later | You have containers or a release file. On macOS and Linux, the skill offers to download it |
| The AWS CLI, signed in to a profile that can read what runs the container (the service and its tasks, the schedule or the stack), its task definition and, for an image in ECR, the image. We suggest a read-only one | Your containers run on Amazon ECS |
| Docker on your machine, usable without `sudo` on Linux | Your containers run on this machine: Docker Desktop on a Mac, or Docker on Linux |
| Docker with buildx | Optional: the base image facts |
| An AppSec Watch account and token | The skill uploads for you. The free check in your browser needs neither |
| Room for 3.5 GB on disk | You check for vulnerabilities on your machine. On Windows, also Docker or [Grype](https://github.com/anchore/grype) 0.121.3 or later |

## Install

In Claude Code, the plugin is the easy way. Run these one per message:

```
/plugin marketplace add cybershield-studio/stack-sbom
```

```
/plugin install stack-sbom@stack-sbom
```

In Codex, ask for it. Codex downloads this folder and puts it in place:

```
Install the stack-sbom skill from https://github.com/cybershield-studio/stack-sbom/tree/main/skills/stack-sbom
```

Codex stops if the folder is already there. To update, delete
`~/.codex/skills/stack-sbom/`, then ask again.

In Antigravity, run this in a terminal. It installs the skill for all your
projects. Run it again to update:

```
agy plugin install https://github.com/cybershield-studio/stack-sbom
```

For OpenCode or another agent, and for Codex and Antigravity too, you can run
this in a terminal, from your app's repository. Add `-g` to install it for all your
projects, not only that one:

```
npx skills add cybershield-studio/stack-sbom
```

The command is Vercel's open-source `skills` tool. It sends an anonymous
install record to [skills.sh](https://skills.sh); set `DISABLE_TELEMETRY=1`
to turn that off. The skill itself sends no telemetry.

To install by hand, copy or link this folder to:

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
