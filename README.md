# stack-sbom

An agent skill that makes a CycloneDX SBOM of what you actually run: the
server, its containers and your app. Not just your lockfile. Then it can
tell you which of those packages have known vulnerabilities.

![A first run: the request, Claude Code's permission prompt, the host question, the command approval, and the Grype result](https://cybershieldstudio.com/appsec/stack-sbom/first-run.gif)

In this run, Claude Code asks before it runs a script; that depends on your
Claude Code settings. The skill asks which host, then asks once before it
reads the stack. The stack here is an example shop on Docker Desktop.

## Deployed stack, not source code

A tool that reads your repository, such as GitHub's Dependabot, checks what
your files declare. It alerts you to a vulnerable package in your lockfiles,
and it can propose a newer tag for an image your Dockerfiles name. It is
free, and you should keep it on.

It can't see what is on the server: the OS packages, the packages inside
each image, and the version that runs today. Most of what a server runs was
never in your lockfile. This skill reads the server's own package list,
and the images that run. A part it can't read is named in the file.

## Who it is for

- **A developer or a small team that deploys its own stack** and has no
  security team to do this.
- **Someone whose customer or auditor asked for an SBOM.**
- **Someone who read about a new vulnerability** and has to know today
  whether the stack has that package.

## How it works

You talk to your coding agent. Say "make an SBOM of the deployed stack".

1. **It reads your repo** (Compose files, Dockerfiles, lockfiles) to work
   out what you run. It asks only what the files can't answer, such as
   which host.
2. **You approve the exact commands.** They are read-only, and nothing runs
   on your servers before your yes.
3. **It writes one SBOM file.** If it can't see something, the file says
   so. It also looks for private data in the file before any upload.
4. **You pick how to check it.** See below.

## Which run answers your question

| Your question | Say this | It can't show you |
|---|---|---|
| Which of my app's packages have known vulnerabilities? | "Make an SBOM of this repo. It isn't deployed yet." | The server, your images, or packages in other languages |
| What is vulnerable on the server my app runs on? | "Make an SBOM of the deployed stack." | A part it has no way into. The file names it as not collected |
| What is in the images I run on this machine? | "Make an SBOM of what runs in Docker Desktop on this machine." | Production |

The repo run takes seconds and answers what your repo declares. The deployed
run answers what runs: the server's OS and kernel, and the packages inside
each image. If your app is deployed, start there.
[Example runs](skills/stack-sbom/README.md#example-runs) shows each one, and
where it can stop.

## What it can read

There are five ways in, and each needs its own kind of access. You say what
you want an SBOM of; the skill says what it needs.

| Way in | It needs |
|---|---|
| 1. Your source folder: npm and pnpm lockfiles | Your repo |
| 2. A release file | The file, and a clean checkout at its tag |
| 3. Containers on this machine | Docker, and a login to any private registry |
| 4. A Linux server and its containers | SSH, or run it on the server. For the containers, Docker without `sudo` there |
| 5. Containers on Amazon ECS | The AWS CLI, signed in to a profile that can read them |

A Python, Go, Java, Ruby or PHP app is read from its container image or
release file, not from its source folder. Not supported yet: Kubernetes, Podman,
Windows servers, and lockfiles other than npm's and pnpm's.
[The full list](skills/stack-sbom/README.md#what-is-supported) has each
operating system, language, registry and platform.

## Check for vulnerabilities

Pick one when it asks. Grype is the first choice, since it needs no
account. If you have stored an AppSec Watch token, AppSec Watch is first.

- **On your machine, with Grype.** This is built in. The skill runs
  [Grype](https://github.com/anchore/grype), an open-source vulnerability
  scanner, and opens a report in your browser: what is vulnerable, how
  severe it is and which version fixes it. There are no Grype commands to
  learn, and your package list stays on your machine. You
  don't need to install Grype: the skill runs it in Docker, or offers to
  download it.

![The Grype report page: totals by severity, filters, and one row for each finding](https://cybershieldstudio.com/appsec/stack-sbom/grype-report.png)

- **With [AppSec Watch](https://cybershieldstudio.com/appsec).** Upload the
  file, and it is checked against new advisories every day, not just once.
  Accounts are by invitation for now. The
  [free check](https://cybershieldstudio.com/appsec/tools/sbom-check) in
  your browser needs no account, and keeps nothing.

Or just keep the file. It is standard CycloneDX, so other tools can read it.

[Its README](skills/stack-sbom/README.md) has more requests to try, what it
can read, what it runs, and how to print the full command list.

Made by [CyberShield Studio](https://cybershieldstudio.com).

## Install

**Claude Code.** Run these in Claude Code, one per message. Pasting both at
once doesn't work.

```
/plugin marketplace add cybershield-studio/stack-sbom
```

```
/plugin install stack-sbom@stack-sbom
```

Then ask Claude to "make an SBOM of the deployed stack", or run
`/stack-sbom:stack-sbom`.

To update, run `/plugin marketplace update stack-sbom`, then update the
plugin on the Installed tab. Auto-update is off unless you turn it on.

**Codex.** Ask Codex for it, then start a new session:

```
Install the stack-sbom skill from https://github.com/cybershield-studio/stack-sbom/tree/main/skills/stack-sbom
```

**Antigravity.** Run this in a terminal, then start a new session. Run it
again to update:

```
agy plugin install https://github.com/cybershield-studio/stack-sbom
```

**OpenCode or another agent.** Run this in a terminal, from your app's
repository. It works for Codex and Antigravity too. Add `-g` to install it for
all your projects, not only that one:

```
npx skills add cybershield-studio/stack-sbom
```

The command is Vercel's open-source `skills` tool. It sends an anonymous
install record to [skills.sh](https://skills.sh); set `DISABLE_TELEMETRY=1`
to turn that off. The skill itself sends no telemetry.

Or copy or link
`skills/stack-sbom/` into the agent's skills folder, for example
`~/.agents/skills/`.
[Its README](skills/stack-sbom/README.md#install) lists the folder of each agent.

## Requirements

- Node.js 24 or later
- [Syft](https://github.com/anchore/syft) 1.55.0 or later, for container
  images and release files. On macOS and Linux, the skill offers to
  download it.
- SSH access, only if your stack runs on a Linux server that isn't this
  machine
- 3.5 GB of disk, only for the vulnerability check on your machine. The first
  check downloads up to about 310 MB, and the skill asks you first. On
  Windows you also need Docker or [Grype](https://github.com/anchore/grype)
  0.121.3 or later.
- An AppSec Watch account and token, only if you upload

## Changes

See [CHANGELOG.md](CHANGELOG.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
