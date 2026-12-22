# stack-sbom

An agent skill that makes a CycloneDX SBOM of what you actually run: the
server, its containers and your app. Not just your lockfile.

It reads your repo's Compose files, Dockerfiles and lockfiles to work out
what you run. It asks only what the files can't answer, such as which host.
Nothing runs on your servers until you approve the exact commands, and they
are read-only. If it can't see something, the SBOM says so.

Haven't deployed yet? It can also make an SBOM of a release archive or a
repo's lockfiles.

You get a standard CycloneDX file that works with any tool that reads
CycloneDX. Upload it to [AppSec Watch](https://cybershieldstudio.com/appsec)
if you want it checked against new advisories every day.

[Its README](skills/stack-sbom/README.md) says what it runs, and how to print the
full command list.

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

**Codex, OpenCode, Antigravity or another agent.** Copy or link
`skills/stack-sbom/` into the agent's skills folder, for example
`~/.codex/skills/` or `~/.agents/skills/`.

## Requirements

- Node.js 24 or later
- [Syft](https://github.com/anchore/syft) 1.55.0 or later, to read
  container images. If you don't have it, the skill offers to download it.
- SSH access, only if you want an SBOM of a server or its containers
- An AppSec Watch account and token, only if you upload

## Changes

See [CHANGELOG.md](CHANGELOG.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
