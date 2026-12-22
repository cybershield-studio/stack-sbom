# stack-sbom

An agent skill that makes a CycloneDX SBOM (software bill of materials) of
the stack you deploy: the host, its containers and the application. It asks
what no file can tell, checks each part with read-only commands you approve,
collects what it can, and says plainly what it cannot. The file is yours;
uploading it to [AppSec Watch](https://cybershieldstudio.com/appsec) is
optional.

Made by [CyberShield Studio](https://cybershieldstudio.com).

The skill is in `skills/stack-sbom/`. Its own README says what it does, what
it needs and what it runs.

## Install

**Claude Code.** Once, run these two commands one at a time. Claude Code
takes one command in each message, so do not paste them together.

```
/plugin marketplace add cybershield-studio/stack-sbom
```

```
/plugin install stack-sbom@stack-sbom
```

Then ask Claude to "make an SBOM of the deployed stack", or call
`/stack-sbom:stack-sbom`. Updates: `/plugin marketplace update stack-sbom`, then
update the plugin on the Installed tab. Automatic updates are off for this
marketplace unless you turn them on.

**Another agent (Codex, OpenCode, Antigravity).** Copy or link the folder
`skills/stack-sbom/` into the agent's skills folder, for example
`~/.codex/skills/` or `~/.agents/skills/`.

## Requirements

Node.js 24 or later, and Syft. ssh to your hosts for a host or its
containers. An AppSec Watch account and token only to upload.

## Changes

See `CHANGELOG.md`.

## Licence

Apache-2.0. See `LICENSE`.
