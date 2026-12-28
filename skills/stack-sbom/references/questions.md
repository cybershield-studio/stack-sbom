# The questions

Ask these only when the saved answers do not hold them. Run
`node scripts/answers.mjs show <repository>` first: its "Still to ask" line
names what is open. Ask one question at a time, except where `SKILL.md`
puts several in one call (F1). Ask only what no file or command can
measure.

The values in `code` are the only ones `scripts/answers.mjs` accepts. Put the
person's answer into one of them. When no value fits, ask again; do not pick
the nearest one.

## The fast track (a first run)

A first run with no saved answers asks only these, then shows the result
(`SKILL.md`, "The first run: the fast track"). Every other answer below is
saved as a default: the approval message says so in one line, and lists
each default with its basis when the person asks.

| # | Ask | Saves |
|---|---|---|
| F1 | The one thing the deployment target `detect` picks ("Fast path") needs, filled in from its clues. A Host: which host, by its ssh alias, `user@host`, this machine, or nowhere yet. For this machine on Linux, also question 6a; on a Mac, save `server: false` without asking. A Platform application: the commit it serves now, and its folder when `detect` does not know it. A Managed container on ECS: the AWS CLI profile, the region, and the service, schedule or stack. When `detect` picks none, also which deployment target first | the units, `where`, `commit`, `folder`; the `name`, `environment` and `asset` from `detect`'s proposal |
| F3 | Question 11, after the build | `standard_export` |

On a repository with one Compose file, F1 is one question: which host. The
command approval (8b) and the upload's yes are safety gates. The approval
is always asked. The upload's yes is asked before every upload, so only
after the AppSec Watch choice of F3: Grype and the files send nothing.
Ask F1 in one call of the client's question tool when it has one, and each
gate and F3 the same way (`SKILL.md`, "How to talk to the person").

## About the deployment target

A deployment target is one place the person deploys to, with everything
that runs there (`SKILL.md`, "Which deployment target"). The fast track
saves these as defaults; ask them for each deployment target only when the person refines it, before the
questions about its parts.

| # | Ask | Values | In the draft |
|---|---|---|---|
| 1 | Is this production, staging, or something else? **The person may skip it.** `mixed` is one host that serves staging and production. | `production`, `staging`, `development`, `mixed`, `other` | `instance.environment`; skipped: `null`, with `instance.environment_asked: true` |
| 2 | Which kinds of data does it hold or handle, and where: here, or in a managed service? **The person may skip it.** | kind: `card_payments`, `personal_data`, `credentials`, `none`; where (for every kind but `none`): `here`, `managed_service` | `instance.data_kinds`, a list of `{ "kind", "where" }`; skipped: `null`, with `instance.data_kinds_asked: true` |
| 3 | If they named any data: may the file say so, or only the saved answers? A file that says "holds personal data" also tells its reader where the value is. | yes or no | `instance.data_kinds_in_file` |
| 4 | Its name. Propose `<repository>-<environment>-<what>`, lower case: `<environment>` left out when it is unset or `other`; `<what>` the host unit's name (never a private address), the platform, or the ECS service or schedule; at most 60 characters; unique in `stack.json` (`detect` prints the proposal). Two deployments of one repository are two deployment targets. | text | `instance.name`, and `instance.address` when they give one |

A skipped question is not asked again on a later run unless the person asks.
A skip changes nothing else in the run.

**The application, never asked.** Several deployment targets can serve one
application, such as a backend on a host and a frontend on a platform.
When the person names that application ("this is the backend of our shop
website"), offer to save it as `instance.application_label`: one line, at
most 60 characters, the same text on each deployment target of that
application. AppSec Watch shows the assets that share it together. Save it
only on the person's yes. The file carries it as
`cybershield:application_label`, and AppSec Watch takes it only while the
asset has none: a value set on the page stays.

## About each part

Run `node scripts/detect.mjs <repository>` and show its proposals, each with
its basis in a few words (the full evidence when the person asks): what in the files supports it. (The basis is not the
`cybershield:evidence` a file states for a unit: that says how the unit's
packages were read.) Then ask:

| # | Ask | Values | In the draft |
|---|---|---|---|
| 5 | Is this right: these parts, each of this kind? Remove what does not run; add what is missing. | `host`, `container`, `application` | `instance.units`, each with a `name` and a `kind` |
| 6 | Where does the stack run? Ask once: "these all run on one host: which?" A host: this machine, or which ssh alias or `user@host`? Ask a part alone only when it runs elsewhere: a container on Amazon ECS, or an application on a platform, or on a host where its source is cloned and run. | host: `{ "here": true }`, `{ "ssh_alias": "<alias>" }` or `{ "ssh_host": "<user@host>" }`; container: `{ "host": "<host unit name>" }`, or on ECS `{ "aws_ecs": { "profile", "region", and the ECS service, schedule or stack } }`; application: `{ "platform": "<name>" }`, `{ "host": "<host unit name>" }`, `{ "source": true }` for the source of this checkout when nothing of the stack runs (`scripts/steps.mjs` says when), or `{ "release": { "tag", "file" } }` for a release file, as `scripts/release-artifact.mjs` prints it (SKILL.md, "A release artifact": which file, and whether the release publishes checksums) | `where` of each unit |
| 6a | Only for a host that is this machine, on Linux, before it is saved: "Is this machine the server this stack runs on?" Its own packages are collected only on a yes. On a Mac, do not ask: the answer is no. Not asked of a host reached over ssh: the person named it in answer to "which host runs it", and that is their word that it is the server. | `true`, `false` | `server` of the host unit |
| 7 | Which of these can a person on the internet send requests to? Ask once for the stack, with `detect`'s ports as evidence. The parts named are `internet`; the others stay unset unless the person says `host` or `internal`. Not asked of a host: its file says `host` (guide §6.4). Not asked in the fast track. | `internet`, `host` (the host itself), `internal` (only other parts reach it) | `exposure` of each unit |
| 8 | Do you build any of these images? Ask once, listing only the images the defaults leave unset: `own` when a Compose file or a deploy script builds it and `published` for an official Docker Hub image (no namespace) are saved without asking. | `own`, `published` | `image_source` of each container |

For a unit that came from a unit `detect` found, save that detected unit's
key as its `detected` (`detect` prints it as `Key:`). A host the person
adds has none. `detect` then says on every run which detected unit is in
which deployment target, with no guess.

For an application, also save the folder `detect` names for it as its
`folder` (`.` for the repository's root). The lockfile is looked for in
that folder, then in each folder above it, as a workspace keeps one at its
root. When `detect` says the folder is not known, ask which folder
the application is built from.

For an application, also ask which commit the platform serves now (design
§5.4, question 6): the platform's dashboard names it for the live
deployment. Save it as `commit` (7 to 40 hex digits). The lockfile is read
at that commit, not at the top of a branch (guide §6.1).

For source run on a host (amendment 2026-12-04 §11.4), the application is a
unit on that host: `{ "host": "<host unit name>" }`, beside the host unit,
which gives the operating system packages. Ask for the folder it runs from
on the host, as an absolute path such as `/srv/shop`, and save it as
`host_folder`. The lockfile is read there, from that folder up: it is the one that is deployed, and the folder does not need
to be a git checkout. When this repository is the application's, also save
its `folder` here and the commit the host runs as `commit`, if the person
knows it (`git rev-parse HEAD` in the folder on the host; the skill does not
run that command): the build then says whether the two lockfiles have the
same packages. A `host_folder` takes letters, digits, `.`, `_`, `@`, `+`,
`-` and `/` only; for a folder with any other character, such as a space,
ask for a path to it without one. Tell the person what the lockfile cannot
show: packages installed without it, and a runtime installed outside the
package manager, such as Node.js from nvm.

For a container that runs a JavaScript app the person builds, ask whether the
build compiles the npm packages into the app's own files (Next.js
`output: "standalone"`, or a bundler such as esbuild). If so, save the app's
`pnpm-lock.yaml` or `package-lock.json` path as the container's `lockfile`:
its packages are read at the commit the image names (guide §6.7). `detect`
lists the lockfiles. In a workspace whose lockfile is at the root, also save the
app's own folder as the container's `folder`.

For an application whose folder has both a `pnpm-lock.yaml` and a
`package-lock.json` at the live commit, collection asks which one built it:
save that path as the application's `lockfile`.

For either, development dependencies are left out. Ask whether the build
compiles any of them into the app (a UI library a bundler includes, for
example), and save their names as `dev_shipped` (guide §6.5).

For question 6 of this table (where each part runs), ask for the alias from the person's `~/.ssh/config`, or
the host as they type it to ssh, `user@host`. Never edit their ssh
configuration. An alias has no dot; a host name has one. With a host name,
ssh must find the key by itself, in their ssh agent (`ssh-add <key file>`)
or their own ssh defaults, since the skill never takes a key path; and the name is kept in `stack.json`, so tell them
before saving that it is there if they commit that file. It never goes into
the SBOM file.

For a container on ECS (route J), ask for the AWS CLI profile on this
machine and the region, and for the ECS service, schedule or stack: the
CloudFormation `stack` that deploys it, or its `cluster` and `service`, or
the EventBridge Scheduler `schedule` (in the default group) that starts it. When its task definition
has several containers, also ask which one, as `container`. For example:
`{ "aws_ecs": { "profile": "readonly", "region": "us-east-1", "stack": "nightly-job" } }`.
The skill never reads `~/.aws` and never signs in: the person signs in to
the profile, for example with `aws sso login --profile <name>`. A container
on ECS has no host unit: the platform owns the host on Fargate.

For question 7, `detect` shows the published ports and the address each is
bound to. That is evidence, not the answer: a firewall, a security group or a
reverse proxy can change it. Show the evidence, then ask.

For a container the person builds (`own`), also ask which Dockerfile in the
repository builds it, and save the path as its `dockerfile` (`detect` lists
the Dockerfiles; a Compose `build` names one). The image's base is read from
that file at the commit the image names.

When one host runs two Compose projects with a service of the same name
(staging and production on one machine), `probe.mjs` says it cannot tell
which is this part. Ask which project it is, and save it as the
container's `compose_project`. Every project on the host belongs to its
deployment target: save the other project's service as its own unit, named
`<project>-<service>`, with its `compose_project` and its
`compose_service`, as the plan proposes. A unit with a `compose_service`
matches that service only.

When the person declines a container of an ECS task, or leaves a host's
failed container listing as it is (`SKILL.md` step 9), ask: "Remember
this for the repeats?" On a yes, save the name the plan prints
(`<unit>/<container>`, or the host's name) in the `not_covered` list of
that unit: the ECS unit named before the `/`, or the host, while the
probe that left it is current (the save checks it). Each run then
says it as not covered. Never a running container on a host, or a unit
two Compose projects run.

For question 8, `detect` proposes `own` when a Compose file builds the image
and `published` when it comes from Docker Hub. An image from another registry
is often the person's own. Ask.

## About the commands

| # | Ask | Values | In the draft |
|---|---|---|---|
| 8b | May the skill run these commands on each host? Summarize the list `scripts/probe.mjs --dry-run` prints, as `SKILL.md` "Make an SBOM of a deployed stack", step 7, says, and show the whole list when the person asks. | the hash it prints, on a yes | `approved_commands` of each host the person approved it for |

A list with another hash is a new list: ask again.

## About the upload

| # | Ask | Values | In the draft |
|---|---|---|---|
| 9 | A new asset in AppSec Watch, or an update of an existing one? Asked on the first run only. The person may say they do not know yet. For a new asset, propose the deployment target's name as its label (question 4), for example `shop-staging-web1`. A label is one line of at most 60 characters, as AppSec Watch keeps it. | new, with a label; or an update, with the asset id and the AppSec Watch address it is at: https://cybershieldstudio.com, unless the person tests against another AppSec Watch (`APPSEC_WATCH_URL`, a setting for tests only; never ask a person to set it) | `instance.asset`: `{ "new": true, "label": "<label>" }` or `{ "id": "<asset id>", "watch_url": "<address>" }`, the address as `https://host`, no trailing slash |
| 10 | Stop and ask before each upload? Default yes. Ask only when the person wants uploads without a question, such as from a deploy script. | yes or no | `instance.stop_before_upload` |

## After the build

Question 11 is asked when the file is ready, after its check and its
privacy check are shown (`SKILL.md` step 11). Ask it in these words:

> The SBOM (software bill of materials) file is ready. Do you want it
> checked for known vulnerabilities?
> 1. Here (locally), with Grype (recommended). Grype is an open-source
>    vulnerability scanner made by Anchore. Nothing leaves this machine. It
>    lists the vulnerabilities Grype finds for each part, in a report page
>    saved in the `.stack-sbom/` folder of your repository. It is a check
>    of today.
> 2. AppSec Watch at cybershieldstudio.com. With an account: it is
>    uploaded and matched again each time new advisories arrive; an email
>    tells you when a later match needs a look (on unless you turn it
>    off); and the matches become remediation actions, by part of your
>    stack. Without one: a free one-time check in your browser; nothing is
>    kept.
> 3. Neither. Show me the SBOM files.

With the client's question tool, the header is `3 · Check` and the
labels are "Here (locally), with Grype (Recommended)", "AppSec Watch at
cybershieldstudio.com" and "Neither: show me the SBOM files"; each
description is the rest of its choice's words.

Grype goes first because it needs no account, and its result is on the
person's machine in minutes. One case differs: when the status below says
an upload token is stored here, the person has an AppSec Watch account.
Then put the AppSec Watch choice first, as number 1, with Grype as number
2, and move "(recommended)" from Grype to AppSec Watch. The number is the
place in the list, never the choice. The rest of each choice's words stays
as it is.

Before asking, run `node scripts/grype.mjs <repository> --target <name>
--status`. When it prints a note (the text after `For the Grype choice:`), add
the note under the Grype choice, word for word: it says what Grype would download here (its database, about 220 MB
and 3.5 GB on disk, and Grype itself, or its image when it runs in Docker), so the
person chooses knowing the size. Its last line says which choice goes
first.

| # | Ask | Values | In the draft |
|---|---|---|---|
| 11 | The question above. Asked after each build, unless the person saved `stop_before_upload: false` (then the file is uploaded, as with the AppSec Watch choice). | AppSec Watch, Grype or the files | `instance.standard_export`: `false` for AppSec Watch, `true` for Grype and the files. With `true`, the repeat after a deploy also writes the standard copy |

## Saving

Write the answers as a draft, then save it:

```bash
node scripts/answers.mjs save <repository> --from <draft.json>
```

The draft is `{ "instance": { … } }`, with the fields of the tables above.
Write it in `<repository>/.stack-sbom/`. `save` refuses a value that
is not in the lists, an address given as an ssh alias, a `ssh_host` with no dot, and any value that
looks like a secret or a private address. It lists the problems; fix the
draft and save again. A saved deployment target keeps its `bom-ref` and its
units' `bom-ref`s on every later save. Leave `bom_ref` out of the draft:
`save` refuses a draft that holds one. A deployment target is matched by
its `name`, so keep the name the same on every run.

`save` also refuses a new deployment target, or a change of its units (a
unit added, removed, or placed elsewhere), when its units are not on one
deployment target: a host and what runs on it, one application on a
platform, or the containers of one ECS service, schedule or stack. It lists
the units by deployment target: save each of those deployment targets in
its own draft, under its own name. It refuses a second
deployment target on a place another saved one is on, and names the one to
update. A deployment target saved before this rule that spans several still
loads and runs,
and a save that keeps its units passes: a commit, an approval hash, an
asset id.

On a later run, the draft needs only the new answers. A field it leaves out
keeps its saved answer; a field set to `null` clears it. List every unit
that still runs: a unit left out of the draft is removed.
