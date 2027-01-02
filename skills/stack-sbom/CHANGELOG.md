# Changelog

Every release of the `stack-sbom` skill, newest first. Releases 1 to 13
were named `deployed-stack-sbom`. A release
has a number and a date; installs follow the repository's commits, so there
is no version string. Each release names the commit of the source
repository it came from in `SOURCE.json`.

Changes not released yet are listed under **Unreleased**. A release moves
them under its own heading, `## Release <number> (<date>)`.

## Unreleased

## Release 25 (2027-01-01)

### Changed

- Plainer words in the check's messages, such as "We can't check this
  package, but it doesn't stop the upload by itself." The rules are the
  same: the check accepts and refuses the same files as before.

## Release 24 (2026-12-31)

### Added

- Example runs in the skill's README: five kinds of run, from a source
  folder to a production server. Each one says what to ask, what you get,
  what it can't show, and what to do where it can stop. The repository's
  README has a short table: which run answers your question.
- PHP built from source, as in the official `php` and `wordpress` images,
  counts as compared: AppSec Watch now matches it (`php-cli`, `php-fpm`
  and `php`). It was "not compared".
- The kernel that runs on a Debian or Ubuntu server counts as compared, by
  the `running_kernel` property that the skill already writes. The other
  installed kernels, modules and headers are not compared. Ubuntu kernels
  were "not compared" before.
- Composer (PHP) packages count as compared, such as those of Laravel,
  Drupal and Magento. They were "not compared".

## Release 23 (2026-12-28)

### Changed

- The check question puts Grype first, as the recommended choice: it needs
  no account, and the report is a page saved on your machine. With a stored
  AppSec Watch upload token, AppSec Watch stays first. `grype.mjs --status`
  says which (`recommend`). It was AppSec Watch first for everyone.
- Both README files put the Grype check before AppSec Watch. The
  repository's README shows the Grype report. The skill's README no longer
  shows a picture of AppSec Watch: the skill is useful with no account.
- Both README files give the short way to install in Codex: ask Codex to
  install the skill from the repository's address. No clone and no copy.
- Both README files give one terminal command that installs the skill for
  Codex, Antigravity, OpenCode or another agent:
  `npx skills add cybershield-studio/stack-sbom`.
- Both README files give Antigravity's own install command:
  `agy plugin install https://github.com/cybershield-studio/stack-sbom`.
- After a Grype check, the line on AppSec Watch's free check says what it
  shows: the advisory matches by severity, grouped, with suggested
  remediation actions. The report page no longer says that remediation
  actions need an account.
- Both README files explain the five ways the skill can read a stack, from
  a source folder to a server over SSH and Amazon ECS, and the access each
  needs. The skill's README lists the supported operating systems, languages,
  registries and platforms, and what is not supported yet.

## Release 22 (2026-12-27)

### Changed

- Both README files say how a check of the deployed stack differs from a
  check of the repository, such as GitHub's Dependabot, and who the skill
  is for. The skill's README lists more requests to try, the words the
  skill uses, and what you need for each kind of stack.
- Both README files show a first run as a 20-second image, made from a real
  run on an example stack. The skill's README also shows the Grype report
  and the AppSec Watch Overview.

### Added

- The coverage list names two more programs read from their binary: nginx
  and the Apache HTTP Server (`pkg:generic/nginx`, `pkg:generic/httpd`).
  AppSec Watch compares both with Bitnami's records.

## Release 21 (2026-12-22)

### Added

- The file names the release of the skill that made it, in
  `metadata.tools`, beside the Syft version. It says nothing about you or
  your stack.

## Release 20 (2026-12-22)

### Added

- The vulnerability check on your machine no longer needs Docker or an
  installed Grype. With neither, the skill offers to download Grype (about
  30 MB) from its publisher's release to your cache folder, checked against
  a pinned SHA-256, as it does for Syft. macOS and Linux; on Windows, use
  Docker or install Grype.

### Changed

- An installed Grype that is too old no longer stops the check: it is left
  as it is, and the skill offers Docker or the download.
- When Docker is installed but not running, the skill says so, and offers
  to use it once started, or to download Grype.

### Fixed

- On Linux, a Syft downloaded by the root user was refused by the skill's
  own check, so the containers were not collected. Download it again.
- A download that cannot be written, for example on a full disk, is said in
  one line, not as a crash.

## Release 19 (2026-12-22)

### Changed

- Both READMEs, and the plugin's description, say that the skill can check
  the file for known vulnerabilities on your machine: it runs Grype for you
  and opens a report. They also say what that needs. The skill itself is
  unchanged.

## Release 18 (2026-12-22)

### Changed

- The skill's README is rewritten in plain words, and is ordered by what a
  person asks first: what a first run does, what it can read, what it runs
  on a server, and what leaves the machine. It now lists the commands run
  on each server.
- The repository's README points to the skill's README for what it runs,
  and how to print the full command list.

### Fixed

- The skill's README said that an app run from source on a server is read
  at its commit. Its lockfile is read on the server itself. It also left
  out Podman from what cannot be read yet.

## Release 17 (2026-12-22)

### Changed

- The repository's README is rewritten in plain words. It says what the
  skill reads, that every command on a server is read-only and approved
  first, that it can also make an SBOM of a release or a repository, and
  what each requirement is for. The skill itself is unchanged.

## Release 16 (2026-12-22)

### Changed

- The READMEs link AppSec Watch to its page,
  https://cybershieldstudio.com/appsec, and the repository's README says
  who makes the skill, with a link to https://cybershieldstudio.com.

## Release 15 (2026-12-21)

### Added

- Each package read from a lockfile names that lockfile by its path in
  the repository, `cybershield:lockfile`, for example
  `apps/web/pnpm-lock.yaml`. AppSec Watch then says "From
  apps/web/pnpm-lock.yaml" on the package's row, in place of "Location
  not stated". A lockfile read on a host is named by its file name
  alone. Make the file again and upload it to see the paths.

### Fixed

- The check for a copy made before the rename named a file that only
  names the old working folder, `.deployed-stack-sbom/`, such as a lint
  or ignore setting. That folder name alone no longer counts.

## Release 14 (2026-12-21)

### Changed

- **The skill is renamed `stack-sbom`** (owner, 2026-12-20). It was
  `deployed-stack-sbom`. A coding agent picks a skill by its description,
  and the skill now also makes an SBOM of a release or a repository, so
  "deployed" no longer covered what it does. The description still names a
  deployed stack first.
- The skill's description names a release and a repository, beside a
  deployed stack, so a coding agent picks the skill when asked for an SBOM
  of a release or a repository. The plugin's description says the same.
- The working folder in each repository is `.stack-sbom/`. The skill does
  not read `.deployed-stack-sbom/`: a repository with only the old folder
  starts again with the questions. Step 3 below keeps your answers.
- The skill's folder in your cache is `stack-sbom/`. Syft and Grype's
  database are downloaded once more, after your yes, as on a first run.
  You can then delete the old `deployed-stack-sbom/` folder in your cache.
- The list of commands you approve names the new folder, so the skill asks
  you to approve it once more.
- The GitHub Action reads the repository variable `STACK_SBOM_APPROVED`.
  It was `DEPLOYED_STACK_SBOM_APPROVED`.
- The SBOM names the tool that made it as `stack-sbom`. AppSec Watch does
  not read this name. Files uploaded before keep the old name.

### Added

- At the start of a run, the skill names each GitHub workflow or script
  that still names `deployed-stack-sbom`, and offers the new copy
  from `assets/`. It never changes the file.

### To move to this release

1. Remove the old plugin: run `/plugin uninstall
   deployed-stack-sbom@deployed-stack-sbom`, then `/plugin marketplace
   remove deployed-stack-sbom`.
2. Add the new one: run `/plugin marketplace add
   cybershield-studio/stack-sbom`, then `/plugin install
   stack-sbom@stack-sbom`.
3. In each repository you used the skill in, run
   `mv .deployed-stack-sbom .stack-sbom` before the first run of this
   release. This keeps your saved answers and the asset each one uploads
   to. If you commit `stack.json` (the GitHub Action does), commit the
   move too.
4. If you copied the deploy hook or the GitHub Action, replace it with the
   new copy in `assets/`, and point it at the new skill's folder. If you
   copied the skill's folder into your repository (the GitHub Action
   needs it there), copy the new one in as `skills/stack-sbom/`, and
   delete `skills/deployed-stack-sbom/`. The list of commands names the
   new folder, so its hash changes: approve it again. For the GitHub
   Action, in `skills/stack-sbom/` in your repository, run
   `node scripts/probe.mjs <repository> --target <name> --dry-run`, read
   the command list, and save its new hash as the repository variable
   `STACK_SBOM_APPROVED`. You can then delete the old variable,
   `DEPLOYED_STACK_SBOM_APPROVED`.

If you skip step 3, the skill asks its questions again. The names it
proposes for each deployment target can differ from the names you saved
before, and the label it proposes comes from the name. Question 9 asks
which asset the upload goes to: give the asset id from AppSec Watch. If you
accept the proposed names and answer "a new asset", AppSec Watch can make a
second asset beside the one you have. Delete the one you do not want in
AppSec Watch.

## Release 13 (2026-12-20)

### Added

- Coolify, Dokploy and ARTEX are compared as applications, against the
  security advisories each project publishes in its own GitHub repository.
  The check and `references/coverage.md` name that source. ARTEX is also
  read from a release binary, by its Go module.
- The application a deployment target belongs to, when the person names
  it. The skill saves it as `application_label` and writes it in the file.
  AppSec Watch shows the assets that share an application together. The
  skill never asks for it.
- The environment `mixed`, for one host that serves staging and
  production.
- An application run from source on a host is read from its folder on the
  host (`host_folder`), so the folder no longer needs to be a git
  checkout. When the repository and the host's commit are known too, the
  build says whether the two lockfiles have the same packages.
- The order of collection: what runs, then a release artifact, then the
  source. `scripts/steps.mjs` says which step comes next for a checkout,
  and why. A stack that runs nowhere yet is read from its source: the
  lockfiles at the checkout's commit, as a deployment target of its own.
  The summary says in one line that the program itself is not listed.
- Route K, a release artifact: the skill reads a release file you name, a
  program or a `.zip`, `.tar.gz` or `.tgz` of one, when nothing of the
  stack runs, or when the stack's own program was collected with no
  version. It is offered only for a clean checkout exactly at a tag.
  The skill gives the release page's address, downloads a file only after
  your yes for its address, checks it against the release's checksum
  file, and unpacks it with its own reader. A checksum mismatch stops. A
  file with no checksums is said as not verified. Nothing of a release is
  run. The unit's evidence is `release`, and a release with no other unit
  is a deployment target of its own.
- The question "Is this machine the server this stack runs on?", asked
  before a machine's own packages are collected, and saved as the host
  unit's `server`. On a no, the machine's packages stay out of the file.
- The skill runs on a Mac: a Mac is never the server, so its own packages
  are left out, and the run goes on to its containers. A container there
  that your answers do not name may be another project's: the skill then
  asks, and `steps.mjs --nothing-runs` is your word that none is of the
  stack.
- Docker Desktop on a Mac: the containers that run there are read, and
  the Mac's own packages are not. The environment is `development`
  unless you say another.
- An image built on this machine, with no registry digest, is read: with
  your yes, after its size is shown, `collect.mjs --save-image <id>` has
  Docker save it to a file in the work folder, Syft reads the file, and
  the skill removes it. The unit is named by the image's id.
- A program found with no version is named in the build's summary, with
  "version unknown, not compared", and a release artifact is offered for
  it.
- The check names a unit that was read from a release artifact.

### Changed

- A new host that is this machine is saved only with the answer to the
  server question. Answers saved before the question still collect the
  machine's packages, and `answers.mjs show` lists the question as open.
- The approved command list names the git commands that read the
  checkout's state, the release file's download and unpack, and the save
  of an image built on this machine. The collection script on a host also
  reads each image's id and size. The list's hash changes, so a saved
  approval is asked for again.
- The upload report and the steps say "match run" for AppSec Watch's
  matching, where they said "scan" or "advisory scan": a scan is what
  Syft or Trivy does to collect the file.
- Two read-only scripts join the approved command list: one finds an
  application's lockfile on its host, one reads it. The list's hash
  changes, so a saved approval is asked for again.

### Fixed

- The check that makes a large file smaller reads a file that starts with
  a byte order mark, as the reader does. Before, such a file over 4 MB was
  called unreadable.

## Release 12 (2026-12-15)

### Added

- An asset is one deployment target: one host, one platform application,
  or one managed container. `detect` proposes deployment
  targets, and the interview asks about one deployment target at a time,
  instead of asking the person to group units.
- `--target <name>` names the deployment target. `--instance <name>` still
  works.
- First readers of platform files: `.vercel/project.json`,
  `.netlify/state.json`, `wrangler.toml`, an ECS task definition file, and
  the git remotes.
- A container the person declines (an ECS sidecar), or a host whose
  container listing failed, is saved as not covered. A repeat takes the
  saved answer and says each one as not covered, instead of stopping.
- When Syft is not installed, the skill downloads a pinned Syft release on
  the person's yes.
- After an upload, the skill offers the line that repeats it from a deploy
  script.
- The reader compares Docker Hardened Images packages with Docker's own
  records, and npm, PyPI, Go and Maven packages with the package records of
  the CVE List.

### Changed

- Every text a person reads says "deployment target" in full.
- The approval message names its two parts by their headings.
- The probe exits 0 when a part is only provisional (its registry or
  lockfile read runs during the collection). A part that is not supported,
  or a host or task with units not settled, still exits 1.
- Counts say "1 unit" and "1 package", not "1 units".

### Fixed

- An update to an asset that AppSec Watch no longer has (it was removed,
  the saved id is wrong, or the token is another account's) now says what
  to do for each cause. The script still sends nothing more and never makes
  a new asset by itself.

## Release 11 (2026-12-11)

- Question 11 (what to do with the file after the build) has clearer words.
- A checkout that is behind the deployed commit is said as such, and a
  commit that is missing locally has its own message.
- The reader compares programs that Syft reads from their binaries.
- The reader warns when a unit's operating system release is past its
  security support.

## Release 10 (2026-12-10)

- After a Grype run, the skill writes a report page and opens it for the
  person.

## Release 9 (2026-12-10)

- Shorter messages. The skill asks with the agent's question tool when the
  agent has one. The command approval is a summary of what runs and what
  it reads, with the whole list one choice away.
- The agent reads the deploy and build scripts before the fast track's
  first question, and matches a running container that no part names to
  the script that starts it.
- The reader compares Alpine 3.21, 3.22 and 3.25, and Red Hat Enterprise
  Linux 8 and 9.

## Release 8 (2026-12-10)

- A fast track: a first run starts with the one stack `detect` proposes,
  with fewer questions.
- Compose files are read with a bundled YAML parser.
- Detection fixes: a lockfile that may be build tooling is doubted; a
  Windows unit is listed with no route; a database in a Compose file is not
  called managed; no two units share a name; test and development Compose
  files are listed last; a base image built from arguments is read without
  quotes; Compose files that look like alternatives are said to be.
- One Grype database for Docker, shared by every repository.

## Release 7 (2026-12-10)

- `export.mjs` writes a standard copy: one checked CycloneDX file for each
  unit, for any tool.
- After the build, the skill asks what to do with the file: upload it to
  AppSec Watch, run Grype, or keep the files.
- `grype.mjs` runs Grype on the standard copy. The skill names Grype's
  download before the person chooses it.

## Release 6 (2026-12-05)

- The approval message separates the commands the skill runs from the
  commands the person runs.

## Release 5 (2026-12-05)

- The upload token can come from the system's secret store (the macOS
  Keychain, or the Secret Service on Linux), stored once for each AppSec
  Watch address.

## Release 4 (2026-12-05)

- `detect` lists the deployable units it finds, and the person links each
  saved unit to one of them.
- A container on Amazon ECS (a service, a schedule or a stack) is read with
  the person's AWS profile.
- An application cloned on a host is read from its lockfile at the commit
  checked out there.
- The reader shows how each part was read.

## Release 3 (2026-12-03)

- The saved answers are checked each time they are loaded.
- Privacy patterns are bounded, so a very long value cannot stop the check.
- Parser fixes.
- The reader names a package that ships inside another, and a pinned step.

## Release 2 (2026-11-29)

- Several deployment targets in one repository, each its own asset. Every
  deployment target of a repository uploads to one AppSec Watch account.
- A new asset's label is proposed as `<repository>-<environment>`.
- The reader compares Debian 12 and Ubuntu 22.04, names the program a
  library is compiled into, and leaves out Debian's kernel headers.

## Release 1 (2026-11-29)

- First release. The skill asks what no file can tell about the deployed
  stack, checks each part with read-only commands the person approves,
  collects the packages of the host, its containers and the application,
  and builds one CycloneDX SBOM. It checks the file with AppSec Watch's own
  reader, hides private values, and uploads it with an upload-only token
  when the person wants. A deploy hook repeats it after each deploy.
