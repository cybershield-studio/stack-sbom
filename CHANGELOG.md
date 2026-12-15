# Changelog

Every release of the `deployed-stack-sbom` skill, newest first. A release
has a number and a date; installs follow the repository's commits, so there
is no version string. Each release names the commit of the source
repository it came from in `SOURCE.json`.

Changes not released yet are listed under **Unreleased**. A release moves
them under its own heading, `## Release <number> (<date>)`.

## Unreleased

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
