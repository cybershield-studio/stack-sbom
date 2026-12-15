# What the privacy check looks for

`scripts/privacy.mjs` reads every text value in the file. It reports each
place where it finds something, as a JSON path and a kind:

```
$.components[3].properties[1].value: secret-like value
```

It never prints the value. To see it, the person opens the file at that path.

`scripts/check.mjs` runs the same checks on everything it prints from the
file, such as a unit's name. A value that would be flagged is shown as
`[hidden: <kind>; run scripts/privacy.mjs]`. Both scripts take the checks from
`scripts/private-values.mjs`.

## Why

An SBOM names your hosts, images and package versions. AppSec Watch needs
those. It does not need your addresses, your internal names or your secrets,
and a file that holds them shows them to everyone who reads it: you, your
coding agent, and the agent's provider.

## The kinds

| Kind | What was found | Why it matters |
|---|---|---|
| `services list` | A top-level CycloneDX `services` list | AppSec Watch does not read it. It can name endpoints and data flows |
| `private property` | A `cybershield:address` property | It holds a host address. The AppSec Watch builder never writes it |
| `private registry host` | An Amazon ECR host (`<12 digits>.dkr.ecr.…`) | The 12 digits are your AWS account number |
| `private address` | An IPv4 address in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 169.254.0.0/16, or an IPv6 address in fc00::/7 or fe80::/10 | It maps your network |
| `internal host name` | A name that ends in `.internal`, `.local`, `.lan`, `.corp`, `.intra` or `.home.arpa` | It names a machine inside your network |
| `secret-like value` | An AWS access key id, a GitHub, Slack or Stripe token, a PEM private key, a URL with a password, or `NAME=value` where the name holds PASSWORD, SECRET, TOKEN or KEY | It can give access to your systems |
| `secret in start command` | One of the above, inside `cybershield:start_command` | A secret typed on a container's command line |

A key of the file that looks private, or that is not a plain name, is shown
by its position: `[#2]` is the third key of that object.

## False alarms

The check looks for shapes, not for known values. So it finds things that are
not private:

- a package or a path that ends in `.local`;
- a test key in a test fixture, such as `sk_test_…`;
- a version number that has the shape of a private address;
- `--some-key=value` in a command line that holds no secret.

The script does not decide. It stops, and the person looks. When the person
says a hit is a false alarm, that is their decision.

## What it does not find

- A secret with no known shape, such as a random password in a plain field.
- Customer data.
- A public IP address or a public host name. These can still be private to
  you.

Read the file before you upload it. The check helps; it does not replace
your own look.

## The standard copy

`scripts/export.mjs` writes one plain CycloneDX file for each part, for
Grype or another tool (export design §3). It is made from a list of the
fields it may write, not by removing what is known to be private:

- No `cybershield:*` or `syft:*` property: no exposure, start command,
  image reference, layer, host fact or file path.
- Not the deployment target's name or address, the package graph, or Syft's
  `file` entries.
- A package URL keeps only `arch`, `distro`, `upstream` and `epoch`; a
  license keeps only its id, name or expression.
- A package whose name or details the privacy check flags is left out; its
  path in the full file is listed in the export's `index.json`.
- The privacy check must find nothing in the files, and AppSec Watch's
  reader must find the same packages in them as in the full file. If not,
  nothing is written.

What it cannot remove: the list of every package and version you run. That
list is what a tool needs, and it is still sensitive. Send the files only
to a tool you run or trust. `index.json` names each file's part in the full
file; it stays on your machine.

## The smaller copy

`--write-minimised <new-file>` writes a copy without the parts AppSec Watch
does not read: what Syft's `file` entries hold, and every property the reader
does not read. The upload makes a large file smaller the same way. The copy
gives the same counts in `scripts/check.mjs`, and holds less that can leak.
The script checks both files.
