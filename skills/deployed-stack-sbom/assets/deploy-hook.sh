#!/bin/sh
# The repeat after a deploy (deployed-stack-sbom skill design §5.13).
#
# Add one line at the end of your own deploy script, after the new image or
# commit runs:
#
#   sh <path to the skill>/assets/deploy-hook.sh <repository> --target <name> [--commit <unit>=<commit>]
#
# It runs scripts/repeat.mjs: probe, collect, build, check, the privacy check
# and, when you saved stop_before_upload: false, the upload, from your saved
# answers and with the command list you approved. It runs where the deploy
# runs, with the access the deploy already has: Node.js 24 or later and Syft
# (installed, or downloaded once by the skill: the repeat never downloads),
# ssh to each host, the registry login, and APPSEC_WATCH_TOKEN in the
# environment (an "Upload only" token is enough). On your own Mac or Linux
# machine, the token stored in its secret store is enough instead.
#
# With several deployment targets in one repository, name the one this deploy serves.
# On a schedule, --all in place of --target repeats each of them.
#
# A failure never fails the deploy: it prints why, and the script exits 0.
# The same line on a schedule (cron, launchd) catches the host's own package
# updates between deploys.

skill=$(cd "$(dirname "$0")/.." && pwd) || exit 0
if ! command -v node >/dev/null 2>&1; then
  echo "deployed-stack-sbom: node is not on PATH; the asset inventory was not updated. The deploy is not affected." >&2
  exit 0
fi
node "$skill/scripts/repeat.mjs" "$@" \
  || echo "deployed-stack-sbom: the asset inventory was not updated (see above). The deploy is not affected." >&2
exit 0
