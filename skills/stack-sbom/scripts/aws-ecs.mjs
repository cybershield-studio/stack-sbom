/**
 * Route J (amendment 2026-12-04 §3, slice K16): a container on Amazon ECS
 * with no ssh. Fixed, read-only AWS CLI calls say which image the target
 * runs, or will start next; Syft then reads that image by its digest, as
 * route B does.
 *
 * Every call takes the person's own profile and region, and a `--query`
 * that keeps only the fields the route needs: a task definition's
 * `environment` and `secrets`, and a schedule's input, never reach this
 * machine's script. What comes back is read again here, field by field, so
 * a CLI that ignored the query would still give nothing more (§3.3).
 *
 * The one secret is the registry's token (`aws ecr get-login-password`,
 * decision 25): it goes to Syft in its environment for that one read, and
 * is never printed, logged or written.
 */

/** The AWS CLI calls, as the approved list names them (§3.3). Run only as `awsCalls` builds them. */
export const AWS_COMMANDS = [
  "aws --version",
  "aws sts get-caller-identity --profile <profile> --region <region> --query Account --output text (signed in or not; the answer is not kept)",
  "aws cloudformation list-stack-resources --stack-name <stack> --query <the ECS clusters and services, and the schedules: type and id> (for a stack, every page; never describe-stacks, which returns its parameters)",
  "aws ecs describe-services --cluster <cluster> --services <service> --query <its task definition, status and desired count>",
  "aws scheduler get-schedule --name <schedule> --query <its state, the cluster and task definition it starts, and whether it has an input, yes or no; never the input>",
  "aws ecs list-tasks --cluster <cluster> --service-name <service> --desired-status RUNNING (for a service)",
  "aws ecs describe-tasks --cluster <cluster> --tasks <up to 100 tasks> --query <each task's id, status and task definition, each container's name and image digest, and how many tasks failed> (for a service, once for each 100 tasks)",
  "aws ecs describe-task-definition --task-definition <task definition> --query <its platform, and each container's name, image, entry point and command; never environment or secrets>",
  "aws ecr describe-images --registry-id <registry> --repository-name <repository> --image-ids imageTag=<tag> --query <its digest> (an image named by a tag only)",
  "aws ecr get-login-password --region <the registry's region> (a token for Syft's one read of the image, in its environment; never printed, logged or written)",
];

const PROFILE = /^[A-Za-z0-9][A-Za-z0-9_+.-]{0,63}$/;
const REGION = /^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/;
const STACK = /^[A-Za-z][A-Za-z0-9-]{0,127}$/;
/** An ECS cluster, service or container name. */
export const ECS_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,254}$/;
const SCHEDULE = /^[0-9A-Za-z][0-9A-Za-z_.-]{0,63}$/;

/** The keys of `where.aws_ecs`, and the problems of one; empty when it is sound. */
export const AWS_ECS_KEYS = ["profile", "region", "stack", "cluster", "service", "schedule", "container"];
export function awsEcsProblems(value, where) {
  const problems = [];
  if (typeof value !== "object" || value === null || Array.isArray(value)) return [`${where} must be an object`];
  const keys = Object.keys(value);
  if (!keys.every((key) => AWS_ECS_KEYS.includes(key))) problems.push(`${where} has a key that is not one of ${AWS_ECS_KEYS.join(", ")}`);
  const check = (key, pattern, words) => {
    if (value[key] !== undefined && !(typeof value[key] === "string" && pattern.test(value[key]))) problems.push(`${where}.${key} must be ${words}`);
  };
  check("profile", PROFILE, "the name of an AWS CLI profile on this machine");
  check("region", REGION, "an AWS region, such as us-east-1");
  check("stack", STACK, "a CloudFormation stack name");
  check("cluster", ECS_NAME, "an ECS cluster name");
  check("service", ECS_NAME, "an ECS service name");
  check("schedule", SCHEDULE, "an EventBridge Scheduler schedule name (in the default group)");
  check("container", ECS_NAME, "the name of a container of the task definition");
  if (value.profile === undefined) problems.push(`${where}.profile is needed: the AWS CLI profile the skill uses`);
  if (value.region === undefined) problems.push(`${where}.region is needed`);
  // One target: a stack, a cluster's service, or a schedule.
  const targets = [value.stack !== undefined, value.service !== undefined, value.schedule !== undefined].filter(Boolean).length;
  if (targets !== 1) problems.push(`${where} names one ECS service, schedule or stack: a cluster with its service, a schedule, or a stack`);
  if (value.service !== undefined && value.cluster === undefined) problems.push(`${where}.cluster is needed with a service`);
  if (value.cluster !== undefined && value.service === undefined) problems.push(`${where}.cluster goes with a service only`);
  return problems;
}

/**
 * How the approved list names an AWS target: its profile and region, and the
 * stack, the cluster's service or the schedule it reads. Another service under
 * the same profile is another list, asked about again; the container is left
 * out, so a sidecar of the same task is not (TA1 §3.4; Codex, TA1 round 1).
 */
export const awsLabel = (ecs) => `profile ${ecs.profile} in ${ecs.region}, ${ecs.stack ? `stack ${ecs.stack}` : ecs.schedule ? `schedule ${ecs.schedule}` : `service ${ecs.service} in cluster ${ecs.cluster}`}`;

/** An ECR registry host, and its account and region; null for any other registry. */
export function ecrRegistry(image) {
  const host = String(image).split("/")[0];
  // The China partition's hosts end in .amazonaws.com.cn (Codex, K16 round 2).
  const match = /^(\d{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$/.exec(host);
  return match ? { host, account: match[1], region: match[2] } : null;
}

/** An image reference split: its repository (with its registry), and its digest or tag. */
export function splitImage(image) {
  const text = String(image ?? "");
  const at = text.match(/^(.+)@(sha256:[0-9a-f]{64})$/);
  if (at) return { repository: at[1], digest: at[2], tag: null };
  const tagged = text.match(/^(.+?)(?::([\w][\w.-]{0,127}))?$/);
  const repository = tagged?.[1] ?? text;
  // A colon in the registry's port is not a tag.
  return { repository, digest: null, tag: tagged?.[2] ?? "latest" };
}

/** A task definition's platform as Syft takes it: `LINUX` and `ARM64` → `linux/arm64`. ECS runs X86_64 when none is set. */
export function ecsPlatform(runtime) {
  const os = String(runtime?.operatingSystemFamily ?? "LINUX");
  if (os !== "LINUX") return null;
  const arch = String(runtime?.cpuArchitecture ?? "X86_64");
  return arch === "ARM64" ? "linux/arm64" : arch === "X86_64" ? "linux/amd64" : null;
}

/** A task's `lastStatus` on its way down: it is not what runs. */
const STOPPING = new Set(["DEACTIVATING", "STOPPING", "DEPROVISIONING", "STOPPED", "DELETED"]);

const json = (text) => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};
const strings = (value) => (Array.isArray(value) && value.every((word) => typeof word === "string") ? value : null);
/** The name at the end of an ARN or a plain name: `…:cluster/jobs` → `jobs`. */
const lastName = (value) => String(value ?? "").split("/").pop();

/**
 * Which image a target runs, or will start next, from the AWS CLI. `aws` runs
 * one call with the profile and region added, and gives `{ status, stdout }`.
 *
 * @returns `{ ok: true, cluster, taskDefinition, container: { name, image, entryPoint, command }, platform, commandKnown, digest, evidence }`
 *   with `digest` the repository and digest to read, and `evidence` `running`
 *   (a task runs it now) or `deployed` (what ECS will start next); or
 *   `{ ok: false, step, code, why }`, where `step` is the probe that failed.
 */
export function resolveEcs(ecs, aws) {
  const fail = (step, code, why) => ({ ok: false, step, code, why });
  const call = (args) => {
    const result = aws(args);
    return result.status === 0 ? json(result.stdout) : undefined;
  };

  let cluster = ecs.cluster ?? null;
  let service = ecs.service ?? null;
  let schedule = ecs.schedule ?? null;
  if (ecs.stack) {
    // `list-stack-resources`, which the CLI reads page by page, the query on all of them: `describe-stack-resources` stops at 100 (Codex, K16 round 1).
    const resources = call(["cloudformation", "list-stack-resources", "--stack-name", ecs.stack, "--query",
      "StackResourceSummaries[?ResourceType=='AWS::ECS::Cluster' || ResourceType=='AWS::ECS::Service' || ResourceType=='AWS::Scheduler::Schedule'].[ResourceType,PhysicalResourceId]", "--output", "json"]);
    if (!Array.isArray(resources)) return fail("ecs_target_read", "no_access", "the stack's resources could not be read: check its name and region, and that the profile may call cloudformation:ListStackResources");
    const ids = (type) => resources.filter((entry) => Array.isArray(entry) && entry[0] === type && typeof entry[1] === "string").map((entry) => entry[1]);
    const services = ids("AWS::ECS::Service");
    const schedules = ids("AWS::Scheduler::Schedule");
    const clusters = ids("AWS::ECS::Cluster");
    if (services.length + schedules.length !== 1) {
      // Each service or schedule is its own deployment target (target design §1, decision 2): a stack is one only when it holds one.
      return fail("ecs_target_read", "no_access", services.length + schedules.length === 0 ? "the stack has no ECS service and no schedule" : `the stack has ${services.length} ECS services and ${schedules.length} schedules: each one is its own deployment target. Save each one in its own draft, by its service (with its cluster) or its schedule`);
    }
    if (services.length === 1) {
      // A service's physical id is its ARN: …:service/<cluster>/<service>.
      const parts = services[0].split("/");
      service = parts.at(-1);
      cluster = parts.length >= 3 ? parts.at(-2) : clusters.length === 1 ? clusters[0] : null;
      if (!cluster) return fail("ecs_target_read", "no_access", "the stack's service names no cluster the skill can tell: save its cluster and service");
    } else schedule = schedules[0];
  }

  let taskDefinition;
  // A schedule's input can override the container's command (Codex, K16 round 2). It is never read, only whether there is one.
  let commandKnown = true;
  if (service) {
    const found = call(["ecs", "describe-services", "--cluster", cluster, "--services", service, "--query", "services[0].{taskDefinition:taskDefinition,status:status,desiredCount:desiredCount}", "--output", "json"]);
    if (!found || typeof found.taskDefinition !== "string") return fail("ecs_target_read", "no_access", "the service could not be read: check the cluster and service names, and that the profile may call ecs:DescribeServices");
    if (found.status !== "ACTIVE") return fail("ecs_target_read", "no_access", "the service is not active");
    // A service set to run no task deploys nothing (Codex, K16 round 6, as for a disabled schedule).
    if (found.desiredCount === 0) return fail("ecs_target_read", "no_access", "the service is set to run no task (desired count 0): it deploys nothing now");
    taskDefinition = found.taskDefinition;
  } else {
    const found = call(["scheduler", "get-schedule", "--name", schedule, "--query", "{state:State,cluster:Target.Arn,taskDefinition:Target.EcsParameters.TaskDefinitionArn,hasInput:Target.Input != null}", "--output", "json"]);
    if (!found) return fail("ecs_target_read", "no_access", "the schedule could not be read: check its name and region, and that the profile may call scheduler:GetSchedule");
    if (typeof found.taskDefinition !== "string" || !/:cluster\//.test(String(found.cluster))) return fail("ecs_target_read", "no_route", "the schedule does not start an ECS task");
    // A disabled schedule starts nothing: its image is not deployed (Codex, K16 round 6).
    if (found.state !== "ENABLED") return fail("ecs_target_read", "no_access", "the schedule is disabled, so it starts nothing: enable it, or remove this unit");
    cluster = lastName(found.cluster);
    taskDefinition = found.taskDefinition;
    commandKnown = found.hasInput === false;
  }

  const definition = call(["ecs", "describe-task-definition", "--task-definition", taskDefinition, "--query",
    "taskDefinition.{platform:runtimePlatform,containers:containerDefinitions[].{name:name,image:image,entryPoint:entryPoint,command:command}}", "--output", "json"]);
  if (!definition || !Array.isArray(definition.containers)) return fail("ecs_target_read", "no_access", "the task definition could not be read: check that the profile may call ecs:DescribeTaskDefinition");
  // Only the fields the route needs, whatever the CLI gave (§3.3).
  const containers = definition.containers.filter((entry) => entry && typeof entry.name === "string" && typeof entry.image === "string")
    .map((entry) => ({ name: entry.name, image: entry.image, entryPoint: strings(entry.entryPoint) ?? [], command: strings(entry.command) ?? [] }));
  // The deployed task's container names, a sidecar the repository does not name included: the target's units come from them (TA1 rule 7).
  const names = containers.map((entry) => entry.name);
  const failNamed = (step, code, why) => ({ ...fail(step, code, why), containers: names });
  const named = ecs.container ? containers.filter((entry) => entry.name === ecs.container) : containers;
  if (named.length !== 1) {
    return failNamed("ecs_target_read", "no_access", ecs.container ? "the task definition has no container of the saved name" : `the task definition has ${containers.length} containers: save each as its own unit, by its container name`);
  }
  const container = named[0];
  const platform = ecsPlatform(definition.platform);
  if (!platform) return failNamed("ecs_image_digest", "no_route", "the task runs on Windows or a CPU the route does not read");

  // What runs now, for a service: its running tasks of this task definition, by their own record of the digest.
  // A schedule's tasks cannot be told from another schedule's of the same family, so a schedule always gives what it starts next (Codex, K16 round 4).
  const listed = service ? call(["ecs", "list-tasks", "--cluster", cluster, "--service-name", service, "--desired-status", "RUNNING", "--query", "taskArns", "--output", "json"]) : [];
  if (!Array.isArray(listed)) return failNamed("ecs_target_read", "no_access", "the running tasks could not be listed: check that the profile may call ecs:ListTasks");
  const { repository, digest: pinned, tag } = splitImage(container.image);
  const running = [];
  // Every running task, 100 to a call, as DescribeTasks takes them: one left out could run another digest (Codex, K16 round 1).
  // Each task asked for must come back, and each of the target's with its digest: an unseen one could run another (Codex, K16 round 3).
  const arns = listed.filter((arn) => typeof arn === "string");
  for (let at = 0; at < arns.length; at += 100) {
    const asked = arns.slice(at, at + 100);
    const answer = call(["ecs", "describe-tasks", "--cluster", cluster, "--tasks", ...asked, "--query",
      "{failures:length(failures),tasks:tasks[].{taskArn:taskArn,lastStatus:lastStatus,taskDefinitionArn:taskDefinitionArn,containers:containers[].{name:name,imageDigest:imageDigest}}}", "--output", "json"]);
    if (!answer || !Array.isArray(answer.tasks)) return failNamed("ecs_target_read", "no_access", "the running tasks could not be read: check that the profile may call ecs:DescribeTasks");
    const seen = new Set(answer.tasks.map((task) => task?.taskArn));
    if (answer.failures !== 0 || !asked.every((arn) => seen.has(arn))) return failNamed("ecs_image_digest", "no_access", "not every running task could be read: collect again");
    // A task with no task definition named cannot be told apart; a stopping one runs nothing for long; a starting one may not have its digest (Codex, K16 round 4).
    if (answer.tasks.some((task) => typeof task?.taskDefinitionArn !== "string")) return failNamed("ecs_image_digest", "no_access", "a running task names no task definition: collect again");
    for (const task of answer.tasks.filter((entry) => entry.taskDefinitionArn === taskDefinition)) {
      if (STOPPING.has(task.lastStatus)) continue;
      const digest = (Array.isArray(task.containers) ? task.containers : []).find((entry) => entry?.name === container.name)?.imageDigest;
      if (task.lastStatus !== "RUNNING" || typeof digest !== "string") return failNamed("ecs_image_digest", "no_access", "a task of it is starting, or its image digest could not be read: collect again in a minute");
      running.push(digest);
    }
  }
  const base = { ok: true, cluster, taskDefinition, container, containers: names, platform, commandKnown };
  const digests = new Set(running);
  if (digests.size > 1) return failNamed("ecs_image_digest", "no_access", "its tasks run different images, as during a deploy: collect again when the deploy ends");
  if (digests.size === 1) {
    const digest = [...digests][0];
    if (!/^sha256:[0-9a-f]{64}$/.test(digest)) return failNamed("ecs_image_digest", "no_access", "the running task's image digest could not be read");
    return { ...base, digest: `${repository}@${digest}`, evidence: "running" };
  }
  // No task runs, or a schedule: the image ECS will start next.
  if (pinned) return { ...base, digest: `${repository}@${pinned}`, evidence: "deployed" };
  const registry = ecrRegistry(container.image);
  if (!registry) return failNamed("ecs_image_digest", "no_route", "no task runs, and the task definition names its image by a tag outside ECR: which digest it is cannot be told");
  const name = repository.slice(registry.host.length + 1);
  const resolved = aws(["ecr", "describe-images", "--registry-id", registry.account, "--repository-name", name, "--image-ids", `imageTag=${tag}`, "--query", "imageDetails[0].imageDigest", "--output", "json"], registry.region);
  const digest = resolved.status === 0 ? json(resolved.stdout) : undefined;
  if (typeof digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(digest)) return failNamed("ecs_image_digest", "no_access", "no task runs, and the image's tag could not be read in ECR: check that the profile may call ecr:DescribeImages");
  return { ...base, digest: `${repository}@${digest}`, evidence: "deployed" };
}

/**
 * The AWS CLI runner for one target: the profile and region on every call,
 * no pager. `run` is session.mjs's. A second argument names another region
 * (an ECR registry's).
 */
export function awsRunner(ecs, run) {
  return (args, region = ecs.region) => run("aws", [...args, "--profile", ecs.profile, "--region", region], { env: { AWS_PAGER: "" }, timeout: 60_000 });
}

/** The probe facts of one ECS unit (§3.5): yes, no or null for each probe, and why, in the route's words. No name, id or image. */
export function probeEcs(ecs, run) {
  const version = run("aws", ["--version"], { env: { AWS_PAGER: "" } });
  if (version.error || version.status !== 0) return { aws_cli: false };
  const aws = awsRunner(ecs, run);
  const identity = aws(["sts", "get-caller-identity", "--query", "Account", "--output", "text"]);
  if (identity.status !== 0) return { aws_cli: true, signed_in: false };
  const resolved = resolveEcs(ecs, aws);
  // The container names when the task definition was read (TA1 rule 7): names, never an image or a value.
  const containers = Array.isArray(resolved.containers) ? { containers: resolved.containers } : {};
  if (resolved.ok) return { aws_cli: true, signed_in: true, target_read: true, image_digest: true, evidence: resolved.evidence, ...containers };
  return resolved.step === "ecs_target_read"
    ? { aws_cli: true, signed_in: true, target_read: false, code: resolved.code, why: resolved.why, ...containers }
    : { aws_cli: true, signed_in: true, target_read: true, image_digest: false, code: resolved.code, why: resolved.why, ...containers };
}

/**
 * The environment that gives Syft the registry's token for one read
 * (decision 25, the first form): Syft's own registry settings, which it
 * reads before Docker's configuration (checked 2026-12-05 with Syft 1.55.0,
 * on an empty Docker configuration). `env` null when the image is not in
 * ECR (Syft reads it with this machine's own login), or when the token
 * cannot be had, with `why`.
 */
export function ecrAuth(ecs, image, run) {
  const registry = ecrRegistry(image);
  if (!registry) return { env: null };
  const token = awsRunner(ecs, run)(["ecr", "get-login-password"], registry.region);
  const password = token.status === 0 ? token.stdout.trim() : "";
  if (!password) return { env: null, why: "the AWS CLI gave no registry token: check that the profile may call ecr:GetAuthorizationToken" };
  return { env: { SYFT_REGISTRY_AUTH_AUTHORITY: registry.host, SYFT_REGISTRY_AUTH_USERNAME: "AWS", SYFT_REGISTRY_AUTH_PASSWORD: password } };
}
