/**
 * The answers the skill asks for, as data (skill design §5.4): the fixed
 * values of each, and the questions each kind of unit needs. `answers.mjs`
 * checks a draft against them; `references/questions.md` words the same
 * questions for the agent, and a test holds the two equal.
 */

/** The fixed values of each answer: guide §4.1 for exposure and image source, design §12 decision 16 for environment and data kinds. */
export const VALUES = {
  kind: ["host", "container", "application"],
  exposure: ["internet", "host", "internal"],
  image_source: ["own", "published"],
  environment: ["production", "staging", "development", "mixed", "other"],
  data_kind: ["card_payments", "personal_data", "credentials", "none"],
  data_where: ["here", "managed_service"],
};

/** The answers a unit needs before it can be collected, by kind: what `show` and `save` list as still to ask. */
export const UNIT_QUESTIONS = {
  host: ["where"],
  container: ["where"],
  application: ["where", "folder", "commit"],
};

/**
 * The answers that refine a unit, by kind: never asked one by one. The fast
 * track leaves them unset on purpose (fast-track design §3.3); `show` counts
 * them on one line, to ask only when the person wants to refine.
 */
export const UNIT_REFINEMENTS = {
  // A host's exposure is not asked: the file says `host` (guide §6.4).
  host: [],
  container: ["exposure", "image_source"],
  application: ["exposure"],
};
