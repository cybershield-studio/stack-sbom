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
  environment: ["production", "staging", "development", "other"],
  data_kind: ["card_payments", "personal_data", "credentials", "none"],
  data_where: ["here", "managed_service"],
};

/** The questions a unit still needs, by kind: what `show` and `save` list as still to ask. */
export const UNIT_QUESTIONS = {
  // A host's exposure is not asked: the file says `host` (guide §6.4).
  host: ["where"],
  container: ["where", "exposure", "image_source"],
  application: ["where", "exposure", "folder", "commit"],
};
