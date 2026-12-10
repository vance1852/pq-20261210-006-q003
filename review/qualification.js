import {
  decode, fields, fieldsAllowing, identifier, integer, orderedText, parseJson, rateBasisPoints,
  requireEvidence, textField,
} from '../common/contracts.js';

export const POLICY_LIMIT = 64 * 1024;
const MAX_WATCHED = 16;
const MAX_WEIGHT = 500000000;
const BASIS = 10000;

function basisPoints(value, label) {
  return integer(value, label, 0, BASIS);
}

export function readPolicy(bytes) {
  const policy = parseJson(decode(bytes, 'review policy'), 'review policy');
  fields(policy, ['schema', 'id', 'phases'], 'review policy');
  requireEvidence(policy.schema === 1, 'INVALID_POLICY', 'unsupported policy schema');
  identifier(policy.id, 'review policy id');
  requireEvidence(Array.isArray(policy.phases) && policy.phases.length > 0 && policy.phases.length <= 32,
    'INVALID_POLICY', 'policy requires one to 32 phase rules');
  const ids = new Set();
  for (const rule of policy.phases) {
    fieldsAllowing(rule, ['phase', 'minObserved', 'maxLostBp', 'maxUnknownBp', 'minCompleteStackBp', 'watch'],
      ['maxUnexplainedPageBp', 'minProvenPageBp'], 'phase rule');
    identifier(rule.phase, 'phase rule id');
    requireEvidence(!ids.has(rule.phase), 'INVALID_POLICY', `duplicate phase rule ${rule.phase}`);
    ids.add(rule.phase);
    integer(rule.minObserved, 'minObserved', 1, MAX_WEIGHT);
    basisPoints(rule.maxLostBp, 'maxLostBp');
    basisPoints(rule.maxUnknownBp, 'maxUnknownBp');
    basisPoints(rule.minCompleteStackBp, 'minCompleteStackBp');
    basisPoints(rule.minProvenPageBp ?? 0, 'minProvenPageBp');
    basisPoints(rule.maxUnexplainedPageBp ?? 0, 'maxUnexplainedPageBp');
    requireEvidence(Array.isArray(rule.watch) && rule.watch.length <= MAX_WATCHED,
      'INVALID_POLICY', `at most ${MAX_WATCHED} watched functions are allowed in a phase`);
    const names = new Set();
    for (const contract of rule.watch) {
      fields(contract, ['symbol', 'maxShareBp', 'maxIncreaseBp'], 'watched function');
      textField(contract.symbol, 'watched symbol', 512);
      requireEvidence(!names.has(contract.symbol), 'INVALID_POLICY', `duplicate watch ${contract.symbol}`);
      names.add(contract.symbol);
      basisPoints(contract.maxShareBp, 'maxShareBp');
      basisPoints(contract.maxIncreaseBp, 'maxIncreaseBp');
    }
  }
  return policy;
}

function above(numerator, denominator, cap) {
  return denominator > 0 && numerator * BASIS > denominator * cap;
}

function below(numerator, denominator, floor) {
  return denominator > 0 && numerator * BASIS < denominator * floor;
}

function assessWatch(watch, phase) {
  const matches = phase.leaves.filter(leaf => leaf.name === watch.symbol);
  const candidates = matches.map(({ image, start, weight }) => ({ image, start, weight }));
  const unknown = phase.observed - phase.resolved + phase.lost;
  const total = phase.observed + phase.lost;
  const unambiguous = matches.length <= 1;
  const weight = unambiguous ? matches[0]?.weight ?? 0 : null;
  const ceiling = unambiguous ? weight + unknown : null;
  let outcome = 'within-limit';
  if (!unambiguous) outcome = 'ambiguous';
  else if (!total) outcome = 'no-evidence';
  else if (above(weight, total, watch.maxShareBp)) outcome = 'exceeds-limit';
  else if (above(ceiling, total, watch.maxShareBp)) outcome = 'uncertain';
  return {
    symbol: watch.symbol,
    maxShareBp: watch.maxShareBp,
    maxIncreaseBp: watch.maxIncreaseBp,
    candidates,
    minimumWeight: weight,
    maximumWeight: ceiling,
    minimumShareBp: weight === null ? null : rateBasisPoints(weight, total),
    maximumShareBp: ceiling === null ? null : rateBasisPoints(ceiling, total),
    outcome,
  };
}

function evaluatePhase(phase, rule) {
  const { observed, lost, resolved, completeStacks } = phase;
  const total = observed + lost;
  const unknown = observed - resolved;
  // Missing or thin evidence holds the phase: it is not a finding either way.
  const gaps = [];
  if (observed < rule.minObserved) gaps.push('insufficient-samples');
  if (above(lost, total, rule.maxLostBp)) gaps.push('loss-over-limit');
  if (above(unknown, observed, rule.maxUnknownBp)) gaps.push('unknown-leaves-over-limit');
  if (below(completeStacks, observed, rule.minCompleteStackBp)) gaps.push('incomplete-stacks');
  const witness = witnessSummary(phase, rule);
  // Coverage is measured on the pages the samples actually came from. Without a
  // witness for a sampled page the phase cannot prove what instructions ran,
  // however well the sample attributes by build identity.
  if ((rule.minProvenPageBp ?? 0) > 0 && witness.sampledPages > 0 &&
    witness.provenSampledPages === 0) {
    gaps.push('page-witness-absent');
  } else if (below(witness.provenSampledPages, witness.sampledPages, rule.minProvenPageBp ?? 0)) {
    gaps.push('page-witness-incomplete');
  }
  // An observed page that no permitted load transformation explains is a
  // provable contradiction that fails the phase even if other quality gaps
  // exist, whether or not that page carried a sample.
  const unexplained = above(witness.unexplainedPages, witness.witnessedPages,
    rule.maxUnexplainedPageBp ?? 0);
  const watch = rule.watch.map(contract => assessWatch(contract, phase));
  const overLimit = watch.some(item => item.outcome === 'exceeds-limit');
  const uncertain = watch.some(item => ['ambiguous', 'uncertain', 'no-evidence'].includes(item.outcome));
  const reasons = [...gaps];
  if (overLimit) reasons.push('watched-function-over-limit');
  if (unexplained) reasons.push('unexplained-page-content');
  if (uncertain) reasons.push('watched-function-unsettled');
  const canJudge = gaps.length === 0;
  // A reported page mismatch is a direct contradiction of the sampled bytes:
  // it fails the phase regardless of other evidence quality. A watched share
  // over its limit still needs the quality gates before it is called a failure.
  let outcome = 'pass';
  if (unexplained) outcome = 'fail';
  else if (!canJudge) outcome = 'hold';
  else if (overLimit) outcome = 'fail';
  else if (uncertain) outcome = 'hold';
  return {
    ...phase,
    outcome,
    reasons,
    rates: {
      lostBp: rateBasisPoints(lost, total),
      unknownLeafBp: rateBasisPoints(unknown, observed),
      completeStackBp: rateBasisPoints(completeStacks, observed),
    },
    witness,
    watch: watch.sort((a, b) => orderedText(a.symbol, b.symbol)),
  };
}

// A phase's witnessed pages are the pages of executable mappings observed with
// page records while that phase was open. The count is a requirement on the
// capture itself, so a phase without witnesses cannot pass merely because its
// sampled functions happened to resolve by build identity.
function witnessSummary(phase, rule) {
  const seen = phase.pageWitnesses ?? {
    pageCount: 0, witnessedPages: 0, matchedPages: 0, explainedPages: 0,
    mismatchPages: 0, insufficientPages: 0, disallowedPages: 0,
    sampledPages: 0, provenSampledPages: 0, unexplainedSampledPages: 0,
  };
  return {
    ...seen,
    provenPages: seen.matchedPages + seen.explainedPages,
    unexplainedPages: seen.mismatchPages,
    minimumProvenPageBp: rule.minProvenPageBp ?? 0,
    maximumUnexplainedPageBp: rule.maxUnexplainedPageBp ?? 0,
  };
}

export function qualify(attribution, policy) {
  const rules = new Map(policy.phases.map(rule => [rule.phase, rule]));
  requireEvidence(attribution.phases.length === rules.size &&
    attribution.phases.every(phase => rules.has(phase.id)), 'INVALID_POLICY',
  'policy must cover exactly the capture phases');
  const phases = attribution.phases.map(phase => evaluatePhase(phase, rules.get(phase.id)));
  const outcome = phases.some(phase => phase.outcome === 'hold') ? 'hold' :
    phases.some(phase => phase.outcome === 'fail') ? 'fail' : 'pass';
  return {
    policy: policy.id,
    outcome,
    phases,
  };
}
