import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '../common/contracts.js';
import { makeCapture, makeHeader, makePolicy, normalEvents, prepareRig } from './rig.js';

const directory = await mkdtemp(join(tmpdir(), 'airbench-acceptance-'));
try {
  const rig = prepareRig(directory);
  const cli = fileURLToPath(new URL('../bin/airbench.js', import.meta.url));
  const vault = join(directory, 'vault');
  const call = (...args) => JSON.parse(execFileSync(process.execPath, [cli, '--vault', vault, ...args],
    { encoding: 'utf8', timeout: 5000 }));
  const registration = call('register', rig.images[0]);
  assert.equal(registration.arch, 'x86_64');
  const afterDigest = sha256(await readFile(rig.images[1]));
  const base = rig.observe(rig.images[0]);
  const after = rig.observe(rig.images[1]);
  assert.notEqual(base.reading, after.reading);
  const baseline = join(directory, 'baseline.ndjson');
  const candidate = join(directory, 'candidate.ndjson');
  const policy = join(directory, 'policy.json');
  await writeFile(baseline, makeCapture(makeHeader('run-base', 'v1'), normalEvents(base, registration.digest, 3, 17)));
  await writeFile(candidate, makeCapture(makeHeader('run-candidate', 'v2'), normalEvents(after, afterDigest, 12, 8)));
  await writeFile(policy, JSON.stringify(makePolicy({
    maxUnknownBp: 10000,
    minProvenPageBp: 10000,
    maxUnexplainedPageBp: 0,
    watch: [{ symbol: 'rig_fuse', maxShareBp: 10000, maxIncreaseBp: 1500 }],
  })));
  const baseReview = call('commit', 'base', '0', baseline, policy);
  const firstReview = call('commit', 'candidate', '0', candidate, policy);
  assert.equal(baseReview.outcome, 'pass');
  assert.equal(firstReview.outcome, 'hold');
  assert.equal(firstReview.sources[0].available, false);
  // Without the candidate image the witness can only be reported as
  // insufficient; it never becomes a mismatch or a silent pass.
  assert.equal(firstReview.phases[0].witness.insufficientPages, 1);
  const later = call('register', rig.images[1]);
  assert.equal(later.digest, afterDigest);
  assert.notEqual(later.buildId, registration.buildId);
  const previous = call('replay', 'candidate', '1');
  assert.equal(previous.outcome, 'hold');
  const correction = call('commit', 'candidate', '1', candidate, policy);
  assert.equal(correction.outcome, 'pass');
  assert.equal(correction.revision, 2);
  const replay = call('replay', 'candidate', '2');
  assert.equal(replay.receipt, correction.receipt);
  const comparison = call('compare', 'base', '1', 'candidate', '2');
  assert.equal(comparison.outcome, 'regression');
  assert.equal(comparison.phases[0].watch[0].minimumDeltaBp, 4500);
  const inspection = call('inspect', 'candidate', '2');
  const leaf = inspection.report.qualification.phases[0].leaves.find(item => item.name === 'rig_fuse');
  assert.equal(leaf.example.frames[0].pc, after.fuse);
  assert.equal(leaf.example.frames[1].symbol, 'rig_cycle');
  assert.equal(leaf.example.frames[0].symbolOffset, '0x0');
  const history = call('history', 'candidate').records;
  assert.equal(history[1].parent, history[0].digest);

  // The dispatch table forces an absolute relocation into the executable page,
  // so the observed digest legitimately differs from the file. The load slide
  // explains the difference once the image is available.
  const witness = call('witness', 'candidate', '2', 'rig-code', '0');
  assert.equal(witness.page.status, 'explained');
  assert.notEqual(witness.page.observed, witness.page.expected);
  assert.equal(witness.slideStatus, 'verified');
  // The disassembly-relevant page offset is recoverable from the saved
  // evidence: address minus the proven slide equals the file offset.
  assert.equal(BigInt(witness.page.address) - BigInt(witness.slide), BigInt(witness.page.fileOffset));
  const phases = inspection.report.qualification.phases[0];
  assert.equal(phases.witness.unexplainedPages, 0);
  assert.ok(phases.witness.provenPages >= 1);
  const confirmed = call('witness', 'base', '1', 'rig-code', '0');
  assert.equal(confirmed.page.status, 'explained');

  const tampered = join(directory, 'tampered.ndjson');
  const altered = (await readFile(candidate, "utf8")).toString('utf8').trimEnd().split('\n').map(line => JSON.parse(line));
  const pageRow = altered.find(row => row.kind === 'page');
  pageRow.digest = '0'.repeat(64);
  await writeFile(tampered, altered.map(row => JSON.stringify(row)).join('\n') + '\n');
  const damaged = call('commit', 'damaged', '0', tampered, policy);
  assert.equal(damaged.outcome, 'fail');
  assert.equal(damaged.phases[0].witness.mismatchPages, 1);
  assert(damaged.phases[0].reasons.includes('unexplained-page-content'));

  console.log(JSON.stringify({
    nativeBuilds: [registration.buildId, later.buildId],
    outcomes: [baseReview.outcome, firstReview.outcome, correction.outcome, damaged.outcome],
    baselineObserved: baseReview.phases[0].observed,
    candidateObserved: correction.phases[0].observed,
    replayRevisions: [previous.revision, replay.revision],
    watchedDeltaBp: comparison.phases[0].watch[0].minimumDeltaBp,
    comparison: comparison.outcome,
    historicalAbsencePreserved: !previous.sources[0].available,
    sampleEvidence: leaf.example.frames.map(item => ({ symbol: item.symbol, role: item.role, virtual: item.virtual })),
    witness: {
      slide: witness.slide,
      slideStatus: witness.slideStatus,
      expected: witness.page.expected,
      observed: witness.page.observed,
      status: witness.page.status,
      provenPages: phases.witness.provenPages,
    },
    // A capture whose page record no permitted load transformation explains is
    // a proven difference, reported distinctly from missing evidence.
    differingPage: {
      status: damaged.phases[0].witness.mismatchPages === 1 ? 'mismatch' : 'unexpected',
      reason: damaged.phases[0].reasons.find(reason => reason === 'unexplained-page-content'),
    },
    insufficientEvidence: firstReview.phases[0].witness.insufficientPages,
  }, null, 2));
} finally {
  await rm(directory, { recursive: true, force: true });
}
