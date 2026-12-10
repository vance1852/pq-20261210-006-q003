import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { sha256 } from '../common/contracts.js';
import { ImageCatalog } from '../images/catalog.js';
import { attributeCapture } from '../resolve/attribution.js';
import { PageEvidence, evaluatePage } from '../resolve/witness.js';
import { makeCapture, makeHeader, makePolicy, normalEvents, prepareRig, sample } from '../samples/rig.js';
import { elfBytes, logicalMap, logicalPc } from '../samples/synthetic-elf.js';

const header = makeHeader('witness-check', 'v1');
const begin = { kind: 'begin', phase: 'stabilize' };
const end = { kind: 'end', phase: 'stabilize' };

async function catalogue(t) {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-witness-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const catalog = new ImageCatalog(join(directory, 'vault'));
  return {
    directory,
    catalog,
    async add(bytes) {
      const path = join(directory, sha256(bytes));
      await writeFile(path, bytes);
      return catalog.register(path);
    },
  };
}

const page = (mapping, index, digest) => ({ kind: 'page', mapping, page: index, digest });

test('a witness carries the load slide for a permitted transformation and no others', async t => {
  const { catalog } = await catalogue(t);
  const rig = prepareRig(await mkdtemp(join(tmpdir(), 'airbench-native-')));
  t.after(async () => rm(rig.images[0].replace(/rig-before\.so$/, ''), { recursive: true, force: true }));
  const registration = await catalog.register(rig.images[0]);
  const observed = rig.observe(rig.images[0]);
  const data = makeCapture(header, normalEvents(observed, registration.digest, 3, 17));
  const attribution = await attributeCapture(data, catalog.view());
  const [mapping] = attribution.witnesses.mappings;
  // The dispatch-table rebuild leaves an absolute word in the executable page,
  // so the observed digest differs from the file and only the live slide
  // explains it.
  assert.equal(mapping.status, 'explained');
  assert.equal(mapping.slideStatus, 'verified');
  assert.equal(mapping.pages[0].status, 'explained');
  assert.notEqual(mapping.pages[0].observed, mapping.pages[0].expected);
  assert.equal(BigInt(mapping.pages[0].address) - BigInt(mapping.slide),
    BigInt(mapping.pages[0].fileOffset));
});

test('a witness from one load is not inherited by a later mapping at the same address', async t => {
  const { add, catalog } = await catalogue(t);
  const first = await add(elfBytes());
  const second = await add(elfBytes({ identity: 0xde, customSymbols: [
    { name: 'replacement', offset: 16, size: 16 },
  ] }));
  const base = 0x60000000n;
  const filePage = elfBytes().subarray(0x1000, 0x2000);
  const data = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(first.digest, base)] },
    begin,
    page('main', 0, sha256(filePage)),
    sample(logicalPc(16, base), 2),
    { kind: 'gap', lostSamples: 0 },
    { kind: 'map', mapping: logicalMap(second.digest, base) },
    sample(logicalPc(16, base), 3),
    end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const groups = attribution.witnesses.mappings;
  // Two distinct mapping instances are witnessed, but only the first provides a
  // page; the second never inherits the first load's evidence.
  assert.equal(groups.length, 1);
  assert.equal(groups[0].installedAt, 1);
  assert.equal(attribution.phases[0].pageWitnesses.witnessedPages, 1);
  assert.equal(groups[0].status, 'match');
});

test('a matching page witness proves expected instruction bytes', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const filePage = elfBytes().subarray(0x1000, 0x2000);
  const base = 0x60000000n;
  const data = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest, base)] },
    begin,
    page('main', 0, sha256(filePage)),
    sample(logicalPc(16, base), 4),
    end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const pages = attribution.witnesses.mappings[0].pages;
  assert.deepEqual(pages.map(item => item.status), ['match']);
  assert.equal(attribution.phases[0].pageWitnesses.matchedPages, 1);
  assert.equal(attribution.phases[0].pageWitnesses.witnessedPages, 1);
});

test('an unbacked page index reports insufficient rather than a mismatch', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  // Extend the same mapping by one page past the file-backed extent.
  const mapping = logicalMap(entry.digest);
  mapping.end = `0x${(BigInt(mapping.end) + 0x1000n).toString(16)}`;
  const data = makeCapture(header, [
    { kind: 'snapshot', mappings: [mapping] },
    begin,
    page('main', 1, 'e'.repeat(64)),
    sample(logicalPc(16), 4),
    end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const [detail] = attribution.witnesses.mappings[0].pages;
  assert.equal(detail.status, 'insufficient');
  assert.equal(detail.reason, 'page-not-file-backed');
});

test('a fixed-address executable rejects a relocated witness instead of explaining it', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes({ type: 2 }));
  const filePage = elfBytes({ type: 2 }).subarray(0x1000, 0x2000);
  const data = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest, 0x9000n)] },
    begin,
    page('main', 0, sha256(filePage)),
    sample('0x9010', 2),
    end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const [detail] = attribution.witnesses.mappings[0].pages;
  assert.equal(detail.status, 'disallowed');
  assert.equal(detail.slideStatus, 'disallowed');
});

test('page witnesses are constrained to the phase and mapping extent they were taken in', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const filePage = elfBytes().subarray(0x1000, 0x2000);
  const data = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    page('main', 0, sha256(filePage)),
    page('main', 1, sha256(filePage)),
    sample(logicalPc(16), 2),
    end,
  ]);
  // The synthetic image maps a single page, so a second page index is outside
  // the witnessed range.
  await assert.rejects(attributeCapture(data, catalog.view()), { code: 'PAGE_RANGE' });
});

test('review downgrades a phase whose only page witness is missing or unexplained', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const filePage = elfBytes().subarray(0x1000, 0x2000);
  const policy = Buffer.from(JSON.stringify(makePolicy({ minProvenPageBp: 10000, maxUnexplainedPageBp: 0 })));
  const absent = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, sample(logicalPc(16), 2), sample(logicalPc(32), 10), end,
  ]);
  const { qualify, readPolicy } = await import('../review/qualification.js');
  const without = qualify(await attributeCapture(absent, catalog.view()), readPolicy(policy));
  assert.equal(without.outcome, 'hold');
  assert(without.phases[0].reasons.includes('page-witness-absent'));
  const damaged = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, page('main', 0, '0'.repeat(64)),
    sample(logicalPc(16), 2), sample(logicalPc(32), 10), end,
  ]);
  const broken = qualify(await attributeCapture(damaged, catalog.view()), readPolicy(policy));
  assert.equal(broken.outcome, 'fail');
  assert(broken.phases[0].reasons.includes('unexplained-page-content'));
  const sound = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, page('main', 0, sha256(filePage)),
    sample(logicalPc(16), 2), sample(logicalPc(32), 10), end,
  ]);
  const passing = qualify(await attributeCapture(sound, catalog.view()), readPolicy(policy));
  // The archive lacks nothing and the page is proven, so the evidence meets
  // the policy and the phase passes.
  assert.equal(passing.outcome, 'pass');
});

test('coverage follows the pages that were sampled, not every mapped page', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const filePage = elfBytes().subarray(0x1000, 0x2000);
  const policy = Buffer.from(JSON.stringify(makePolicy({ minProvenPageBp: 10000, maxUnexplainedPageBp: 0 })));
  const { qualify, readPolicy } = await import('../review/qualification.js');
  // The sample lands on the page with no witness; witnessing a different page
  // does not cover it.
  const mapping = logicalMap(entry.digest);
  mapping.end = '0x60002000';
  const data = makeCapture(header, [
    { kind: 'snapshot', mappings: [mapping] },
    begin,
    page('main', 0, sha256(filePage)),
    sample('0x60001010', 4),
    end,
  ]);
  const report = qualify(await attributeCapture(data, catalog.view()), readPolicy(policy));
  assert.equal(report.phases[0].witness.sampledPages, 1);
  assert.equal(report.phases[0].witness.provenSampledPages, 0);
  assert.equal(report.outcome, 'hold');
  // The sampled page is not covered, so the phase cannot claim running bytes
  // were proven even though a sibling page matched the file.
  assert(report.phases[0].reasons.some(reason =>
    reason === 'page-witness-absent' || reason === 'page-witness-incomplete'));
});

test('a page evaluated outside an image is unverifiable, never a fabricated match', () => {
  const mapping = { id: 'main', start: 0x60000000n, end: 0x60001000n, offset: 0x1000n };
  const detail = evaluatePage({ pageAt: () => null, relocatedPageAt: () => null, loads: [], type: 'dyn' },
    mapping, 0, 'f'.repeat(64), 4096);
  assert.equal(detail.status, 'insufficient');
});

test('the same file at two different load slides is explained at each slide', async t => {
  const { catalog, directory } = await catalogue(t);
  const { execFileSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const source = fileURLToPath(new URL('../fixtures/native/control.c', import.meta.url));
  const path = join(directory, 'reloc.so');
  execFileSync('clang', ['-O2', '-Wall', '-Wextra', '-Werror', '-fPIC', '-shared',
    '-Wl,--build-id=sha1', '-Wl,-z,notext', source, '-o', path]);
  const registration = await catalog.register(path);
  const { image } = await catalog.read(registration.digest);
  for (const slide of [0x6ffffff00000n, 0x5aaa00000000n]) {
    const start = 0x1000n + slide;
    const mapping = { id: 'm', image: registration.digest, start, end: start + 0x1000n, offset: 0x1000n };
    const load = (await import('../resolve/witness.js')).pageLoad(image, mapping, 0, 4096);
    const digest = image.relocatedPageAt(load.fileOffset, 4096, load.slide);
    const result = evaluatePage(image, mapping, 0, digest, 4096);
    // The file is unchanged, but the loader-applied relocation depends on the
    // slide, so the runtime page digest differs between the two loads.
    assert.equal(result.status, 'explained');
    assert.notEqual(result.observed, result.expected);
    assert.equal(result.slide, `0x${slide.toString(16)}`);
  }
});

test('a mismatched page does not invalidate an independent witness on another mapping', async t => {
  const { add, catalog } = await catalogue(t);
  const good = await add(elfBytes({ identity: 0xab }));
  const bad = await add(elfBytes({ identity: 0xcd }));
  const goodPage = elfBytes({ identity: 0xab }).subarray(0x1000, 0x2000);
  const data = makeCapture(header, [
    { kind: 'snapshot', mappings: [
      logicalMap(good.digest, 0x60000000n, 'good'), logicalMap(bad.digest, 0x80000000n, 'bad'),
    ] },
    begin,
    page('good', 0, sha256(goodPage)),
    page('bad', 0, '0'.repeat(64)),
    sample(logicalPc(16), 2), sample(logicalPc(32), 8),
    end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const statuses = Object.fromEntries(attribution.witnesses.mappings.map(item => [item.mapping, item.status]));
  assert.deepEqual(statuses, { good: 'match', bad: 'mismatch' });
  // The intact witness still proves its mapping even though a sibling page
  // differs, so an engineer can rely on it for review.
  const intact = attribution.witnesses.mappings.find(item => item.mapping === 'good');
  assert.equal(intact.pages[0].status, 'match');
});

test('trace explains a page witness with the same evidence as the phase review', async t => {
  const { add, catalog } = await catalogue(t);
  const { traceWindow } = await import('../resolve/trace.js');
  const entry = await add(elfBytes());
  const filePage = elfBytes().subarray(0x1000, 0x2000);
  const data = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    page('main', 0, sha256(filePage)),
    page('main', 0, '0'.repeat(64)),
    sample(logicalPc(16), 4),
    end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const timeline = await traceWindow(data, catalog.view(attribution.sources), 3, 4);
  assert.deepEqual(timeline.records.map(row => row.kind), ['page', 'page']);
  assert.equal(timeline.records[0].status, 'match');
  // A repeated witness for the same mapping page is still explained, but the
  // phase review keeps only the first observation.
  assert.equal(timeline.records[1].status, 'mismatch');
  assert.equal(attribution.witnesses.duplicates, 1);
});
