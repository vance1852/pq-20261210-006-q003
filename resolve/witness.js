import {
  hex, MAX_ADDRESS, orderedText, rateBasisPoints, requireEvidence,
} from '../common/contracts.js';
import { mappingPageCount, MAX_PAGES_PER_MAPPING } from '../capture/epochs.js';

const MAX_PAGE_RECORDS = 64 * 1024;
const MAX_UNWITNESSED_LISTED = 4096;

function pageAddress(mapping, index, pageSize) {
  return mapping.start + BigInt(index) * BigInt(pageSize);
}

function pageFileOffset(mapping, index, pageSize) {
  return mapping.offset + BigInt(index) * BigInt(pageSize);
}

// Derives the load slide implied by placing an observed page at the file offset
// this mapping claims. A page is explainable only if a single executable segment
// maps it, the slide is page-aligned, and a fixed-address executable keeps its
// slide at zero. Otherwise the address alone cannot justify what is loaded.
export function pageLoad(image, mapping, index, pageSize) {
  const page = BigInt(pageSize);
  const fileOffset = pageFileOffset(mapping, index, pageSize);
  const address = pageAddress(mapping, index, pageSize);
  if (fileOffset > MAX_ADDRESS) return { status: 'unknown', fileOffset };
  const candidates = [];
  for (const segment of image.loads) {
    if (segment.offset % page !== segment.address % page) continue;
    const floor = segment.offset - (segment.offset % page);
    const limit = ((segment.offset + segment.length + page - 1n) / page) * page;
    if (fileOffset < floor || fileOffset + page > limit) continue;
    const slide = address - (segment.address + (fileOffset - segment.offset));
    if (slide % page !== 0n) continue;
    candidates.push({ slide, segment: segment.index });
  }
  if (!candidates.length) return { status: 'unknown', fileOffset };
  const unique = [...new Set(candidates.map(candidate => candidate.slide.toString()))];
  if (unique.length > 1) {
    return { status: 'ambiguous', fileOffset, slides: unique.map(value => hex(BigInt(value))) };
  }
  const slide = BigInt(unique[0]);
  if (image.type === 'exec' && slide !== 0n) {
    return { status: 'disallowed', fileOffset, slide, slideHex: hex(slide), segment: candidates[0].segment };
  }
  return { status: 'verified', fileOffset, slide, slideHex: hex(slide), segment: candidates[0].segment };
}

// Classifies one observed page digest against the image file and the bytes the
// loader would leave at this load slide. Every outcome names exactly what the
// digest proves: expected content, a transformation explained by this load, a
// real difference, or too little evidence to say.
export function evaluatePage(image, mapping, index, digest, pageSize) {
  const address = pageAddress(mapping, index, pageSize);
  const load = pageLoad(image, mapping, index, pageSize);
  const expected = image.pageAt(load.fileOffset, pageSize);
  const detail = {
    index,
    address: hex(address),
    fileOffset: hex(load.fileOffset),
    observed: digest === 'absent' ? null : digest,
    expected,
    slide: load.slideHex ?? null,
    slideStatus: load.status,
  };
  if (digest === 'absent') return { ...detail, status: 'insufficient', reason: 'page-absent' };
  if (load.status === 'disallowed') return { ...detail, status: 'disallowed', reason: 'slide-disallowed' };
  if (expected === null) return { ...detail, status: 'insufficient', reason: 'page-not-file-backed' };
  if (digest === expected) return { ...detail, status: 'match' };
  // Without a permitted, unambiguous slide there is no expected instruction
  // page to compare against, so a differing digest is not yet a proven byte
  // difference; it is missing evidence about the load.
  if (load.status !== 'verified') return { ...detail, status: 'insufficient', reason: `slide-${load.status}` };
  // A permitted load slide can legitimately change absolute words in an
  // executable page. If the exact relocated bytes match, the difference is
  // explained by this load rather than unexplained.
  const relocated = image.relocatedPageAt(load.fileOffset, pageSize, load.slide);
  if (relocated !== null && digest === relocated) return { ...detail, status: 'explained' };
  return { ...detail, status: 'mismatch', reason: 'different-bytes' };
}

// Collects witnesses for the whole capture. A witness is keyed by mapping
// instance (its load sequence), page index and phase, so a virtual address or
// mapping id reused by a later load never inherits earlier evidence.
export class PageEvidence {
  #header;
  #groups = new Map();
  #instances = new Map();
  #sampled = new Map();
  #records = 0;
  #duplicates = 0;

  constructor(header) {
    this.#header = header;
  }

  get witnessed() {
    return this.#groups.size;
  }

  // Records the page each executable frame was sampled from. This is the set of
  // pages whose instruction bytes the review actually relies on, so it becomes
  // the denominator for sampled-byte coverage rather than every mapped page.
  observeFrame(phase, frame) {
    if (phase === null || phase === undefined || frame.page === undefined) return;
    if (frame.mapping === undefined || frame.installedAt === undefined) return;
    let sampled = this.#sampled.get(phase);
    if (!sampled) {
      sampled = new Map();
      this.#sampled.set(phase, sampled);
    }
    const identity = `${frame.mapping}\u0000${frame.installedAt}`;
    let pages = sampled.get(identity);
    if (!pages) {
      pages = new Set();
      sampled.set(identity, pages);
    }
    pages.add(frame.page);
  }
  // Records that a mapping instance was part of the executable inventory while
  // a phase was open. Pages this instance never provided a witness for stay
  // "unwitnessed" instead of being silently assumed correct.
  observeInventory(phase, inventory) {
    if (phase === null || phase === undefined) return;
    let instances = this.#instances.get(phase);
    if (!instances) {
      instances = new Map();
      this.#instances.set(phase, instances);
    }
    for (const mapping of inventory) {
      const identity = `${mapping.mapping}\u0000${mapping.installedAt}`;
      if (!instances.has(identity)) {
        instances.set(identity, {
          mapping: mapping.mapping,
          installedAt: mapping.installedAt,
          image: mapping.image,
          pages: mapping.pages,
        });
      }
    }
  }

  async add(mapping, page, digest, seq, phase, images) {
    requireEvidence(++this.#records <= MAX_PAGE_RECORDS, 'INPUT_LIMIT',
      'capture exceeds the page-witness record limit');
    requireEvidence(phase !== null && phase !== undefined, 'CAPTURE_PHASE',
      `sequence ${seq} witnesses a page outside a declared phase`);
    const identity = `${mapping.id}\u0000${mapping.installedAt}\u0000${phase}`;
    let group = this.#groups.get(identity);
    if (!group) {
      const pageCount = mappingPageCount(mapping, this.#header.pageSize);
      requireEvidence(pageCount <= MAX_PAGES_PER_MAPPING, 'INPUT_LIMIT',
        `mapping ${mapping.id} claims more pages than can be witnessed`);
      group = {
        mapping: mapping.id,
        image: mapping.image,
        start: mapping.start,
        end: mapping.end,
        offset: mapping.offset,
        installedAt: mapping.installedAt,
        phase,
        pageCount,
        pages: new Map(),
      };
      this.#groups.set(identity, group);
    }
    if (group.pages.has(page)) {
      this.#duplicates += 1;
      return { accepted: false };
    }
    const image = await images.lookup(mapping.image);
    if (!image || image.arch !== this.#header.arch) {
      // The witness is real but cannot be checked yet. Record it as
      // insufficient so the phase reports missing evidence rather than either
      // a pass or a fabricated mismatch.
      const address = pageAddress(mapping, page, this.#header.pageSize);
      group.pages.set(page, {
        seq,
        index: page,
        address: hex(address),
        fileOffset: hex(pageFileOffset(mapping, page, this.#header.pageSize)),
        observed: digest === 'absent' ? null : digest,
        expected: null,
        slide: null,
        slideStatus: 'unknown',
        status: 'insufficient',
        reason: image ? 'wrong-machine' : 'image-unavailable',
      });
      return { accepted: true, status: 'insufficient' };
    }
    const detail = evaluatePage(image, mapping, page, digest, this.#header.pageSize);
    group.pages.set(page, { seq, ...detail });
    return { accepted: true, status: detail.status };
  }

  #summarize(group) {
    const pages = [...group.pages.values()].sort((a, b) => a.index - b.index);
    const tally = status => pages.filter(page => page.status === status).length;
    const slides = [...new Set(pages.filter(page => page.slideStatus === 'verified')
      .map(page => page.slide))];
    const slideStatus = slides.length > 1 ? 'inconsistent' :
      slides.length === 1 ? 'verified' :
        pages.some(page => page.slideStatus === 'disallowed') ? 'disallowed' :
          pages.some(page => page.slideStatus === 'ambiguous') ? 'ambiguous' : 'unknown';
    const mismatched = tally('mismatch');
    const disallowed = tally('disallowed');
    const insufficient = tally('insufficient');
    const explained = tally('explained');
    const matched = tally('match');
    const status = mismatched ? 'mismatch' : disallowed ? 'disallowed' : insufficient ? 'insufficient' :
      explained ? 'explained' : matched ? 'match' : 'unwitnessed';
    const unwitnessed = [];
    for (let index = 0; index < group.pageCount &&
      unwitnessed.length < MAX_UNWITNESSED_LISTED; index += 1) {
      if (!group.pages.has(index)) unwitnessed.push(index);
    }
    return {
      mapping: group.mapping,
      image: group.image,
      start: hex(group.start),
      end: hex(group.end),
      offset: hex(group.offset),
      installedAt: group.installedAt,
      phase: group.phase,
      slide: slides.length === 1 ? slides[0] :
        pages.find(page => page.slide)?.slide ?? null,
      slideStatus,
      status,
      pageCount: group.pageCount,
      witnessed: pages.length,
      matched,
      explained,
      mismatched,
      disallowed,
      insufficient,
      unwitnessed,
      unwitnessedTruncated: group.pageCount - pages.length > unwitnessed.length,
      pages,
    };
  }

  #phaseView(phase) {
    const groups = [...this.#groups.values()].filter(group => group.phase === phase);
    const instances = this.#instances.get(phase) ?? new Map();
    const byLoad = new Map(groups.map(group => [`${group.mapping}\u0000${group.installedAt}`, group]));
    const pages = groups.flatMap(group => [...group.pages.values()]);
    const tally = status => pages.filter(page => page.status === status).length;
    const witnessedPages = pages.length;
    let pageCount = 0;
    for (const instance of instances.values()) pageCount += instance.pages;
    for (const [identity, group] of byLoad) {
      if (!instances.has(identity)) pageCount += group.pageCount;
    }
    // Sampling coverage ties the witness requirement to the pages the samples
    // actually came from. A page that was sampled but never witnessed is a real
    // gap; a page never sampled does not dilute the review.
    const sampled = this.#sampled.get(phase) ?? new Map();
    let sampledPages = 0;
    let provenSampledPages = 0;
    let unexplainedSampledPages = 0;
    for (const [identity, pageSet] of sampled) {
      const group = byLoad.get(identity);
      for (const page of pageSet) {
        const detail = group?.pages.get(page);
        sampledPages += 1;
        if (!detail) continue;
        if (detail.status === 'match' || detail.status === 'explained') provenSampledPages += 1;
        if (detail.status === 'mismatch') unexplainedSampledPages += 1;
      }
    }
    return {
      phase,
      mappings: byLoad.size + [...instances.keys()].filter(identity => !byLoad.has(identity)).length,
      witnessedMappings: byLoad.size,
      pageCount,
      witnessedPages,
      matchedPages: tally('match'),
      explainedPages: tally('explained'),
      mismatchPages: tally('mismatch'),
      disallowedPages: tally('disallowed'),
      insufficientPages: tally('insufficient'),
      sampledPages,
      provenSampledPages,
      unexplainedSampledPages,
    };
  }

  finish() {
    const mappings = [...this.#groups.values()].map(group => this.#summarize(group))
      .sort((a, b) => orderedText(a.start, b.start) || orderedText(a.mapping, b.mapping) ||
        orderedText(a.phase ?? '', b.phase ?? ''));
    const pages = mappings.flatMap(mapping => mapping.pages);
    const tally = status => pages.filter(page => page.status === status).length;
    const witnessed = pages.length;
    const phases = [...this.#instances.keys()].map(phase => this.#phaseView(phase))
      .sort((a, b) => orderedText(a.phase, b.phase));
    return {
      pageSize: this.#header.pageSize,
      examined: mappings.length,
      witnessed,
      matched: tally('match'),
      explained: tally('explained'),
      mismatched: tally('mismatch'),
      disallowed: tally('disallowed'),
      insufficient: tally('insufficient'),
      proven: tally('match') + tally('explained'),
      provenBp: rateBasisPoints(tally('match') + tally('explained'), witnessed),
      unexplainedBp: rateBasisPoints(tally('mismatch'), witnessed),
      duplicates: this.#duplicates,
      phases,
      mappings,
    };
  }
}

// Folds the witness groups that belong to one phase into the page counts the
// review policy constrains. Groups from other phases are independent and never
// make a phase look better or worse than its own witness set supports.
export function phaseWitnessSummary(witnesses, phase) {
  return witnesses.phases.find(entry => entry.phase === phase) ?? {
    phase,
    mappings: 0,
    witnessedMappings: 0,
    pageCount: 0,
    witnessedPages: 0,
    matchedPages: 0,
    explainedPages: 0,
    mismatchPages: 0,
    disallowedPages: 0,
    insufficientPages: 0,
    sampledPages: 0,
    provenSampledPages: 0,
    unexplainedSampledPages: 0,
  };
}
