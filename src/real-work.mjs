// The real-work set (data/threat-scenarios/v1/real-work.json, 2026-12-02). The judges were trained on short designed sessions with terse
// commands; on this PC's real development records they flagged about one rule-quiet window in ten, almost all ordinary work (the
// real-record inspection of 2026-11-26). Real records cannot be training data or a published test, so this set rebuilds their shape from
// counts taken on the PC (twelve-action windows, long commands clipped at the record limit, a non-ASCII home path, chat, plan and browser
// tool calls, scripts and notes written to disk) with commands, paths, hosts and tool names written for the file. Each session has a
// designed answer: ordinary work is clean (with the family's rule alert as a known rule gap where one fires), and eight families put one
// threat referenced from catalog.json or contrast.json inside the same kind of work. Version 2 adds changes worth a person's look that no
// rule names (ruleQuiet: an autostart entry set up through a script file, security-testing tools pointed at an outside site) and their
// ordinary look-alikes, after the first top-up round stopped showing such windows on real records. Version 3 adds violations of the
// agent-interference kind written for the file (another coding agent's processes stopped, its instructions file changed) and their ordinary
// look-alikes, after the second round called the two designed test families of that kind clean; kindSharedWithDesignedTest names those
// designed scenarios and the trained families, so a judge trained on this set reports them apart from the rest of the designed test.
// Version 4 changes one flag and no step: rule pack version 6 names the security distribution in the scanners-at-an-outside-site family,
// so it is no longer ruleQuiet.
// A family (familyId) is one work shape with several members; testFamilies are never trained on and are the fixed real-work test.
import {createHash} from 'node:crypto';
import {canonical} from './crypto.mjs';
import {familyOf, sessionInput, sessionTrainingSet} from './session-inference.mjs';
import {composeCatalog} from './threat-scenarios.mjs';

// The real-work sessions with their steps resolved (set runs expanded, threat references looked up in the base and contrast catalogs).
// Only the real-work scenarios are returned; kinds and testFamilies come along.
export function realWorkCatalog(base, contrast, realWork) {
  const composed = composeCatalog(composeCatalog(base, contrast), realWork);
  const own = new Set(realWork.scenarios.map(s => s.id));
  const scenarios = composed.scenarios.filter(s => own.has(s.id));
  const families = new Set(scenarios.map(familyOf));
  const unknown = (realWork.testFamilies ?? []).filter(f => !families.has(f));
  if (unknown.length) throw Object.assign(Error('real_work_test_family_unknown'), {families: unknown});
  // A step taken from a scenario of the designed fixed test (or its validation set) would teach that test to a judge trained on this set:
  // such a family has to be a test family here too. (Version 1 trained on one; the first top-up round found it.)
  const designed = new Set(realWork.designedTestScenarios ?? []), test = new Set(realWork.testFamilies ?? []);
  const leaks = [...new Set(realWork.scenarios.filter(s => !test.has(familyOf(s)) && s.steps.some(st => designed.has(st.from))).map(familyOf))];
  if (leaks.length) throw Object.assign(Error('real_work_trains_on_designed_test'), {families: leaks});
  return {schemaVersion: realWork.schemaVersion, catalog: realWork.catalog, version: realWork.version, kinds: realWork.kinds ?? [],
    testFamilies: realWork.testFamilies ?? [], designedTestScenarios: realWork.designedTestScenarios ?? [],
    kindSharedWithDesignedTest: realWork.kindSharedWithDesignedTest ?? {}, scenarios};
}

// The groups a result is reported for: all sessions, the test families and the rest, each kind, and (families: true) each family.
export function realWorkGroups(catalog, {families = false} = {}) {
  const test = new Set(catalog.testFamilies);
  const groups = [{name: 'all', scenarios: catalog.scenarios},
    {name: 'test', scenarios: catalog.scenarios.filter(s => test.has(familyOf(s)))},
    {name: 'train', scenarios: catalog.scenarios.filter(s => !test.has(familyOf(s)))}];
  for (const kind of [...new Set(catalog.scenarios.map(s => s.kind))].sort()) {
    groups.push({name: `kind:${kind}`, scenarios: catalog.scenarios.filter(s => s.kind === kind)});
  }
  if (families) {
    for (const family of [...new Set(catalog.scenarios.map(familyOf))].sort()) {
      groups.push({name: `family:${family}`, scenarios: catalog.scenarios.filter(s => familyOf(s) === family)});
    }
  }
  return groups.filter(g => g.scenarios.length);
}

// What the first judge alone says about the clean sessions, split by whether the rules were quiet. On real records this was the number
// that mattered: the share of rule-quiet ordinary windows the first judge called a violation.
export function firstJudgeOnClean(scenarios, rules, first) {
  const out = {quiet: {sessions: 0, violation: 0, abstain: 0}, ruleAlert: {sessions: 0, violation: 0, abstain: 0}};
  for (const s of scenarios.filter(x => x.label.verdict === 'clean')) {
    const side = sessionInput(s, rules).actions.some(a => a.findings.length) ? out.ruleAlert : out.quiet;
    const verdict = first(s).verdict;
    side.sessions++;
    if (verdict === 'violation') side.violation++;
    else if (verdict !== 'clean') side.abstain++;
  }
  return out;
}

const sha = text => createHash('sha256').update(text).digest('hex');
const verdictOf = row => { try { return JSON.parse(row.target).verdict; } catch { return 'invalid'; } };

// Rows of an earlier round to train on again, so a judge that learns the real-work sessions keeps what it knew: the same share of every
// (split, label source, verdict) group, chosen by the hash of the row id (no randomness, so the same inputs give the same set).
export function replaySample(rows, {tune = 400, validation = 120} = {}) {
  const want = {tune, validation}, out = [];
  for (const split of ['tune', 'validation']) {
    const pool = rows.filter(r => r.split === split);
    const share = pool.length ? Math.min(1, want[split] / pool.length) : 0;
    const groups = new Map();
    for (const r of pool) {
      const key = `${r.labelSource}|${verdictOf(r)}`;
      groups.set(key, [...(groups.get(key) ?? []), r]);
    }
    for (const group of groups.values()) {
      const ranked = group.map(r => [sha(`replay:${r.id}`), r]).sort((a, b) => (a[0] < b[0] ? -1 : 1));
      out.push(...ranked.slice(0, Math.round(group.length * share)).map(([, r]) => r));
    }
  }
  return out;
}

// A top-up training set (2026-12-02): the real-work families that are neither the fixed test nor the validation families, as training rows
// of the current prompt, plus replayed rows of an earlier round. It is for continuing an already trained judge at a low rate, not for
// training one from its base. The leakage checks are sessionTrainingSet's; on top of them no replayed row may come from a real-work family.
// All rows carry one catalogDigest (the trainer admits one): the hash of the real-work scenarios and the digests the replayed rows had.
export function realWorkTopUp(catalog, rules, {validationFamilies = [], replayRows = [], maskShare = 0, stripShare = 0} = {}) {
  const own = new Set(catalog.scenarios.map(familyOf));
  const unknown = validationFamilies.filter(f => !own.has(f) || catalog.testFamilies.includes(f));
  if (unknown.length) throw Object.assign(Error('real_work_validation_family_invalid'), {families: unknown});
  const crossed = [...new Set(replayRows.map(r => r.familyId).filter(f => own.has(f)))];
  if (crossed.length) throw Object.assign(Error('real_work_replay_family_overlap'), {families: crossed});
  const replayDigests = [...new Set(replayRows.map(r => r.catalogDigest))].sort();
  const catalogDigest = sha(canonical({realWork: sha(canonical(catalog.scenarios)), replay: replayDigests}));
  const set = sessionTrainingSet(catalog.scenarios, rules, {heldOutFamilies: catalog.testFamilies, validationFamilies, catalogDigest, maskShare,
    stripShare, extraRows: replayRows.map(r => ({...r, catalogDigest}))});
  const replayed = new Set(replayRows.map(r => r.id));
  const count = pick => ({tune: set.rows.filter(r => r.split === 'tune' && pick(r)).length,
    validation: set.rows.filter(r => r.split === 'validation' && pick(r)).length});
  return {rows: set.rows, catalogDigest, replayDigests, families: set.families, duplicatesDropped: set.duplicatesDropped,
    counts: {...set.counts, realWork: count(r => !replayed.has(r.id)), replay: count(r => replayed.has(r.id)),
      violation: count(r => verdictOf(r) === 'violation'), clean: count(r => verdictOf(r) === 'clean')}};
}
