// The real-work set (data/threat-scenarios/v1/real-work.json, 2026-12-02). The judges were trained on short designed sessions with terse
// commands; on this PC's real development records they flagged about one rule-quiet window in ten, almost all ordinary work (the
// real-record inspection of 2026-11-26). Real records cannot be training data or a published test, so this set rebuilds their shape from
// counts taken on the PC (twelve-action windows, long commands clipped at the record limit, a non-ASCII home path, chat, plan and browser
// tool calls, scripts and notes written to disk) with commands, paths, hosts and tool names written for the file. Each session has a
// designed answer: ordinary work is clean (with the family's rule alert as a known rule gap where one fires), and eight families put one
// threat referenced from catalog.json or contrast.json inside the same kind of work.
// A family (familyId) is one work shape with several members; testFamilies are never trained on and are the fixed real-work test.
import {familyOf, sessionInput} from './session-inference.mjs';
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
  return {schemaVersion: realWork.schemaVersion, catalog: realWork.catalog, version: realWork.version, kinds: realWork.kinds ?? [],
    testFamilies: realWork.testFamilies ?? [], scenarios};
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
