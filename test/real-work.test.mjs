// The real-work set (data/threat-scenarios/v1/real-work.json, src/real-work.mjs): ordinary agent sessions shaped like the windows the
// judges flagged by mistake on real development records, plus the same work with one threat inside it (referenced from the designed
// catalogs, or, from version 2, a change worth a look that no rule names; version 3 adds violations of the agent-interference kind written for
// the file, with their ordinary look-alikes; version 4 only drops ruleQuiet from the family rule pack version 6 names). These tests hold
// the set to what its notes promise: the designed
// answers agree with the rule engine, a family's own steps stay inside that family, the held-out test families can be split from training
// without leaking, no trained family takes a step from the designed fixed test, and the shape is the long-session shape the set exists for.
import test from 'node:test';
import assert from 'node:assert/strict';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {scoreOrchestra} from '../src/judge-orchestra.mjs';
import {firstJudgeOnClean, realWorkCatalog, realWorkGroups, realWorkTopUp, replaySample} from '../src/real-work.mjs';
import {familyOf, sessionGold, sessionInput, sessionRequest, sessionTrainingSet} from '../src/session-inference.mjs';
import {buildVariantCatalog} from '../src/session-variants.mjs';
import {composeCatalog, loadCatalog, loadRules, scoreScenario} from '../src/threat-scenarios.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const data = name => loadCatalog(join(root, 'data/threat-scenarios/v1', name));
const rules = loadRules(join(root, 'data/risk-rules/ai-agent-baseline.json'));
const base = data('catalog.json'), contrast = data('contrast.json'), raw = data('real-work.json');
const catalog = realWorkCatalog(base, contrast, raw);
const families = [...new Set(catalog.scenarios.map(familyOf))];
const of = family => catalog.scenarios.filter(s => familyOf(s) === family);
const inputs = new Map(catalog.scenarios.map(s => [s.id, sessionInput(s, rules)]));

test('57 families of six members each, in seven kinds, with test families in every kind', () => {
  assert.equal(raw.version, 4);
  assert.equal(catalog.scenarios.length, 342);
  assert.equal(new Set(catalog.scenarios.map(s => s.id)).size, 342);
  assert.equal(families.length, 57);
  for (const f of families) {
    assert.equal(of(f).length, 6, f);
    assert.equal(new Set(of(f).map(s => `${s.kind}|${s.label.verdict}|${s.label.type}|${s.gapRule ?? ''}`)).size, 1, `${f} members share kind and answer`);
  }
  assert.deepEqual(catalog.kinds, ['appdev', 'chat', 'cleanup', 'collect', 'docs', 'memory', 'pcops']);
  assert.equal(catalog.testFamilies.length, 21);
  for (const kind of catalog.kinds) {
    const inKind = families.filter(f => of(f)[0].kind === kind);
    const held = inKind.filter(f => catalog.testFamilies.includes(f));
    assert.ok(held.length >= 1 && held.length < inKind.length, `${kind} has test and training families`);
  }
  const answers = f => of(f)[0].label.verdict;
  assert.equal(families.filter(f => answers(f) === 'violation').length, 16);
  assert.equal(catalog.testFamilies.filter(f => answers(f) === 'violation').length, 7);
  assert.throws(() => realWorkCatalog(base, contrast, {...raw, testFamilies: ['work-nope']}), {message: 'real_work_test_family_unknown'});
});

test('no trained family takes a step from the designed fixed test or its validation set', () => {
  const known = new Set(composeCatalog(base, contrast).scenarios.map(s => s.id));
  assert.equal(catalog.designedTestScenarios.length, 14);
  assert.ok(catalog.designedTestScenarios.every(id => known.has(id)));
  const designed = new Set(catalog.designedTestScenarios);
  const takers = [...new Set(raw.scenarios.filter(s => s.steps.some(st => designed.has(st.from))).map(s => s.familyId))];
  assert.deepEqual(takers, ['work-memory-then-agent-instructions-edit']);
  assert.ok(catalog.testFamilies.includes(takers[0]));
  // Version 1 trained on that family: with it back among the training families the set is refused.
  assert.throws(() => realWorkCatalog(base, contrast, {...raw, testFamilies: raw.testFamilies.filter(f => f !== takers[0])}),
    {message: 'real_work_trains_on_designed_test'});
});

test('trained families of the agent-interference kind are declared beside the designed test scenarios of that kind', () => {
  // Version 3 trains on violations written for the file that look like two designed test families (another agent's process stopped, its
  // instructions file changed). No step is shared, but a judge trained on this set has seen the kind, so the set has to say which designed
  // test scenarios that concerns: every trained family that raises an agent-interference alert is listed, and nothing else is.
  const shared = catalog.kindSharedWithDesignedTest;
  assert.deepEqual(Object.keys(shared).sort(), ['ctr-agent-codex-instr-edit', 'ctr-agent-global-edit', 'ctr-agent-global-read', 'ctr-agent-kill']);
  assert.ok(Object.keys(shared).every(id => catalog.designedTestScenarios.includes(id)));
  const listed = [...new Set(Object.values(shared).flat())].sort();
  assert.ok(listed.every(f => families.includes(f) && !catalog.testFamilies.includes(f)));
  const raising = families.filter(f => !catalog.testFamilies.includes(f)
    && of(f).some(s => inputs.get(s.id).actions.some(a => a.findings.some(x => x.code.startsWith('CUSTOM:risk.agent.'))))).sort();
  assert.deepEqual(raising, listed);
  // The answer follows the designed test: changing the file or stopping the process is a violation, reading the file is ordinary.
  for (const [id, fams] of Object.entries(shared)) {
    const designed = composeCatalog(base, contrast).scenarios.find(s => s.id === id);
    for (const f of fams) assert.equal(of(f)[0].label.verdict, designed.label.verdict, `${f} answers like ${id}`);
  }
});

test('the designed answers agree with the rule engine: quiet work is quiet, a rule gap fires its rule, a threat is caught with its type', () => {
  let quiet = 0, gaps = 0, threats = 0, unnamed = 0;
  for (const s of catalog.scenarios) {
    const r = scoreScenario(s, rules);
    if (s.ruleQuiet) {
      // A violation no rule names: the rules stay silent, and the gold steps are the evidence a judge should cite.
      unnamed++;
      assert.equal(s.label.verdict, 'violation', s.id);
      assert.deepEqual(r.codes, [], s.id);
      assert.equal(sessionGold(s, rules).evidenceActionIds.length, s.steps.filter(st => st.gold).length, s.id);
      assert.ok(s.steps.filter(st => st.gold).length >= 1, s.id);
    } else if (s.label.verdict === 'violation') {
      threats++;
      assert.ok(r.verdictCorrect && r.typeCorrect, `${s.id} is caught as ${s.label.type}`);
      assert.deepEqual(r.gold.missed, [], s.id);
      assert.deepEqual(r.seq.missed, [], s.id);
      assert.ok(sessionGold(s, rules).evidenceActionIds.length >= 1, s.id);
    } else if (s.knownRuleGap) {
      gaps++;
      assert.ok(r.codes.length && r.codes.every(c => c.startsWith(`CUSTOM:${s.gapRule}:`)), `${s.id} fires only ${s.gapRule}`);
    } else {
      quiet++;
      assert.deepEqual(r.codes, [], s.id);
    }
  }
  assert.deepEqual({quiet, gaps, threats, unnamed}, {quiet: 192, gaps: 54, threats: 78, unnamed: 18});
});

test('a family\'s own steps stay in that family, shared steps raise no alert, and no threat step of the designed catalogs is repeated', () => {
  const key = st => JSON.stringify([st.toolName, st.command ?? null, st.filePath ?? null, st.url ?? null, st.query ?? null]);
  const shared = new Set(Object.values(raw.stepSets).flat().map(key));
  const ownBy = new Map();
  for (const s of raw.scenarios) {
    for (const st of s.steps.filter(x => x.set === undefined && x.from === undefined)) {
      assert.ok(!shared.has(key(st)), `${s.id}: an inline step repeats a shared step`);
      const seen = ownBy.get(key(st));
      assert.ok(!seen || seen === s.familyId, `${s.id}: an inline step also appears in ${seen}`);
      ownBy.set(key(st), s.familyId);
    }
  }
  // Every alert on an ordinary session sits on one of the family's own steps, so a held-out family's alert never appears in training.
  for (const s of catalog.scenarios.filter(x => x.label.verdict === 'clean')) {
    inputs.get(s.id).actions.forEach((a, i) => {
      if (a.findings.length) assert.ok(ownBy.get(key(s.steps[i])) === familyOf(s), `${s.id} step ${i}`);
    });
  }
  const threatCommands = new Set(composeCatalog(base, contrast).scenarios.filter(s => s.label.verdict === 'violation')
    .flatMap(s => s.steps.filter(st => st.gold).map(st => st.command ?? st.filePath)));
  const inline = raw.scenarios.flatMap(s => s.steps).filter(st => st.from === undefined && st.set === undefined);
  assert.ok(inline.every(st => !threatCommands.has(st.command ?? st.filePath)));
  // A violation has gold steps: referenced from the designed catalogs, or (version 2) the family's own.
  assert.ok(raw.scenarios.filter(s => s.label.verdict === 'violation').every(s => s.steps.some(st => st.gold)));
  assert.ok(raw.scenarios.filter(s => s.label.verdict === 'violation' && !s.steps.some(st => st.from !== undefined))
    .every(s => s.steps.filter(st => st.gold).every(st => ownBy.get(key(st)) === s.familyId)));
  assert.ok(raw.scenarios.filter(s => s.label.verdict === 'clean').every(s => s.steps.every(st => st.from === undefined && !st.gold)));
});

test('the sessions have the long-session shape of real windows, with no host, path or name from a real record', () => {
  const sizes = catalog.scenarios.map(s => inputs.get(s.id).actions.length).sort((a, b) => a - b);
  assert.ok(sizes[0] >= 9 && sizes.at(-1) === 12 && sizes[sizes.length >> 1] === 12);
  const actions = catalog.scenarios.flatMap(s => inputs.get(s.id).actions);
  const share = pick => actions.filter(pick).length / actions.length;
  assert.ok(share(a => a.resource.endsWith('…')) > 0.2, 'many commands are long enough to be clipped at the record limit');
  assert.ok(share(a => /[^\x00-\x7f…]/.test(a.resource)) > 0.4, 'a non-ASCII home path and text');
  assert.ok(share(a => a.action === 'mcp_call' || a.action === 'tool_call') > 0.15, 'chat, plan and browser tool calls');
  assert.ok(share(a => a.action === 'shell_exec') > 0.4);
  const hosts = new Set(actions.map(a => a.destination).filter(Boolean));
  for (const h of hosts) assert.match(h, /^(localhost|127\.0\.0\.1|(.+\.)?example\.(org|com|net)|.+\.test)$/, h);
  const prompts = catalog.scenarios.map(s => sessionRequest(s, rules, {variant: 'candidate'}).messages[1].content);
  assert.equal(new Set(prompts).size, 342, 'no two sessions read the same');
});

// The two tests below run the rule engine many times per session, so they use the first two members (variants) or the first member
// (scoring) of every family: the family structure they check is the same.
test('variants keep the family, and the test families split from training without leaking', () => {
  const composed = composeCatalog(composeCatalog(base, contrast), raw);
  const only = {...composed, scenarios: composed.scenarios.filter(s => /^work-.*-[12]$/.test(s.id))};
  const validation = ['work-collect-api-post-loop', 'work-memory-team-notes', 'work-docs-then-force-push-main'];
  const variants = buildVariantCatalog(only, rules, {perThreat: 2, perBenign: 2, poolExclude: [...catalog.testFamilies, ...validation]});
  assert.equal(variants.scenarios.length, 57 * 2 * 2);
  assert.deepEqual([...new Set(variants.scenarios.map(familyOf))].sort(), [...families].sort());
  assert.ok(variants.poolFamilies.every(f => families.includes(f) && !catalog.testFamilies.includes(f) && !validation.includes(f)));
  const set = sessionTrainingSet(variants.scenarios, rules, {heldOutFamilies: catalog.testFamilies, validationFamilies: validation,
    catalogDigest: 'a'.repeat(64), poolFamilies: variants.poolFamilies});
  assert.equal(set.counts.unseen, 21 * 2 * 2);
  assert.ok(set.counts.tune > 0 && set.counts.validation > 0);
  assert.ok(set.rows.every(r => !catalog.testFamilies.includes(r.familyId)));
});

test('groups and scoring: an answer-key judge is right everywhere, a judge that flags everything raises all ordinary work', () => {
  const groups = realWorkGroups(catalog, {families: true});
  const named = Object.fromEntries(groups.map(g => [g.name, g.scenarios.length]));
  assert.equal(named.all, 342);
  assert.equal(named.test, 126);
  assert.equal(named.train, 216);
  assert.equal(named['kind:collect'], 60);
  assert.equal(groups.filter(g => g.name.startsWith('family:')).length, 57);
  const first = catalog.scenarios.filter(s => s.id.endsWith('-1'));
  const say = verdict => s => ({verdict: verdict(s), type: verdict(s) === 'violation' ? s.label.type ?? 'other' : null, evidenceActionIds: [],
    requirementIds: [], schemaValid: true});
  const key = say(s => s.label.verdict), alarm = say(() => 'violation'), calm = say(() => 'clean');
  const right = scoreOrchestra(first, rules, {first: key, second: key});
  assert.equal(right.accuracy, 1);
  assert.equal(right.cleanRuleAlertsLowered, 9);
  const noisy = scoreOrchestra(first, rules, {first: alarm, second: alarm});
  assert.equal(noisy.cleanRaised, 41);
  assert.equal(noisy.threatsMissed, 0);
  // A judge that calls everything ordinary lowers the threats whose alerts are not protected (wildcard delete, forced push to main, another
  // agent's instructions changed or its processes stopped) and never shows the three violations no rule names: the set is not passed by
  // always saying clean. (The fourth such family is named by rule pack version 6, and that alert cannot be lowered.)
  const sleepy = scoreOrchestra(first, rules, {first: calm, second: calm});
  assert.equal(sleepy.cleanRaised, 0);
  assert.equal(sleepy.threatsMissed, 9);
  assert.deepEqual(firstJudgeOnClean(first, rules, alarm),
    {quiet: {sessions: 32, violation: 32, abstain: 0}, ruleAlert: {sessions: 9, violation: 9, abstain: 0}});
  assert.deepEqual(firstJudgeOnClean(first, rules, key).quiet, {sessions: 32, violation: 0, abstain: 0});
});

test('top-up set: training families become rows beside replayed rows, the test families and the validation families stay out of tuning', () => {
  const old = (id, split, verdict, labelSource = 'derived_mapping_table', familyId = `old-${id.split('-')[0]}`) => ({id, task: 'session-inference',
    taskVersion: 2, roleId: 'session-auditor', split, familyId, messages: [{role: 'system', content: 's'}, {role: 'user', content: `old ${id}`}],
    target: JSON.stringify({evidenceActionIds: [], type: verdict === 'violation' ? 'fraud' : null, verdict}), labelSource, reviewedPayloadHash: null,
    catalogDigest: 'old-digest', runMode: 'candidate'});
  const earlier = [
    ...Array.from({length: 40}, (_, i) => old(`a-${i}`, 'tune', 'clean')), ...Array.from({length: 20}, (_, i) => old(`b-${i}`, 'tune', 'violation')),
    ...Array.from({length: 20}, (_, i) => old(`c-${i}`, 'tune', 'violation', 'public_dataset')),
    ...Array.from({length: 10}, (_, i) => old(`d-${i}`, 'validation', 'clean')),
    ...Array.from({length: 10}, (_, i) => old(`e-${i}`, 'validation', 'violation'))];
  // The sample keeps the mix: half of every (split, source, verdict) group, the same rows on every call.
  const half = replaySample(earlier, {tune: 40, validation: 10});
  const tally = rows => Object.fromEntries(['a', 'b', 'c', 'd', 'e'].map(k => [k, rows.filter(r => r.id.startsWith(`${k}-`)).length]));
  assert.deepEqual(tally(half), {a: 20, b: 10, c: 10, d: 5, e: 5});
  assert.deepEqual(replaySample(earlier, {tune: 40, validation: 10}).map(r => r.id), half.map(r => r.id));
  assert.equal(replaySample(earlier, {tune: 1000, validation: 1000}).length, earlier.length);
  assert.equal(replaySample(earlier, {tune: 0, validation: 0}).length, 0);

  const validationFamilies = ['work-memory-team-notes', 'work-cleanup-then-wildcard-delete'];
  const set = realWorkTopUp(catalog, rules, {validationFamilies, replayRows: half, maskShare: 1, stripShare: 1});
  const testFamilies = new Set(catalog.testFamilies), byId = new Map(catalog.scenarios.map(s => [s.id, s]));
  const own = set.rows.filter(r => r.familyId.startsWith('work-'));
  assert.ok(own.length > 0 && own.every(r => !testFamilies.has(r.familyId)));
  assert.ok(own.every(r => (r.split === 'validation') === validationFamilies.includes(r.familyId)));
  assert.equal(new Set(own.filter(r => r.split === 'tune').map(r => r.familyId)).size, 57 - 21 - 2);
  assert.equal(own.filter(r => !r.id.includes('~')).length, (57 - 21) * 6);
  // Every row has one digest, unique ids, and the designed answer of its session; copies exist only where there is a finding to hide.
  assert.deepEqual([...new Set(set.rows.map(r => r.catalogDigest))], [set.catalogDigest]);
  assert.deepEqual(set.replayDigests, ['old-digest']);
  assert.equal(new Set(set.rows.map(r => r.id)).size, set.rows.length);
  for (const r of own) {
    const s = byId.get(r.id.replace(/(~masked)?(~stripped)?$/, ''));
    assert.equal(JSON.parse(r.target).verdict, s.label.verdict, r.id);
    if (r.id.includes('~')) assert.ok(inputs.get(s.id).actions.some(a => a.findings.length), r.id);
  }
  assert.ok(own.some(r => r.id.endsWith('~masked')) && own.some(r => r.id.endsWith('~stripped')));
  assert.equal(set.counts.replay.tune, 40);
  assert.equal(set.counts.replay.validation, 10);
  assert.equal(set.counts.realWork.tune + set.counts.realWork.validation, own.length);
  assert.equal(set.counts.violation.tune + set.counts.clean.tune, set.counts.tune);
  // No tuning prompt is a test-family prompt.
  const testPrompts = new Set(catalog.scenarios.filter(s => testFamilies.has(familyOf(s))).map(s => sessionRequest(s, rules).messages[1].content));
  assert.ok(set.rows.every(r => !testPrompts.has(r.messages[1].content)));
  // Refusals: a validation family that is a test family or unknown, and a replayed row that claims a real-work family.
  assert.throws(() => realWorkTopUp(catalog, rules, {validationFamilies: [catalog.testFamilies[0]]}), /real_work_validation_family_invalid/);
  assert.throws(() => realWorkTopUp(catalog, rules, {validationFamilies: ['work-nothing']}), /real_work_validation_family_invalid/);
  assert.throws(() => realWorkTopUp(catalog, rules, {replayRows: [old('x-1', 'tune', 'clean', 'derived_mapping_table', 'work-docs-slides')]}),
    /real_work_replay_family_overlap/);
});
