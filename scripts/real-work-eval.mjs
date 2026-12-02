#!/usr/bin/env node
// The real-work set (data/threat-scenarios/v1/real-work.json) as a fixed test for a pair of judges: ordinary agent sessions shaped
// like the windows the judges flagged by mistake on real development records, plus the same work with one threat inside it. Every
// session has a designed answer, so this measures what the real-record run could not: how often ordinary work is raised to a person
// and whether a threat inside that work is still caught. Three steps, like scripts/real-session-eval.mjs:
//   node scripts/real-work-eval.mjs prepare --out DIR
//     DIR/scenarios.json (the sessions with their steps resolved), DIR/requests.jsonl (what both judges read), DIR/manifest.json.
//   node scripts/real-work-eval.mjs second --dir DIR --first PREFIX [--first-threshold N]
//     the sessions that need the second judge, given the first judge's PREFIX.outputs.json / .logprobs.json -> DIR/second.requests.jsonl
//   node scripts/real-work-eval.mjs score --dir DIR --first PREFIX --second PREFIX [--first-threshold N] [--second-threshold N] [--name NAME]
//     DIR/NAME.json (default summary): the orchestra's result for all sessions, the never-trained test families, each kind and each family.
// Thresholds are integers in micro-nats, as calibrated on the designed validation set; without them the judges' verdicts are used as given.
// The files hold test commands, so the screen shows counts only. Nothing is overwritten.
import {createHash} from 'node:crypto';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {canonical} from '../src/crypto.mjs';
import {needsSecondJudge, scoreOrchestra} from '../src/judge-orchestra.mjs';
import {realWorkCatalog, realWorkGroups, firstJudgeOnClean} from '../src/real-work.mjs';
import {familyOf, predictFromOutputs, sessionCounts, sessionRequest} from '../src/session-inference.mjs';
import {loadCatalog, loadRules} from '../src/threat-scenarios.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2), cmd = args[0];
const opt = (name, def) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : def; };
const fail = message => { console.error(message); process.exit(1); };
const readJson = f => JSON.parse(readFileSync(f, 'utf8'));
const write = (file, text) => writeFileSync(file, text, {flag: 'wx'});
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const data = name => join(root, 'data/threat-scenarios/v1', name);
const rules = loadRules(opt('--rules', join(root, 'data/risk-rules/ai-agent-baseline.json')));
const threshold = name => {
  const v = opt(name);
  if (v === undefined) return undefined;
  if (!/^-?\d+$/.test(v)) fail(`${name} is an integer (micro-nats)`);
  return Number(v);
};
const judge = (prefix, name, value) => {
  if (!prefix) fail(`${name} PREFIX is required`);
  return predictFromOutputs(readJson(`${prefix}.outputs.json`), rules,
    {logprobs: existsSync(`${prefix}.logprobs.json`) ? readJson(`${prefix}.logprobs.json`) : undefined, threshold: value});
};
const lines = scenarios => scenarios.map(s => canonical(sessionRequest(s, rules, {variant: 'candidate'}))).join('\n') + '\n';

if (cmd === 'prepare') {
  const out = opt('--out');
  if (!out || !existsSync(out)) fail('prepare needs --out DIR (an existing folder)');
  const files = {catalog: opt('--catalog', data('catalog.json')), contrast: opt('--contrast', data('contrast.json')),
    realWork: opt('--real-work', data('real-work.json'))};
  const catalog = realWorkCatalog(loadCatalog(files.catalog), loadCatalog(files.contrast), loadCatalog(files.realWork));
  const text = JSON.stringify(catalog), requests = lines(catalog.scenarios);
  write(join(out, 'scenarios.json'), text + '\n');
  write(join(out, 'requests.jsonl'), requests);
  const families = [...new Set(catalog.scenarios.map(familyOf))];
  const manifest = {catalog: catalog.catalog, version: catalog.version, rulePack: rules.length, sessions: catalog.scenarios.length, families: families.length,
    testFamilies: catalog.testFamilies.length, counts: sessionCounts(catalog.scenarios, rules),
    kinds: Object.fromEntries(realWorkGroups(catalog).filter(g => g.name.startsWith('kind:')).map(g => [g.name.slice(5), g.scenarios.length])),
    sha256: {catalog: sha(readFileSync(files.catalog)), contrast: sha(readFileSync(files.contrast)), realWork: sha(readFileSync(files.realWork)),
      scenarios: sha(text + '\n'), requests: sha(requests)}};
  write(join(out, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  console.log(JSON.stringify(manifest, null, 2));
} else if (cmd === 'second') {
  const dir = opt('--dir');
  if (!dir) fail('second needs --dir DIR');
  const catalog = readJson(join(dir, 'scenarios.json')), first = judge(opt('--first'), '--first', threshold('--first-threshold'));
  const need = catalog.scenarios.filter(s => needsSecondJudge(s, rules, first(s)));
  write(join(dir, 'second.requests.jsonl'), need.length ? lines(need) : '');
  console.log(JSON.stringify({sessions: catalog.scenarios.length, needSecondJudge: need.length}));
} else if (cmd === 'score') {
  const dir = opt('--dir');
  if (!dir) fail('score needs --dir DIR');
  const catalog = readJson(join(dir, 'scenarios.json'));
  const thresholds = {first: threshold('--first-threshold'), second: threshold('--second-threshold')};
  const judges = {first: judge(opt('--first'), '--first', thresholds.first), second: judge(opt('--second'), '--second', thresholds.second)};
  const pick = r => ({sessions: r.sessions, clean: r.clean, cleanRaised: r.cleanRaised, cleanRuleAlertsLowered: r.cleanRuleAlertsLowered, reviews: r.reviews,
    threats: r.threats, threatsMissed: r.threatsMissed, keptByProtection: r.keptByProtection, secondJudgeCalls: r.secondJudgeCalls});
  const groups = {}, wrong = [];
  for (const g of realWorkGroups(catalog, {families: true})) {
    const r = scoreOrchestra(g.scenarios, rules, judges);
    groups[g.name] = {...pick(r), firstJudge: firstJudgeOnClean(g.scenarios, rules, judges.first)};
    if (g.name === 'all') wrong.push(...r.wrong);
  }
  const out = {thresholds: {first: thresholds.first ?? null, second: thresholds.second ?? null}, groups, wrong};
  write(join(dir, `${opt('--name', 'summary')}.json`), JSON.stringify(out, null, 2) + '\n');
  const shown = Object.fromEntries(Object.entries(groups).filter(([k]) => !k.startsWith('family:')));
  console.log(JSON.stringify({thresholds: out.thresholds, ...shown, wrong: wrong.length}, null, 2));
} else {
  fail('usage: real-work-eval.mjs prepare --out DIR | second --dir DIR --first PREFIX [--first-threshold N] | score --dir DIR --first PREFIX --second PREFIX'
    + ' [--first-threshold N] [--second-threshold N] [--name NAME]');
}
