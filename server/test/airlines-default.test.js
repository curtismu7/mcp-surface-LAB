// The shared airline brand (AIRLINE.name, from src/brand/airlineBrand.js) is the default story (airlines vertical). The finance, health and retail packs stay selectable. The retired-names guard reads
// everything the airline run renders: the story, the Mock table, a fresh run of every scripted scenario, the talk track, the content pack and the live state.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VERTICALS, DEFAULT_CAST, DEFAULT_VERTICAL, loadCast, unfilled, verticalFrom } from '../src/cast.js';
import { MOCK_TABLE } from '../src/mockTable.js';
import { rawStory, buildStory } from '../src/story.js';
import { runScenario, scenarioList } from '../src/scenarios.js';
import { buildDiagram, DIAGRAM_NAMES } from '../src/diagramData.js';
import { withServer, get, json } from './helpers.js';
import { AIRLINE, RETIRED_AIRLINE_NAMES, findRetiredNames } from '../src/brand/airlineBrand.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8');

// Every earlier brand, and the other packs' brands, hosts and people. None may show in the airline run. (Meridian Air and the rename-wave names are retired.)
const RETIRED = /Meridian|Skyline Air|Northwind|Contoso|Tessera|Fabrikam|Harbor|Vellum|fabrikam|northwind|contoso|ledger|payments|invoice|reconcil|treasury|recon-bot|maya\.chen|omar\.reyes|lee\.park|sam\.jones/;

test('the default vertical is airlines and a fresh run shows the shared airline brand', async () => {
  assert.equal(DEFAULT_VERTICAL, 'airlines');
  assert.equal(DEFAULT_CAST.castBrand, AIRLINE.name); assert.equal(DEFAULT_CAST.castHost, AIRLINE.host);
  assert.deepEqual(Object.keys(VERTICALS), ['airlines', 'finance', 'health', 'retail']);
  await withServer(async (url) => {
    const s = await json(await get(url, '/api/story'));
    assert.equal(s.vertical, 'airlines'); assert.equal(s.cast.castBrand, AIRLINE.name); assert.ok(s.intro.startsWith(`${AIRLINE.name} is a fictional company.`), s.intro);
    assert.deepEqual(s.verticals, ['airlines', 'finance', 'health', 'retail']);
    const st = await json(await get(url, '/api/state?mode=live')); assert.equal(st.vertical, 'airlines');
    const mk = await json(await get(url, '/api/state?mode=mock')); assert.equal(mk.vertical, 'airlines');
  });
});

test('the airline pack: three members behind one aggregate named for an airline, every token defined, only .example hosts', () => {
  const c = VERTICALS.airlines;
  assert.deepEqual([c.castApp1, c.castApp2, c.castApp3], ['booking', 'loyalty', 'flight-ops']);
  assert.deepEqual(unfilled(JSON.stringify(rawStory()), c), []);
  assert.deepEqual(Object.keys(c).sort(), Object.keys(VERTICALS.finance).sort());
  assert.ok(Object.values(c).every((v) => typeof v === 'string' && v.length > 0), 'a record token is never empty');
  assert.deepEqual(unfilled('{{castNoSuchToken}} {{castApp1}}', c), ['castNoSuchToken'], 'a token the airline pack does not define is reported');
  const mock = scenarioList(c).flatMap((sc) => sc.steps.map((x) => JSON.stringify(x)));
  assert.ok(mock.some((t) => t.includes('booking__read_record')) && mock.some((t) => t.includes('loyalty__create_item')), 'the scripted aggregate scenario names the airline members');
});

test('no finance, health, retail or earlier-airline wording anywhere in the airline run', () => {
  const cast = VERTICALS.airlines;
  const story = JSON.stringify(buildStory(cast, 'airlines'));
  const table = JSON.stringify(MOCK_TABLE.verticals.airlines);
  const fresh = JSON.stringify(scenarioList(cast).map((sc) => runScenario(cast, sc)));
  const diagrams = JSON.stringify(DIAGRAM_NAMES.map((n) => buildDiagram(cast, n)));
  for (const [what, text] of [['story', story], ['mock table', table], ['fresh scenario run', fresh], ['diagrams', diagrams], ['talk track', read('docs/talk-track.md')], ['content pack', read('content-pack.json')]]) {
    assert.doesNotMatch(text, RETIRED, what);
    assert.deepEqual(findRetiredNames(text), [], `${what}: no retired airline name`);
    assert.ok([AIRLINE.shortName, AIRLINE.host, 'booking'].some((x) => text.includes(x)), `${what} carries the airline`);
  }
  assert.ok(story.includes(AIRLINE.name)); assert.match(table, /emma\.hartley/); assert.match(table, /passenger-chat-agent/);
});

test('the live default state names no other brand either', async () => {
  await withServer(async (url) => {
    const t = await (await get(url, '/api/state?mode=live')).text();
    assert.doesNotMatch(t, RETIRED); assert.deepEqual(findRetiredNames(t), []); assert.match(t, /emma\.hartley/);
  });
});

test('an unknown vertical falls back to the airline default; a saved finance or retail config still works', () => {
  for (const bad of ['junk', '__proto__', '', undefined, null, 'airline']) assert.equal(verticalFrom(bad), 'airlines', String(bad));
  assert.equal(loadCast('/nonexistent', 'junk').castBrand, AIRLINE.name);
  assert.equal(loadCast('/nonexistent').castBrand, AIRLINE.name);
  assert.equal(loadCast('/nonexistent', 'finance').castBrand, 'Fabrikam Bank');
  assert.equal(loadCast('/nonexistent', 'retail').castBrand, 'Northwind Retail');
  assert.equal(loadCast('/nonexistent', 'health').castBrand, 'Contoso Health');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'msf-air-')); const f = path.join(dir, 'customer.config.json');
  try {
    fs.writeFileSync(f, JSON.stringify({ cast: { brand: 'Test Wings', host: 'wings', user: 'pat.lee' } }));
    const c = loadCast(f); assert.deepEqual([c.castBrand, c.castHost, c.castUser, c.castApp1], ['Test Wings', 'wings', 'pat.lee', 'booking']);
    // A colleague's own config made before the rename keeps its old brand: it is their override and still wins.
    fs.writeFileSync(f, JSON.stringify({ cast: { brand: RETIRED_AIRLINE_NAMES[0] } }));
    assert.equal(loadCast(f).castBrand, RETIRED_AIRLINE_NAMES[0]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the three older packs still render their own brand, with no airline wording', () => {
  for (const [v, brand] of [['finance', 'Fabrikam Bank'], ['health', 'Contoso Health'], ['retail', 'Northwind Retail']]) {
    const t = JSON.stringify(MOCK_TABLE.verticals[v]) + JSON.stringify(buildStory(VERTICALS[v], v));
    assert.ok(t.includes(brand), v); assert.deepEqual(findRetiredNames(t), [], v);
    assert.doesNotMatch(t, new RegExp(`${AIRLINE.shortName}|${AIRLINE.host}|emma\\.hartley|booking|passenger-chat`), v);
  }
});

test('README, CLAUDE.md and customer.config.example.json name the airline default', () => {
  for (const f of ['README.md', 'CLAUDE.md', 'customer.config.example.json']) assert.ok(read(f).includes(AIRLINE.name), f);
  assert.deepEqual(JSON.parse(read('customer.config.example.json')).cast, { brand: AIRLINE.name, user: 'emma.hartley', host: AIRLINE.host });
});
