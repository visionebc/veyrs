// Node checks of the console's platform layer (0.46), run by
// tests/test_console_platform.py when a node binary is available:
//
//   node tests/js/console_platform.mjs frontend/console/app.js
//
// Evaluates, out of app.js and without a browser: the pure i18n/theme block,
// NAV + registerModule + routeModuleOff (with small stubs). Prints "ok N".
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const src = fs.readFileSync(process.argv[2], 'utf8');
const between = (a, b) => {
  const i = src.indexOf(a);
  assert.ok(i >= 0, `marker not found: ${a}`);
  const j = src.indexOf(b, i + a.length);
  assert.ok(j >= 0, `end marker not found: ${b}`);
  return src.slice(i, j + b.length);
};
const fnSource = name => {
  const i = src.indexOf(`function ${name}(`);
  assert.ok(i >= 0, `function ${name} not found`);
  return src.slice(i, src.indexOf('\n}\n', i) + 3);
};

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks += 1; };
const eq = (a, b, msg) => { assert.deepEqual(a, b, msg); checks += 1; };

// ---- 1. the pure i18n + theme block ------------------------------------
const pure = between('/* ══ i18n core (pure)', '/* ══ end i18n core ══ */');
const ctx = vm.createContext({});
vm.runInContext(pure + '\n;globalThis.X = { i18nNorm, i18nFill, i18nCompile, i18nLookup };', ctx);
const X = ctx.X;

const cat = X.i18nCompile({
  'Save': 'Speichern',
  'Not   translated  yet': '',
  '{n} findings': '{n} Befunde',
  'Queued {queued} message(s); dispatch {dispatch}': '{queued} Nachricht(en) eingereiht; Versand {dispatch}',
  'Your password expires {when}.': 'Ihr Passwort läuft {when} ab.',
  '{v}': 'nothing literal',
});
eq(X.i18nLookup(cat, '  Save '), 'Speichern', 'exact match, whitespace-normalised');
eq(X.i18nLookup(cat, 'Not translated yet'), null, 'empty translation = English');
eq(X.i18nLookup(cat, '12 findings'), '12 Befunde', 'numeric pattern');
eq(X.i18nLookup(cat, '1,204 findings'), '1,204 Befunde', 'grouped number');
eq(X.i18nLookup(cat, 'Critical findings'), null, 'a numeric placeholder never eats words');
eq(X.i18nLookup(cat, 'Queued 3 message(s); dispatch {"sent": 2}'),
  '3 Nachricht(en) eingereiht; Versand {"sent": 2}', 'text placeholders keep their values');
eq(X.i18nLookup(cat, 'Your password expires in 3 days.'), 'Ihr Passwort läuft in 3 days ab.', 'text placeholder');
eq(X.i18nLookup(cat, 'nothing literal'), null, 'a placeholder-only key is not a pattern');
eq(X.i18nFill('Hello {name}, {missing}', { name: 'Ana' }), 'Hello Ana, {missing}', 'fill keeps unknown placeholders');

// A lower-case word set in <em>/<strong> ("is <em>not</em> undone") is its own
// text node; the extractor lists it and the pass looks it up like any other.
const deCore = JSON.parse(fs.readFileSync(new URL('../../frontend/console/i18n/de/core.json', import.meta.url), 'utf8'));
const realDe = X.i18nCompile(deCore);
for (const w of ['not', 'priority', 'successful']) {
  ok(typeof deCore[w] === 'string' && deCore[w] !== '', `de/core.json translates the emphasised word ${w}`);
  eq(X.i18nLookup(realDe, ` ${w} `), deCore[w], `the pass translates the emphasised text node ${w}`);
}

// Themes are the 0.46.0 redesign's theme manager (tests/test_console_redesign_0450_shell.py).

// ---- 2. NAV + registerModule + routeModuleOff ---------------------------
const nav = between('const NAV = [', '\n];');
const sections = between('const CONFIGURE_SECTION = {', '\n};');
const blurbs = between('const CONFIGURE_BLURB = {', '\n};');
const stubs = `
  const ICONS = { dashboard: 'x' };
  const routes = {};
  function route(name, fn) { routes[name] = fn; }
  function titleCase(s) { return String(s || '').replace(/[_-]/g, ' ').replace(/\\b\\w/g, c => c.toUpperCase()); }
  const moduleState = { loaded: true, enabled: new Set(['ai', 'compliance', 'risk_register', 'reports', 'agents', 'knowledge', 'cases']),
    names: { cmdb: 'CMDB sources', cases: 'Cases', events: 'Security events' }, registered: {} };
  const moduleOn = key => !moduleState.loaded || moduleState.enabled.has(key);
  const configureGroup = () => NAV.find(g => g.key === 'configure');
`;
const ctx2 = vm.createContext({});
vm.runInContext(stubs + nav + '\n' + sections + '\n' + blurbs + '\n' + fnSource('registerModule') + '\n'
  + fnSource('routeModuleOff')
  + '\n;globalThis.Y = { NAV, ICONS, routes, CONFIGURE_SECTION, CONFIGURE_BLURB, registerModule, routeModuleOff, moduleState };', ctx2);
const Y = ctx2.Y;
const P = q => new URLSearchParams(q || '');

// built-in sections are tagged with their module
const item = path => Y.NAV.flatMap(g => g.items).find(i => i.path === path);
for (const [path, key] of [['risks', 'risk_register'], ['documents', 'knowledge'], ['knowledge', 'knowledge'],
  ['ai', 'ai'], ['reports', 'reports'], ['compliance', 'compliance'], ['scanner', 'agents'], ['aiconfig', 'ai']]) {
  eq(item(path).module, key, `${path} carries module:'${key}'`);
}
eq(Y.routeModuleOff('admin', P('tab=sources')), 'cmdb', 'an Administration tab of a disabled module');
eq(Y.routeModuleOff('admin', P('tab=users')), null, 'a core tab');
eq(Y.routeModuleOff('assets', P()), null, 'a core page');
eq(Y.routeModuleOff('events', P()), 'events', 'an unloaded feature module, by its key');
eq(Y.routeModuleOff('events-rules', P()), 'events', 'and by <key>-…');

const before = Y.NAV.length;
Y.registerModule({
  key: 'cases',
  icons: { briefcase: '<path d="M4 7h16"/>', dashboard: 'NOT REPLACED' },
  nav: [
    { group: 'work', path: 'cases', label: 'Cases', ico: 'briefcase', perm: 'case:read' },
    { group: 'soc', groupLabel: 'Security operations', groupIco: 'briefcase', before: 'assets',
      path: 'alerts', label: 'Alerts', ico: 'bell' },
  ],
  configure: [{ path: 'cases-config', label: 'Case settings', ico: 'admin', sec: 'Case management',
    blurb: 'How cases are numbered.' }],
  sections: { 'Case management': ['briefcase', 'Everything about cases.'] },
  routes: { cases: async () => {}, 'cases-config': async () => {} },
});
const work = Y.NAV.find(g => g.key === 'work');
ok(work.items.some(i => i.path === 'cases' && i.module === 'cases'), 'merged into an existing group, tagged');
eq(Y.NAV.length, before + 1, 'one new group');
const soc = Y.NAV.find(g => g.key === 'soc');
eq(soc.group, 'Security operations', 'new group label');
ok(Y.NAV.indexOf(soc) === Y.NAV.findIndex(g => g.key === 'assets') - 1, 'new group placed before `before`');
const cfg = Y.NAV.find(g => g.key === 'configure');
const at = cfg.items.findIndex(i => i.path === 'cases-config');
ok(at >= 0 && at < cfg.items.findIndex(i => i.path === 'admin'), 'Configure page before Administration');
eq(cfg.items[at].module, 'cases', 'Configure page tagged');
eq(Y.CONFIGURE_BLURB['cases-config'], 'How cases are numbered.', 'hub blurb registered');
ok(Array.isArray(Y.CONFIGURE_SECTION['Case management']), 'new Configure section');
ok(typeof Y.routes.cases === 'function' && typeof Y.routes['cases-config'] === 'function', 'routes registered');
eq(Y.ICONS.dashboard, 'x', 'a module cannot replace a core icon');
ok(Y.ICONS.briefcase, 'a module can add an icon');
Y.registerModule({ key: 'cases', nav: [{ group: 'work', path: 'cases', label: 'Cases' }] });
eq(work.items.filter(i => i.path === 'cases').length, 1, 'registering twice does not duplicate');
assert.throws(() => Y.registerModule({ nav: [] }), /key/);
checks += 1;
eq(Y.routeModuleOff('cases', P()), null, 'an enabled, registered module route is not "off"');

console.log(`ok ${checks}`);
