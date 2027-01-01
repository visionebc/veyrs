/* VEYRS Console: theme boot (0.45.0).
 * Loaded in <head>, before the stylesheets, so the first paint already uses
 * the operator's theme: a light user no longer sees a dark frame first.
 * External on purpose: the CSP is script-src 'self', with no inline script.
 *
 * `veyrs.style` (0.48.0) caches the console style; see below.
 * `veyrs.theme` stores the PREFERENCE: light | dark | system. Nothing stored
 * (or anything else) means system. data-theme only ever receives the
 * RESOLVED theme, light or dark: both palettes are scoped to
 * [data-theme="light"|"dark"], so "system" there would match neither.
 * app.js owns every later change (the menu, the Account page, the palette,
 * and the OS switching while System is selected). */
(function () {
  var pref = null;
  try { pref = localStorage.getItem('veyrs.theme'); } catch (e) { /* storage blocked: follow the OS */ }
  if (pref !== 'light' && pref !== 'dark' && pref !== 'system') pref = 'system';
  var theme = pref;
  if (pref === 'system') {
    var light = false;
    try { light = window.matchMedia('(prefers-color-scheme: light)').matches; } catch (e) { /* old engine: dark */ }
    theme = light ? 'light' : 'dark';
  }
  var root = document.documentElement;
  root.setAttribute('data-theme', theme);
  root.setAttribute('data-theme-pref', pref);
  /* 0.48.0: the console style (current | atlas | mono | sentinel), cached
     here so the first paint already wears it; the account's stored value
     (GET /auth/me/preferences) wins once signed in. */
  var style = null;
  try { style = localStorage.getItem('veyrs.style'); } catch (e) { /* storage blocked */ }
  if (style !== 'atlas' && style !== 'mono' && style !== 'sentinel') style = 'current';
  root.setAttribute('data-style', style);
})();
