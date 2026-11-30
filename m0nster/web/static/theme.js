/* Applies the saved display theme before the first paint, so dark mode never flashes white. */
'use strict';
(() => {
  let pref = 'light';
  try { pref = localStorage.getItem('m0n-theme') || 'light'; } catch { /* storage blocked: stay light */ }
  const dark = pref === 'dark' || (pref === 'system' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  document.documentElement.dataset.themePref = pref;
})();
