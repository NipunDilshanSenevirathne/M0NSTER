'use strict';
/* M0NSTER Session Copier.
   Reads the cookies the browser would send to the current tab's address (HttpOnly ones too)
   and any bearer tokens the page keeps in localStorage or sessionStorage, then copies them
   in the form M0NSTER's session vault takes. No network requests: the clipboard is the only output. */

const $ = (id) => document.getElementById(id);
const state = { url: null, cookie: '', tokens: [] };

// ---------------------------------------------------------------- pure helpers (also unit-tested)
const JWT = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;

function cookieHeader(cookies) {
  // most specific path first, like the browser does
  return [...cookies].sort((a, b) => (b.path || '/').length - (a.path || '/').length)
    .map((c) => `${c.name}=${c.value}`).join('; ');
}

function findTokens(entries) {
  // entries: [[where, key, value], ...] -> unique tokens with the key they came from
  const out = [];
  const seen = new Set();
  for (const [where, key, value] of entries) {
    const text = String(value || '');
    const hits = text.match(JWT) || [];
    // non-JWT opaque tokens stored under an obviously named key
    if (!hits.length && /(^|[_-])(access|auth|id|bearer)?[_-]?token$/i.test(key) && /^[A-Za-z0-9._~+/=-]{20,}$/.test(text)) hits.push(text);
    for (const t of hits) {
      if (seen.has(t)) continue;
      seen.add(t);
      out.push({ token: t, from: `${where}: ${key}` });
    }
  }
  return out;
}

function shellQuote(s) { return `'${String(s).replace(/'/g, `'"'"'`)}'`; }

function m0nCommand(name, cookie, token) {
  const parts = ['m0n session add', shellQuote(name || 'alice')];
  if (token) parts.push('--bearer', shellQuote(token));
  if (cookie) parts.push('--cookie', shellQuote(cookie));
  return parts.join(' ');
}

const mask = (s) => (s.length > 18 ? `${s.slice(0, 10)}…${s.slice(-6)}` : s);

// ---------------------------------------------------------------- browser glue
function say(text, kind = '') { const m = $('msg'); m.textContent = text; m.className = kind; }

async function copy(text, what) {
  if (!text) { say(`No ${what} found on this site.`, 'bad'); return; }
  try { await navigator.clipboard.writeText(text); say(`${what} copied.`, 'ok'); }
  catch (e) { say(`Could not copy: ${e.message}`, 'bad'); }
}

// runs inside the page: returns [where, key, value] for both storages
function readStorage() {
  const out = [];
  for (const [where, store] of [['localStorage', window.localStorage], ['sessionStorage', window.sessionStorage]]) {
    try { for (let i = 0; i < store.length; i++) { const k = store.key(i); out.push([where, k, store.getItem(k)]); } } catch (e) { /* storage blocked */ }
  }
  return out;
}

async function readSession() {
  say('');
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !/^https?:/.test(tab.url || '')) { say('Open the site you are logged in to, then try again.', 'bad'); return; }
  const url = new URL(tab.url);
  state.url = url;
  // cookie access is asked for one site at a time, when you click
  const granted = await chrome.permissions.request({ origins: [`${url.origin}/*`] });
  if (!granted) { say('Permission was not given for this site.', 'bad'); return; }

  const cookies = await chrome.cookies.getAll({ url: tab.url });
  state.cookie = cookieHeader(cookies);
  let entries = [];
  try {
    const [res] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: readStorage });
    entries = (res && res.result) || [];
  } catch (e) { /* some pages (Chrome Web Store, PDFs) refuse scripts: cookies still work */ }
  state.tokens = findTokens(entries);

  $('cookie-sum').textContent = cookies.length
    ? `${cookies.length} cookies (${cookies.filter((c) => c.httpOnly).length} HttpOnly) for ${url.hostname}`
    : 'None for this address';
  const sel = $('token');
  sel.replaceChildren();
  if (!state.tokens.length) sel.append(new Option('None found in page storage', ''));
  for (const t of state.tokens) sel.append(new Option(`${mask(t.token)}  (${t.from})`, t.token));
  sel.disabled = !state.tokens.length;
  $('out').hidden = false;
  say(cookies.length || state.tokens.length ? 'Session read. Choose what to copy.' : 'No cookies or tokens found. Are you logged in on this tab?', cookies.length || state.tokens.length ? 'ok' : 'bad');
}

if (typeof document !== 'undefined') document.addEventListener('DOMContentLoaded', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  $('site').textContent = tab && tab.url ? new URL(tab.url).host || tab.url : 'No tab';
  $('read').addEventListener('click', () => readSession().catch((e) => say(e.message, 'bad')));
  $('copy-cookie').addEventListener('click', () => copy(state.cookie, 'Cookie header'));
  $('copy-token').addEventListener('click', () => copy($('token').value, 'Bearer token'));
  $('copy-cmd').addEventListener('click', () => {
    if (!state.cookie && !$('token').value) { say('Nothing to copy yet.', 'bad'); return; }
    copy(m0nCommand($('name').value.trim(), state.cookie, $('token').value), 'm0n command');
  });
});

if (typeof module !== 'undefined') module.exports = { cookieHeader, findTokens, shellQuote, m0nCommand };
