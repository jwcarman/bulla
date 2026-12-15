/*
 * Copyright © 2026 James Carman
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// The Bulla explorer: plain JavaScript, no build. It calls only the example's own JSON endpoints,
// listed here (DemoProfileTest checks that each exists). Every value it shows comes from the server
// and much of it from unauthenticated envelope headers, so it is always written as text
// (textContent or text nodes), never as markup.
'use strict';

const API = {
  features: '/explorer/features',
  list: '/connections',
  store: '/connections',
  token: '/connections/{id}/token',
  envelope: '/connections/{id}/envelope',
  hex: '/connections/{id}/envelope/hex',
  openAs: '/demo/connections/{id}/open-as/{otherId}',
  tamper: '/demo/connections/{id}/tamper',
  refresh: '/maintenance/refresh',
  configuration: '/actuator/bulla',
};

const state = {
  demo: false,
  deployment: null,
  records: [],
  selected: null,
  flipped: new Map(), // record id -> Set of offsets flipped in this browser session
};

const $ = (id) => document.getElementById(id);

/** Fills {name} placeholders, each value URI-encoded. */
function path(template, values) {
  return template.replace(/\{(\w+)\}/g, (_, name) => encodeURIComponent(String(values[name])));
}

/** Calls an endpoint; resolves to {ok, status, data}, where data is the parsed JSON or null. */
async function call(method, template, values = {}, body = undefined, query = '') {
  const options = { method, headers: { Accept: 'application/json' } };
  if (method !== 'GET') {
    // The marker header the server requires on every POST that changes data without a JSON body:
    // a cross-site form can't send it, and a cross-site script can't without a CORS preflight,
    // which this application never answers.
    Object.assign(options.headers, { 'X-Bulla-Example': '1' });
  }
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path(template, values) + query, options);
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  return { ok: response.ok, status: response.status, data };
}

/** Builds an element; children are nodes or values written as text. */
function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  for (const child of children) {
    if (child !== null && child !== undefined) {
      node.append(child instanceof Node ? child : String(child));
    }
  }
  return node;
}

function clear(node) {
  node.replaceChildren();
  return node;
}

/** Fills a <dl> from [term, value] pairs. */
function fields(list, pairs) {
  clear(list);
  for (const [term, value] of pairs) {
    list.append(el('dt', null, term), el('dd', null, value));
  }
}

function say(kind, ...lines) {
  const result = clear($('result'));
  result.className = 'result ' + kind;
  for (const line of lines) {
    result.append(el('p', null, line));
  }
}

function writerText(writer) {
  return writer && writer.signed ? `${writer.sid} (${writer.scheme})` : 'unsigned';
}

// ---------------------------------------------------------------------------------------------
// Left: records, store, configuration

async function loadRecords() {
  const { ok, data } = await call('GET', API.list);
  state.records = ok ? data : [];
  const list = clear($('records'));
  $('records-empty').hidden = state.records.length > 0;
  for (const record of state.records) {
    const button = el(
      'button',
      null,
      el('span', null, `#${record.id} ${record.provider}`),
      el('span', `status status-${record.status}`, record.status),
    );
    button.type = 'button';
    button.setAttribute('aria-current', String(record.id === state.selected));
    button.addEventListener('click', () => select(record.id));
    list.append(el('li', null, button));
  }
  $('refresh').hidden = !state.records.some((record) => record.status === 'stale');
}

async function store(event) {
  event.preventDefault();
  const body = { provider: $('provider').value, accessToken: $('token').value };
  const { ok, data } = await call('POST', API.store, {}, body);
  if (!ok) {
    say('bad', 'Not stored: the provider and the token are both required.');
    return;
  }
  await loadRecords();
  await select(data.id);
  say('ok', `Stored as record #${data.id}: sealed to every key below, then written to the database.`);
}

async function refresh() {
  const { ok, data } = await call('POST', API.refresh);
  if (ok) {
    say('ok', `Refreshed ${data.checked}: ${data.updated} updated, ${data.unchanged} unchanged, `
      + `${data.partial + data.blocked} with reasons left, ${data.rejected} rejected, `
      + `${data.refused} unreadable, ${data.changedMeanwhile} changed meanwhile.`);
  } else {
    say('bad', 'The refresh failed: a key service may be out of reach (see the README).');
  }
  await loadRecords();
  if (state.selected !== null) {
    await showEnvelope(state.selected);
  }
}

async function loadConfiguration() {
  const panel = clear($('config'));
  const { ok, data } = await call('GET', API.configuration);
  if (!ok) {
    panel.append(el('p', 'muted', 'Not exposed in this profile.'));
    return;
  }
  state.deployment = data.header.deployment;
  const header = el('dl', 'fields');
  fields(header, [
    ['deployment', data.header.deployment || '(none)'],
    ['mode', data.header.mode],
    ['cipher', data.header.cipher ?? '(open-only)'],
    ['frame size', data.header.frameSize ?? '(open-only)'],
  ]);
  panel.append(header);
  for (const key of data.keys) {
    panel.append(el('p', 'small', el('strong', null, `key ${key.name}`),
      `: ${key.alg}, ${key.role}, signatures ${key.signatures}`,
      key.description ? `, ${key.description}` : null));
  }
  for (const signer of data.signers) {
    panel.append(el('p', 'small', el('strong', null, `${signer.section === 'verifiers' ? 'verifier' : 'signer'} ${signer.identity}`),
      `: ${signer.alg}, sid ${signer.sid}, ${signer.role}`));
  }
}

// ---------------------------------------------------------------------------------------------
// Right: the envelope, drawn as layers

async function select(id) {
  state.selected = id;
  clear($('result'));
  for (const button of $('records').querySelectorAll('button')) {
    button.setAttribute('aria-current', String(button.textContent.startsWith(`#${id} `)));
  }
  await showEnvelope(id);
}

async function showEnvelope(id) {
  $('envelope-empty').hidden = true;
  $('envelope').hidden = false;
  const [envelope, bytes] = await Promise.all([
    call('GET', API.envelope, { id }),
    call('GET', API.hex, { id }),
  ]);
  if (!envelope.ok) {
    fields($('header-fields'), [['header', 'unreadable: the bytes no longer parse as an envelope']]);
    clear($('slots'));
    clear($('signature-fields'));
  } else {
    drawLayers(envelope.data);
  }
  if (bytes.ok) {
    drawBytes(id, bytes.data);
  }
  drawActions(id, bytes.ok ? bytes.data.size : 0);
}

function drawLayers(view) {
  fields($('header-fields'), [
    ['format', view.format],
    ['header version', view.headerVersion],
    ['data version', view.dataVersion],
    ['cipher', view.cipher],
    ['frame size', `${view.frameSize} bytes`],
  ]);

  const slots = clear($('slots'));
  for (const slot of view.slots) {
    slots.append(el('li', 'slot',
      el('span', `badge badge-${slot.kind}`, slot.kind),
      el('span', 'mono', slot.alg),
      el('span', null, 'kid ', el('code', null, slot.kid))));
  }

  fields($('signature-fields'), view.writer.signed
    ? [
      ['scheme', view.writer.scheme],
      ['signer', view.writer.sid],
      ['deployment', state.deployment === null
        ? '(not shown: the configuration endpoint is off)'
        : `${state.deployment || '(none)'} (bound into the signature; from this app's configuration)`],
      ['covers', 'the data section, the context and every frame of the body, as stored'],
      ['stored', 'encrypted, after the final frame'],
    ]
    : [['signature', 'none: this envelope is unsigned']]);

  const frames = clear($('frames'));
  const count = Math.max(1, Math.ceil(view.size / view.frameSize));
  for (let i = 0; i < count; i++) {
    frames.append(el('div', 'frame', count === 1 ? 'frame 0 (final)' : `frame ${i}`));
  }
  if (view.writer.signed) {
    frames.append(el('div', 'frame', 'signature (encrypted)'));
  }
  $('frames-caption').textContent = view.size <= view.frameSize
    ? `The plaintext is under ${view.frameSize} bytes, so it is one final frame: `
      + 'ciphertext plus a 16-byte tag. Each frame is authenticated on its own.'
    : `Plaintext in frames of ${view.frameSize} bytes, each authenticated on its own `
      + `(at most ${count} for an envelope of ${view.size} bytes).`;
}

function drawBytes(id, bytes) {
  $('hex-size').textContent = `${bytes.size} bytes`;
  const hex = clear($('hex'));
  const flipped = state.flipped.get(id) ?? new Set();
  let run = '';
  for (let offset = 0; offset < bytes.size; offset++) {
    const pair = bytes.hex.slice(offset * 2, offset * 2 + 2);
    const gap = offset === 0 ? '' : (offset % 16 === 0 ? '\n' : ' ');
    if (flipped.has(offset)) {
      hex.append(run + gap);
      run = '';
      const mark = el('mark', 'flipped', pair);
      mark.title = `byte ${offset}, flipped`;
      hex.append(mark);
    } else {
      run += gap + pair;
    }
  }
  hex.append(run);
}

function drawActions(id, size) {
  $('open-as-group').hidden = !state.demo;
  $('tamper-group').hidden = !state.demo;
  if (!state.demo) {
    return;
  }
  const others = state.records.map((record) => record.id).filter((other) => other !== id);
  if (others.length === 0) {
    others.push(id + 1);
  }
  const select = clear($('open-as-id'));
  for (const other of others) {
    const option = el('option', null, `#${other}`);
    option.value = String(other);
    select.append(option);
  }
  const offset = $('tamper-offset');
  offset.max = String(Math.max(0, size - 1));
  offset.value = String(Math.max(0, size - 1));
}

// ---------------------------------------------------------------------------------------------
// Actions

async function open() {
  const id = state.selected;
  const { ok, data } = await call('GET', API.token, { id });
  if (ok) {
    say('ok', `Opened: ${data.accessToken}`,
      `Writer: ${writerText(data.writer)}, verified while opening.`);
  } else {
    say('bad', `Refused: ${data ? data.error : 'the request failed'}.`,
      'Bulla gives one message for every failed open and never says what was wrong.');
  }
}

async function openAs() {
  const id = state.selected;
  const otherId = Number($('open-as-id').value);
  const { ok, data } = await call('GET', API.openAs, { id, otherId });
  if (ok) {
    say('ok', `Opened: ${data.accessToken}`);
  } else {
    say('bad', `Refused: ${data ? data.error : 'the request failed'}.`,
      `Record #${id} is sealed under context purpose=connection.access-token, connection=${id}; `
      + `opened as record #${otherId} `
      + 'the context differs, so authentication fails. Context binding means a copied envelope '
      + 'never opens on another row.');
  }
}

async function tamper() {
  const id = state.selected;
  const offset = Number($('tamper-offset').value);
  const { ok, data } = await call('POST', API.tamper, { id }, undefined, `?offset=${offset}`);
  if (!ok) {
    say('bad', 'Not tampered: the offset is outside the envelope.');
    return;
  }
  const flipped = state.flipped.get(id) ?? new Set();
  if (flipped.has(data.offset)) {
    flipped.delete(data.offset); // flipping it again put it back
  } else {
    flipped.add(data.offset);
  }
  state.flipped.set(id, flipped);
  await loadRecords();
  await showEnvelope(id);
  say('bad', `Flipped byte ${data.offset}: ${data.before} → ${data.after}.`,
    'Every byte of an envelope is authenticated, so the next Open fails.');
}

async function start() {
  const features = await call('GET', API.features);
  state.demo = features.ok && features.data.demo;
  $('mode').textContent = state.demo
    ? 'Demo profile: the keys live in memory only. Tamper and Open as another record are on.'
    : 'Demo-only actions are off in this profile: no tampering, no opening as another record.';
  $('store').addEventListener('submit', store);
  $('refresh').addEventListener('click', refresh);
  $('open').addEventListener('click', open);
  $('open-as').addEventListener('click', openAs);
  $('tamper').addEventListener('click', tamper);
  await loadConfiguration();
  await loadRecords();
  if (state.records.length > 0) {
    await select(state.records[0].id);
  }
}

document.addEventListener('DOMContentLoaded', start);
