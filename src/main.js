import '@fontsource/epilogue/400.css';
import '@fontsource/epilogue/600.css';
import '@fontsource/epilogue/800.css';
import '@fontsource/inconsolata/400.css';
import '@fontsource/inconsolata/700.css';
import './style.css';
import { $, $$, h, fill, toast } from './dom.js';
import { ALGORITHMS, LABELS, WEAK, hash, hmac, toHex } from '../shared/hash.js';
import { compare, formatDigest, formatList, isListFileName, listFileName, matchEntries, parseChecksums, parseExpected, sri, verifyList } from '../shared/checksums.js';
import { describeText, textBytes } from '../shared/text.js';
import { CanceledError, createEngine } from './engine.js';

// Preferência de algoritmo para a lista: o mais forte entre os marcados
const PREFERENCE = ['sha256', 'sha512', 'sha384', 'sha224', 'sha1', 'md5'];
const SRI_ALGS = new Set(['sha256', 'sha384', 'sha512']);

const state = {
  algorithms: new Set(['sha256']),
  style: 'hex',
  files: [], // { id, file, name, size, status, done, digests, error, started }
  expected: null,
  running: false,
};
const engine = createEngine();
const listEngine = createEngine(); // a aba de lista tem a sua fila, independente da de arquivos
let nextId = 1;

// ─────────────────────────────────────────────── utilidades
function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < units.length - 1);
  return `${v.toLocaleString('pt-BR', { maximumFractionDigits: v < 10 ? 2 : 1 })} ${units[i]}`;
}

/** Hash em blocos de 8 caracteres só no visual: ao selecionar e copiar, sai sem espaços. */
function digestView(value, highlight = null) {
  // Base64 não tem fronteira natural de bloco: vai inteiro e quebra onde precisar
  const b64 = /[^0-9a-fA-F]/.test(value);
  const node = h('code', { class: b64 ? 'digest digest--b64' : 'digest' });
  const size = b64 ? value.length : 8;
  for (let i = 0; i < value.length; i += size) {
    const chunk = h('span', { class: 'digest__chunk' });
    for (let j = i; j < Math.min(i + size, value.length); j++) {
      if (highlight?.has(j)) chunk.append(h('mark', {}, value[j]));
      else if (chunk.lastChild?.nodeType === 3) chunk.lastChild.nodeValue += value[j];
      else chunk.append(value[j]);
    }
    node.append(chunk);
  }
  return node;
}

async function copy(text, what = 'Copiado') {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what}.`);
  } catch {
    toast('O navegador não deixou copiar. Selecione o texto e use Ctrl+C.');
  }
}

function download(name, content) {
  const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const copyButton = (label, text, what) => h('button', { type: 'button', class: 'copy', 'aria-label': `${what ?? 'Copiar'}`, onclick: () => copy(text, what) }, label);

function digestRow(alg, hex, extra = []) {
  const shown = formatDigest(hex, state.style);
  return [
    h('dt', {}, LABELS[alg], WEAK.has(alg) ? h('span', { class: 'weak', title: 'Tem colisões conhecidas: serve para achar arquivo corrompido, não contra adulteração.' }, 'fraco') : null),
    h('dd', {}, digestView(shown), h('span', { class: 'dd-actions' }, copyButton('Copiar', shown, `${LABELS[alg]} copiado`), SRI_ALGS.has(alg) && state.style !== 'base64' ? copyButton('SRI', sri(alg, hex), `integrity="${alg}-…" copiado`) : null, ...extra)),
  ];
}

/** Bloco grande de resultado da comparação. */
function renderVerdict(node, result, { expectedHex, actualHex, title } = {}) {
  if (!result) {
    node.hidden = true;
    delete node.dataset.status;
    node.replaceChildren();
    return;
  }
  node.hidden = false;
  node.dataset.status = result.status;
  const icon = result.status === 'ok' ? '✓' : result.status === 'diferente' ? '✗' : '!';
  const lines = [];
  if (expectedHex && actualHex) {
    const diff = new Set();
    for (let i = 0; i < expectedHex.length; i++) if (expectedHex[i] !== actualHex[i]) diff.add(i);
    lines.push(
      h('div', { class: 'verdict__cmp' },
        h('span', { class: 'verdict__k' }, 'esperado'), digestView(expectedHex, result.status === 'diferente' ? diff : null),
        h('span', { class: 'verdict__k' }, 'calculado'), digestView(actualHex, result.status === 'diferente' ? diff : null),
      ),
    );
    if (result.status === 'diferente') {
      lines.push(h('p', { class: 'verdict__note' }, diff.size <= 2 ? `Só ${diff.size} caractere(s) diferente(s): confira se o hash foi copiado certo.` : `${diff.size} de ${expectedHex.length} caracteres diferentes — não é erro de digitação.`));
    }
  }
  fill(node, h('span', { class: 'verdict__icon', 'aria-hidden': 'true' }, icon), h('div', { class: 'verdict__body' }, h('p', { class: 'verdict__title' }, title ?? (result.status === 'ok' ? 'Confere' : result.status === 'diferente' ? 'Não confere' : 'Atenção')), h('p', { class: 'verdict__msg' }, result.message), lines));
}

// ─────────────────────────────────────────────── abas
function selectTab(name) {
  for (const t of $$('.tab')) {
    const on = t.id === `tab-${name}`;
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
    $(`#${t.getAttribute('aria-controls')}`).hidden = !on;
  }
}
for (const t of $$('.tab')) t.addEventListener('click', () => selectTab(t.id.replace('tab-', '')));
$('.tabs').addEventListener('keydown', (e) => {
  if (!['ArrowRight', 'ArrowLeft'].includes(e.key)) return;
  const tabs = $$('.tab');
  const i = tabs.indexOf(document.activeElement);
  const next = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
  next.focus();
  next.click();
});

// ─────────────────────────────────────────────── algoritmos
function renderAlgorithms() {
  fill(
    $('#algs'),
    h('legend', {}, 'Algoritmos'),
    ALGORITHMS.map((a) =>
      h('label', { class: 'check' }, h('input', { type: 'checkbox', value: a, checked: state.algorithms.has(a), onchange: (e) => toggleAlgorithm(a, e.target.checked) }), LABELS[a], WEAK.has(a) ? h('span', { class: 'weak' }, 'fraco') : null),
    ),
  );
}

function toggleAlgorithm(alg, on) {
  if (!on && state.algorithms.size === 1 && state.algorithms.has(alg)) {
    toast('Deixe ao menos um algoritmo marcado.');
    renderAlgorithms();
    return;
  }
  if (on) state.algorithms.add(alg);
  else state.algorithms.delete(alg);
  renderAlgorithms();
  // arquivos já lidos: calcula só o que falta
  for (const f of state.files) if (f.status === 'pronto' && missingAlgorithms(f).length) f.status = 'fila';
  renderFiles();
  pump();
}

const selected = () => ALGORITHMS.filter((a) => state.algorithms.has(a));
const missingAlgorithms = (f) => selected().filter((a) => !f.digests?.[a]);
const listAlgorithm = () => PREFERENCE.find((a) => state.algorithms.has(a));

// ─────────────────────────────────────────────── aba Arquivos
function addFiles(list) {
  const items = [...list].filter((x) => x.file);
  if (!items.length) return;
  for (const { file, name } of items) {
    state.files.push({ id: nextId++, file, name, size: file.size, status: 'fila', done: 0, digests: {} });
  }
  renderFiles();
  pump();
}

/** Nome relativo: a pasta escolhida em si sai do caminho ("fotos/2024/a.jpg" → "2024/a.jpg"). */
const relative = (file) => (file.webkitRelativePath ? file.webkitRelativePath.split('/').slice(1).join('/') : file.name);

async function pump() {
  if (state.running) return;
  const next = state.files.find((f) => f.status === 'fila');
  if (!next) {
    updateVerdict();
    finishState();
    return;
  }
  state.running = true;
  document.body.dataset.state = 'busy';
  next.status = 'lendo';
  next.done = 0;
  next.started = performance.now();
  const algs = missingAlgorithms(next);
  renderFiles();
  try {
    const digests = await engine.run(next.file, algs, (done) => {
      next.done = done;
      updateProgress(next);
    });
    Object.assign(next.digests, digests);
    next.status = 'pronto';
    next.elapsed = performance.now() - next.started;
  } catch (error) {
    if (error instanceof CanceledError || error?.name === 'CanceledError') {
      next.status = 'cancelado';
    } else {
      next.status = 'erro';
      next.error = /NotReadable|could not be read|permission/i.test(error.message)
        ? 'O navegador não conseguiu ler o arquivo (ele foi movido, está aberto em outro programa ou sem permissão).'
        : error.message;
    }
  }
  state.running = false;
  renderFiles();
  pump();
}

function finishState() {
  document.body.dataset.state = 'ready';
}

function updateProgress(f) {
  const li = $(`#file-${f.id}`);
  if (!li) return;
  const pct = f.size ? Math.floor((f.done / f.size) * 100) : 100;
  const bar = $('.bar__fill', li);
  if (bar) bar.style.width = `${pct}%`;
  const secs = (performance.now() - f.started) / 1000;
  const info = $('.file__status', li);
  if (info) info.textContent = `${pct}%${secs > 0.5 ? ` · ${formatBytes(f.done / secs)}/s` : ''}`;
}

function fileStatusText(f) {
  if (f.status === 'fila') return 'na fila';
  if (f.status === 'lendo') return '0%';
  if (f.status === 'cancelado') return 'cancelado';
  if (f.status === 'erro') return 'erro';
  if (f.elapsed > 800) return `lido em ${(f.elapsed / 1000).toLocaleString('pt-BR', { maximumFractionDigits: 1 })} s`;
  return 'pronto';
}

function matchOf(f) {
  if (!state.expected || state.expected.error) return null;
  const d = f.digests?.[state.expected.algorithm];
  if (!d) return null;
  return d === state.expected.hex ? 'ok' : 'diferente';
}

function renderFiles() {
  const files = state.files;
  $('#files-head').hidden = !files.length;
  const done = files.filter((f) => f.status === 'pronto').length;
  const total = files.reduce((s, f) => s + f.size, 0);
  $('#files-title').textContent = `${files.length} arquivo${files.length === 1 ? '' : 's'} · ${formatBytes(total)}${done < files.length ? ` · ${done} pronto${done === 1 ? '' : 's'}` : ''}`;
  $('#cancel').hidden = !files.some((f) => f.status === 'lendo' || f.status === 'fila');
  const alg = listAlgorithm();
  const multi = state.algorithms.size > 1;
  $('#download-list').textContent = multi ? 'Baixar CHECKSUMS' : `Baixar ${listFileName(alg)}`;
  $('#download-list').disabled = !done;
  $('#copy-list').disabled = !done;
  fill(
    $('#files'),
    files.map((f) => {
      const match = matchOf(f);
      return h(
        'li',
        { class: 'file', id: `file-${f.id}`, dataset: { status: f.status, match: match ?? '' } },
        h('div', { class: 'file__head' },
          h('span', { class: 'file__name', title: f.name }, f.name),
          h('span', { class: 'file__size' }, formatBytes(f.size)),
          match ? h('span', { class: `badge badge--${match}` }, match === 'ok' ? '✓ confere' : '✗ não confere') : null,
          h('span', { class: 'file__status' }, fileStatusText(f)),
          f.status === 'cancelado' || f.status === 'erro' ? h('button', { type: 'button', class: 'copy', onclick: () => retry(f) }, 'Tentar de novo') : null,
          h('button', { type: 'button', class: 'file__remove', 'aria-label': `Tirar ${f.name}`, title: 'Tirar da lista', onclick: () => removeFile(f) }, '×'),
        ),
        f.status === 'lendo' ? h('div', { class: 'bar' }, h('div', { class: 'bar__fill', style: `width:${f.size ? Math.floor((f.done / f.size) * 100) : 0}%` })) : null,
        f.status === 'erro' ? h('p', { class: 'file__error' }, f.error) : null,
        Object.keys(f.digests).length ? h('dl', { class: 'digests' }, selected().filter((a) => f.digests[a]).map((a) => digestRow(a, f.digests[a]))) : null,
      );
    }),
  );
  for (const f of files) if (f.status === 'lendo') updateProgress(f);
  updateVerdict();
}

function retry(f) {
  f.status = 'fila';
  f.error = undefined;
  renderFiles();
  pump();
}

function removeFile(f) {
  if (f.status === 'lendo') engine.cancel();
  state.files = state.files.filter((x) => x !== f);
  renderFiles();
  pump();
}

function readyFiles() {
  return state.files.filter((f) => f.status === 'pronto');
}

function currentList() {
  const files = readyFiles();
  const algs = selected();
  if (algs.length === 1) return { name: listFileName(algs[0]), content: formatList(files, algs[0], 'gnu') };
  return { name: 'CHECKSUMS', content: algs.map((a) => formatList(files, a, 'bsd')).join('') };
}

$('#copy-list').addEventListener('click', () => copy(currentList().content, 'Lista copiada'));
$('#download-list').addEventListener('click', () => {
  const { name, content } = currentList();
  download(name, content);
});
$('#cancel').addEventListener('click', () => {
  for (const f of state.files) if (f.status === 'fila') f.status = 'cancelado';
  engine.cancel();
  renderFiles();
});
$('#clear-files').addEventListener('click', () => {
  if (state.files.some((f) => f.status === 'lendo')) engine.cancel();
  state.files = [];
  renderFiles();
});

function onExpectedInput() {
  const raw = $('#expected').value;
  const hint = $('#expected-hint');
  if (!raw.trim()) {
    state.expected = null;
    hint.textContent = 'Hexadecimal, SRI (sha384-…) ou a linha da lista. O algoritmo é deduzido pelo tamanho.';
    hint.dataset.kind = '';
  } else {
    state.expected = parseExpected(raw);
    if (state.expected.error) {
      hint.textContent = state.expected.error;
      hint.dataset.kind = 'error';
    } else {
      const alg = state.expected.algorithm;
      hint.dataset.kind = 'ok';
      hint.textContent = `${LABELS[alg]}${state.expected.format === 'sri' ? ' (SRI)' : ''}${state.expected.name ? ` do arquivo "${state.expected.name}"` : ''}.`;
      if (!state.algorithms.has(alg)) {
        hint.textContent += ` ${LABELS[alg]} foi marcado.`;
        toggleAlgorithm(alg, true);
        return;
      }
    }
  }
  renderFiles();
}
$('#expected').addEventListener('input', onExpectedInput);

function updateVerdict() {
  const node = $('#verdict');
  const exp = state.expected;
  if (!exp || exp.error || !state.files.length) return renderVerdict(node, null);
  const done = state.files.filter((f) => f.digests[exp.algorithm]);
  if (!done.length) return renderVerdict(node, null);
  if (state.files.length === 1) {
    const f = done[0];
    const r = compare(exp, f.digests);
    return renderVerdict(node, r, { expectedHex: exp.hex, actualHex: f.digests[exp.algorithm], title: r.status === 'ok' ? `Confere — ${f.name}` : `Não confere — ${f.name}` });
  }
  const hit = done.find((f) => f.digests[exp.algorithm] === exp.hex);
  if (hit) return renderVerdict(node, { status: 'ok', message: `O ${LABELS[exp.algorithm]} esperado é o de "${hit.name}".` }, { title: 'Confere' });
  const pending = state.files.some((f) => f.status === 'fila' || f.status === 'lendo');
  if (pending) return renderVerdict(node, null);
  renderVerdict(node, { status: 'diferente', message: `Nenhum dos ${state.files.length} arquivos tem esse ${LABELS[exp.algorithm]}.` }, { title: 'Não confere' });
}

$('#digest-style').addEventListener('change', (e) => {
  state.style = e.target.value;
  renderFiles();
  renderText();
});

$('#pick-files').addEventListener('change', (e) => {
  addFiles([...e.target.files].map((file) => ({ file, name: file.name })));
  e.target.value = '';
});
$('#pick-folder').addEventListener('change', (e) => {
  addFiles([...e.target.files].map((file) => ({ file, name: relative(file) })));
  e.target.value = '';
});

/** Arquivos soltos, incluindo pastas inteiras (lidas pelo FileSystemEntry). */
async function droppedFiles(dataTransfer) {
  const entries = [...(dataTransfer.items ?? [])].map((i) => i.webkitGetAsEntry?.()).filter(Boolean);
  if (!entries.length) return [...dataTransfer.files].map((file) => ({ file, name: file.name }));
  const out = [];
  const walk = async (entry, prefix, top) => {
    if (entry.isFile) {
      const file = await new Promise((res, rej) => entry.file(res, rej));
      out.push({ file, name: top ? file.name : `${prefix}${file.name}` });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const children = [];
      for (;;) {
        const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
        if (!batch.length) break;
        children.push(...batch);
      }
      children.sort((a, b) => a.name.localeCompare(b.name, 'en'));
      for (const c of children) await walk(c, top ? '' : `${prefix}${entry.name}/`, false);
    }
  };
  for (const e of entries) await walk(e, '', true);
  return out;
}

function dropZone(node, onFiles) {
  node.addEventListener('dragover', (e) => {
    e.preventDefault();
    node.classList.add('drop--over');
  });
  node.addEventListener('dragleave', () => node.classList.remove('drop--over'));
  node.addEventListener('drop', async (e) => {
    e.preventDefault();
    node.classList.remove('drop--over');
    try {
      onFiles(await droppedFiles(e.dataTransfer));
    } catch (error) {
      toast(`Não deu para ler o que foi solto: ${error.message}`);
    }
  });
}
dropZone($('#drop-files'), addFiles);

// ─────────────────────────────────────────────── exemplos
async function loadSample() {
  const res = await fetch('exemplos/lista.json');
  if (!res.ok) throw new Error(`exemplos indisponíveis (HTTP ${res.status})`);
  const meta = await res.json();
  const files = await Promise.all(
    meta.files.map(async (name) => {
      const r = await fetch(`exemplos/${name}`);
      if (!r.ok) throw new Error(`exemplo ${name}: HTTP ${r.status}`);
      return { file: new File([await r.blob()], name.split('/').pop()), name };
    }),
  );
  const list = await (await fetch(`exemplos/${meta.list}`)).text();
  return { files, list, listName: meta.list, published: meta.published };
}

$('#sample-files').addEventListener('click', async () => {
  try {
    const s = await loadSample();
    state.files = [];
    $('#expected').value = s.published.hash;
    onExpectedInput();
    addFiles(s.files.filter((f) => f.name === s.published.file));
    toast(`Exemplo: "${s.published.file}" e o SHA-256 publicado para ele.`);
  } catch (error) {
    toast(`Não deu para abrir o exemplo: ${error.message}`);
  }
});

// ─────────────────────────────────────────────── aba Texto
let textTimer;
function renderText() {
  const text = $('#text').value;
  const opts = { lineEnding: $('#opt-eol').value, finalNewline: $('#opt-final').value, trim: $('#opt-trim').checked };
  const info = describeText(text);
  const bytes = textBytes(text, opts);
  // A caixa de texto do navegador sempre entrega as quebras como LF, mesmo quando o texto colado
  // veio do Windows: por isso a escolha LF/CRLF é explícita.
  const notes = [
    `${info.chars.toLocaleString('pt-BR')} caractere${info.chars === 1 ? '' : 's'}`,
    `${bytes.length.toLocaleString('pt-BR')} byte${bytes.length === 1 ? '' : 's'} no hash`,
    info.lines > 1 ? `${info.lines} linhas` : null,
    info.finalNewline ? 'termina com quebra de linha' : null,
    info.trailingSpaces ? 'tem espaço no fim de linha' : null,
  ].filter(Boolean);
  $('#text-info').textContent = notes.join(' · ');
  const key = $('#hmac-key').value;
  $('#text-title').textContent = key ? 'HMAC do texto' : 'Hashes do texto';
  const digests = Object.fromEntries(ALGORITHMS.map((a) => [a, toHex(key ? hmac(a, key, bytes) : hash(a, bytes))]));
  fill($('#text-digests'), ALGORITHMS.map((a) => digestRow(a, digests[a])));
  const raw = $('#text-expected').value;
  if (!raw.trim()) return renderVerdict($('#text-verdict'), null);
  const exp = parseExpected(raw);
  if (exp.error) return renderVerdict($('#text-verdict'), { status: 'invalido', message: exp.error }, { title: 'Hash esperado inválido' });
  const r = compare(exp, digests);
  let message = r.message;
  if (r.status === 'diferente') {
    // tenta as variações que mais causam diferença e diz qual bateria
    const variants = [
      ['com quebra de linha no final', { ...opts, finalNewline: 'adicionar' }],
      ['sem quebra de linha no final', { ...opts, finalNewline: 'remover' }],
      ['com quebras CRLF (Windows)', { ...opts, lineEnding: 'crlf' }],
      ['com quebras LF (Linux)', { ...opts, lineEnding: 'lf' }],
      ['com quebras CRLF e quebra no final', { ...opts, lineEnding: 'crlf', finalNewline: 'adicionar' }],
      ['sem espaços nas pontas', { ...opts, trim: true }],
    ];
    const fix = variants.find(([, o]) => {
      const b = textBytes(text, o);
      return toHex(key ? hmac(exp.algorithm, key, b) : hash(exp.algorithm, b)) === exp.hex;
    });
    if (fix) {
      // diferença só de formatação: o conteúdo é o mesmo, então o aviso é amarelo, não vermelho
      return renderVerdict($('#text-verdict'), { status: 'invalido', message: `O conteúdo é o mesmo: o hash esperado confere ${fix[0]}. Ajuste a opção abaixo do texto.` }, { title: 'Diferença só de quebra de linha ou espaços' });
    }
  }
  renderVerdict($('#text-verdict'), { ...r, message }, { expectedHex: exp.hex, actualHex: digests[exp.algorithm] });
}
const scheduleText = () => {
  clearTimeout(textTimer);
  textTimer = setTimeout(renderText, 60);
};
for (const id of ['#text', '#hmac-key', '#text-expected']) $(id).addEventListener('input', scheduleText);
for (const id of ['#opt-eol', '#opt-final', '#opt-trim']) $(id).addEventListener('change', renderText);

// ─────────────────────────────────────────────── aba Conferir lista
const listState = { text: '', name: '', files: [], running: false, token: 0 };

function setListText(text, name) {
  listState.text = text;
  listState.name = name;
  $('#list-text').value = text;
  $('#list-name').textContent = name || 'colada';
  runList();
}

$('#pick-list').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  if (file.size > 20 * 1024 * 1024) return toast('Isso não parece uma lista de hashes (mais de 20 MB).');
  setListText(await file.text(), file.name);
});
$('#list-text').addEventListener('input', (e) => {
  listState.text = e.target.value;
  listState.name = '';
  $('#list-name').textContent = e.target.value.trim() ? 'colada' : 'nenhuma lista';
  clearTimeout(listState.timer);
  listState.timer = setTimeout(runList, 250);
});

/** Recebe os arquivos escolhidos; se a lista estiver no meio, usa ela e ajusta os caminhos. */
async function setListFiles(items) {
  let files = items;
  const lists = items.filter((x) => isListFileName(x.name));
  if (lists.length && !listState.text.trim()) {
    const chosen = lists.sort((a, b) => a.name.split('/').length - b.name.split('/').length)[0];
    const dir = chosen.name.includes('/') ? chosen.name.slice(0, chosen.name.lastIndexOf('/') + 1) : '';
    files = items.filter((x) => x !== chosen).map((x) => ({ ...x, name: dir && x.name.startsWith(dir) ? x.name.slice(dir.length) : x.name }));
    listState.text = await chosen.file.text();
    listState.name = chosen.name;
    $('#list-text').value = listState.text;
    $('#list-name').textContent = `${chosen.name} (achada na pasta)`;
  } else {
    files = items.filter((x) => !(lists.includes(x) && listState.name && x.name.endsWith(listState.name)));
  }
  listState.files = files;
  runList();
}

$('#pick-list-folder').addEventListener('change', (e) => {
  setListFiles([...e.target.files].map((file) => ({ file, name: relative(file) })));
  e.target.value = '';
});
$('#pick-list-files').addEventListener('change', (e) => {
  setListFiles([...e.target.files].map((file) => ({ file, name: file.name })));
  e.target.value = '';
});
dropZone($('#drop-list'), setListFiles);

$('#sample-list').addEventListener('click', async () => {
  try {
    const s = await loadSample();
    listState.text = '';
    $('#list-text').value = '';
    await setListFiles([...s.files, { file: new File([s.list], s.listName), name: s.listName }]);
  } catch (error) {
    toast(`Não deu para abrir o exemplo: ${error.message}`);
  }
});

const cache = new Map(); // File → { sha256: … } (não relê o arquivo ao mexer na lista)

async function runList() {
  const token = ++listState.token;
  if (listState.running) listEngine.cancel(); // a lista ou os arquivos mudaram no meio da leitura
  listState.running = false;
  const info = $('#list-info');
  const verdict = $('#list-verdict');
  const text = listState.text;
  if (!text.trim()) {
    info.textContent = '';
    $('#list-wrap').hidden = true;
    $('#list-extra').hidden = true;
    renderVerdict(verdict, null);
    return;
  }
  const parsed = parseChecksums(text, listState.name);
  const fmt = { gnu: 'formato sha256sum', bsd: 'formato BSD (--tag)', certutil: 'saída do certutil', powershell: 'saída do Get-FileHash', hash: 'só o hash' }[parsed.format] ?? '';
  info.dataset.kind = parsed.entries.length ? (parsed.errors.length ? 'warn' : 'ok') : 'error';
  info.textContent = parsed.entries.length
    ? `${parsed.entries.length} hash${parsed.entries.length === 1 ? '' : 'es'} ${parsed.algorithms.map((a) => LABELS[a]).join(' + ')}${fmt ? ` · ${fmt}` : ''}${parsed.errors.length ? ` · ${parsed.errors.length} linha(s) não reconhecida(s): ${parsed.errors.slice(0, 2).map((e) => `linha ${e.line} (${e.message})`).join('; ')}` : ''}`
    : `Nenhum hash reconhecido${parsed.errors.length ? ` (linha ${parsed.errors[0].line}: ${parsed.errors[0].message})` : ''}.`;
  if (!parsed.entries.length) return;

  // Lista de um hash só, sem nome (arquivo .sha256 com só o hash): confere com o único arquivo escolhido
  if (parsed.entries.length === 1 && !parsed.entries[0].name && listState.files.length === 1) parsed.entries[0].name = listState.files[0].name;

  const matches = matchEntries(parsed.entries, listState.files.map((f) => f.name));
  const byName = new Map(listState.files.map((f) => [f.name, f]));
  const files = new Map(); // nome → { name, digests }
  const tbody = $('#list-table tbody');
  $('#list-wrap').hidden = false;
  document.body.dataset.state = 'busy';

  const draw = (progress = new Map()) => {
    const partial = verifyList(parsed, [...files.values()]);
    fill(
      tbody,
      partial.results.map((r, i) => {
        const m = matches[i];
        const p = progress.get(i);
        const status = p !== undefined ? 'lendo' : r.status === 'faltando' && m.name ? 'fila' : r.status;
        const label = { ok: '✓ confere', falhou: '✗ hash diferente', faltando: 'não encontrado', 'sem-algoritmo': '?', lendo: `lendo ${p}%`, fila: 'na fila' }[status];
        return h('tr', { dataset: { status } },
          h('td', { class: 'mono' }, r.name || '(sem nome)', m.note ? h('small', { class: 'note' }, m.note) : null),
          h('td', {}, LABELS[r.algorithm]),
          h('td', {}, h('span', { class: `badge badge--${status}` }, label)),
        );
      }),
    );
    return partial;
  };
  draw();

  const needs = new Map(); // nome → Set(algoritmos)
  for (const m of matches) if (m.name) needs.set(m.name, (needs.get(m.name) ?? new Set()).add(m.entry.algorithm));
  const index = new Map(matches.map((m, i) => [m.name, i]));
  for (const [name, algs] of needs) {
    if (token !== listState.token) return;
    const item = byName.get(name);
    const cached = cache.get(item.file) ?? {};
    const missing = [...algs].filter((a) => !cached[a]);
    if (missing.length) {
      try {
        const progress = new Map();
        listState.running = true;
        const digests = await listEngine.run(item.file, missing, (done, total) => {
          if (token !== listState.token) return;
          progress.set(index.get(name), total ? Math.floor((done / total) * 100) : 100);
          draw(progress);
        });
        listState.running = false;
        Object.assign(cached, digests);
        cache.set(item.file, cached);
      } catch (error) {
        if (token !== listState.token) return;
        listState.running = false;
        toast(`Não deu para ler ${name}: ${error.message}`);
        continue;
      }
    }
    if (token !== listState.token) return;
    files.set(name, { name, digests: cached });
    draw();
  }
  if (token !== listState.token) return;
  const result = draw();
  const s = result.summary;
  const extra = listState.files.filter((f) => !needs.has(f.name)).map((f) => f.name);
  $('#list-extra').hidden = !extra.length;
  $('#list-extra').textContent = extra.length ? `Fora da lista (não conferidos): ${extra.slice(0, 8).join(', ')}${extra.length > 8 ? ` e mais ${extra.length - 8}` : ''}.` : '';
  if (!listState.files.length) {
    renderVerdict(verdict, { status: 'invalido', message: 'Agora escolha a pasta (ou os arquivos) para conferir.' }, { title: 'Falta escolher os arquivos' });
  } else if (s.falhou) {
    renderVerdict(verdict, { status: 'diferente', message: `${s.falhou} arquivo${s.falhou === 1 ? '' : 's'} com hash diferente — corrompido${s.falhou === 1 ? '' : 's'} ou alterado${s.falhou === 1 ? '' : 's'}. ${s.ok} de ${s.total} conferem${s.faltando ? `; ${s.faltando} não encontrado${s.faltando === 1 ? '' : 's'}` : ''}.` }, { title: 'Não confere' });
  } else if (s.faltando) {
    renderVerdict(verdict, { status: 'invalido', message: `${s.ok} de ${s.total} conferem; ${s.faltando} da lista não ${s.faltando === 1 ? 'foi encontrado' : 'foram encontrados'} entre os arquivos escolhidos.` }, { title: 'Faltam arquivos' });
  } else {
    renderVerdict(verdict, { status: 'ok', message: `Todos os ${s.total} arquivos da lista conferem.` }, { title: 'Confere' });
  }
  finishState();
}

// ─────────────────────────────────────────────── início
renderAlgorithms();
renderFiles();
renderText();
finishState();
