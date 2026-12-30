// Leitura e escrita de listas de hash (SHA256SUMS, .md5, saída do certutil e do PowerShell)
// e comparação de um hash esperado com o calculado.
import { ALGORITHMS, DIGEST_SIZE, LABELS, fromBase64, toBase64, toHex } from './hash.js';

const BY_HEX_LENGTH = Object.fromEntries(Object.entries(DIGEST_SIZE).map(([a, n]) => [n * 2, a]));

/** Algoritmo pelo nome escrito de vários jeitos: "SHA256", "sha-256", "SHA2-256", "MD5". */
export function algorithmFromName(name) {
  const key = String(name).toLowerCase().replace(/^sha2-/, 'sha').replace(/[^a-z0-9]/g, '');
  return ALGORITHMS.includes(key) ? key : null;
}

/** Algoritmo pelo tamanho do hexadecimal (64 → SHA-256). */
export const algorithmFromHexLength = (length) => BY_HEX_LENGTH[length] ?? null;

/** Algoritmo pela extensão do arquivo de lista (`.sha256`, `SHA512SUMS`, `.md5`). */
export function algorithmFromFileName(fileName) {
  const base = String(fileName).split(/[\\/]/).pop().toLowerCase();
  const m = /(md5|sha-?(?:1|224|256|384|512))(?:sums?)?(?:\.txt)?$/.exec(base);
  return m ? algorithmFromName(m[1]) : null;
}

/**
 * Interpreta o que a pessoa colou como "hash esperado". Aceita:
 * - hexadecimal com ou sem espaços, dois-pontos e hífens (`AB:CD:…`, `ab cd …`);
 * - Subresource Integrity (`sha384-oqVu…`), o formato do atributo `integrity` do HTML;
 * - uma linha inteira de lista (`hash  arquivo.iso` ou `SHA256 (arquivo) = hash`).
 */
export function parseExpected(input) {
  const text = String(input ?? '').trim();
  if (!text) return { error: 'Cole o hash esperado.' };
  const sri = /^(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$/.exec(text);
  if (sri) {
    let bytes;
    try {
      bytes = fromBase64(sri[2]);
    } catch {
      return { error: 'O hash SRI não é Base64 válido.' };
    }
    if (bytes.length !== DIGEST_SIZE[sri[1]]) return { error: `O hash SRI tem ${bytes.length} bytes; ${LABELS[sri[1]]} tem ${DIGEST_SIZE[sri[1]]}.` };
    return { algorithm: sri[1], hex: toHex(bytes), format: 'sri' };
  }
  const line = parseLine(text);
  if (line && !line.error) return { algorithm: line.algorithm, hex: line.hash, name: line.name, format: 'lista' };
  const hex = text.replace(/[\s:-]/g, '').toLowerCase();
  if (!/^[0-9a-f]+$/.test(hex)) {
    const bad = text.match(/[^0-9a-fA-F\s:-]/)?.[0];
    return { error: `"${bad}" não é um caractere de hash hexadecimal (só 0–9 e a–f).` };
  }
  const algorithm = algorithmFromHexLength(hex.length);
  if (!algorithm) {
    const near = Object.keys(BY_HEX_LENGTH).map(Number).find((n) => Math.abs(n - hex.length) <= 2);
    return {
      error: near
        ? `O hash tem ${hex.length} caracteres; ${LABELS[BY_HEX_LENGTH[near]]} tem ${near}. Faltou ou sobrou um pedaço ao copiar?`
        : `O hash tem ${hex.length} caracteres, e nenhum algoritmo conhecido tem esse tamanho (MD5 32, SHA-1 40, SHA-256 64, SHA-512 128).`,
    };
  }
  return { algorithm, hex, format: 'hex' };
}

/**
 * Compara o esperado com os hashes calculados (`{ sha256: 'ab…', … }`).
 * O resultado diz se bate e, se não bate, por quê — inclusive quando o hash esperado é de
 * outro algoritmo que não foi calculado.
 */
export function compare(expectedInput, digests) {
  const expected = typeof expectedInput === 'string' ? parseExpected(expectedInput) : expectedInput;
  if (expected.error) return { status: 'invalido', message: expected.error };
  const actual = digests[expected.algorithm];
  if (!actual) return { status: 'sem-algoritmo', algorithm: expected.algorithm, message: `O hash esperado é ${LABELS[expected.algorithm]}, que não foi calculado. Marque ${LABELS[expected.algorithm]} e calcule de novo.` };
  if (actual === expected.hex) return { status: 'ok', algorithm: expected.algorithm, message: `Confere: o ${LABELS[expected.algorithm]} é idêntico ao esperado.` };
  // firstDiff ajuda a ver se é um caractere trocado ao copiar ou um hash completamente diferente
  return { status: 'diferente', algorithm: expected.algorithm, firstDiff: firstDifference(actual, expected.hex), message: `NÃO confere: o ${LABELS[expected.algorithm]} é diferente do esperado. O arquivo pode estar corrompido, incompleto ou não ser o original.` };
}

function firstDifference(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return i;
  return Math.min(a.length, b.length);
}

const GNU = /^\\?([0-9a-fA-F]{32,128}) ([ *])(.+)$/;
const BSD = /^\\?([A-Za-z0-9-]+) ?\((.+)\) ?= ?([0-9a-fA-F]{32,128})$/;

// No formato GNU, um nome com barra invertida ou quebra de linha começa com "\" e vem escapado.
const unescapeGnu = (name) => name.replace(/\\(\\|n|r)/g, (_, c) => (c === 'n' ? '\n' : c === 'r' ? '\r' : '\\'));
const escapeGnu = (name) => name.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/\r/g, '\\r');

function parseLine(raw, defaultAlgorithm) {
  const line = raw.replace(/\r$/, '');
  let m = GNU.exec(line);
  if (m) {
    const hash = m[1].toLowerCase();
    const algorithm = algorithmFromHexLength(hash.length);
    if (!algorithm) return { error: `hash com ${hash.length} caracteres` };
    if (defaultAlgorithm && defaultAlgorithm !== algorithm) return { error: `a lista é ${LABELS[defaultAlgorithm]}, mas o hash tem tamanho de ${LABELS[algorithm]}` };
    const name = line.startsWith('\\') ? unescapeGnu(m[3]) : m[3];
    return { hash, algorithm, name, binary: m[2] === '*' };
  }
  m = BSD.exec(line);
  if (m) {
    const algorithm = algorithmFromName(m[1]);
    if (!algorithm) return { error: `algoritmo "${m[1]}" não suportado` };
    const hash = m[3].toLowerCase();
    if (hash.length !== DIGEST_SIZE[algorithm] * 2) return { error: `${LABELS[algorithm]} tem ${DIGEST_SIZE[algorithm] * 2} caracteres, não ${hash.length}` };
    return { hash, algorithm, name: line.startsWith('\\') ? unescapeGnu(m[2]) : m[2] };
  }
  return null;
}

/**
 * Lê uma lista de hashes. Formatos aceitos:
 * - GNU coreutils (`sha256sum`): `hash  arquivo` ou `hash *arquivo`;
 * - BSD / `shasum --tag` / OpenSSL: `SHA256 (arquivo) = hash`;
 * - `certutil -hashfile` do Windows (com ou sem espaços entre os bytes);
 * - `Get-FileHash` do PowerShell, em tabela ou em lista;
 * - um hash sozinho (arquivo `ubuntu.iso.sha256` com só o hash dentro).
 * `fileName` é o nome da própria lista: dá o algoritmo (`SHA512SUMS`) e o arquivo do hash sozinho.
 */
export function parseChecksums(text, fileName = '') {
  const listAlgorithm = algorithmFromFileName(fileName);
  const lines = String(text).replace(/^﻿/, '').split('\n');
  const entries = [];
  const errors = [];
  const add = (entry, lineNo) => entries.push({ ...entry, line: lineNo });

  // PowerShell Get-FileHash em lista: blocos "Algorithm : SHA256 / Hash : … / Path : …"
  if (lines.some((l) => /^\s*Algorithm\s*:/i.test(l))) {
    let cur = {};
    lines.forEach((l, i) => {
      const m = /^\s*(Algorithm|Hash|Path)\s*:\s*(.*?)\s*$/i.exec(l);
      if (!m) return;
      const key = m[1].toLowerCase();
      cur[key] = m[2];
      cur.line ??= i + 1;
      if (cur.algorithm && cur.hash && cur.path) {
        const algorithm = algorithmFromName(cur.algorithm);
        if (algorithm && cur.hash.length === DIGEST_SIZE[algorithm] * 2) add({ hash: cur.hash.toLowerCase(), algorithm, name: cur.path }, cur.line);
        else errors.push({ line: cur.line, text: `${cur.algorithm} ${cur.hash}`, message: 'algoritmo ou hash inválido' });
        cur = {};
      }
    });
    return finish(entries, errors, 'powershell');
  }

  // certutil: "SHA256 hash of arquivo.iso:" / hash / "CertUtil: …"
  if (lines.some((l) => /^\s*(MD5|SHA1|SHA256|SHA384|SHA512) hash (?:of|de|do arquivo) /i.test(l))) {
    for (let i = 0; i < lines.length; i++) {
      const m = /^\s*(MD5|SHA1|SHA256|SHA384|SHA512) hash (?:of|de|do arquivo) (?:file )?(.+?):\s*$/i.exec(lines[i]);
      if (!m) continue;
      const algorithm = algorithmFromName(m[1]);
      const hash = (lines[i + 1] ?? '').replace(/\s/g, '').toLowerCase();
      if (/^[0-9a-f]+$/.test(hash) && hash.length === DIGEST_SIZE[algorithm] * 2) add({ hash, algorithm, name: m[2] }, i + 2);
      else errors.push({ line: i + 2, text: lines[i + 1] ?? '', message: 'hash do certutil ilegível' });
    }
    return finish(entries, errors, 'certutil');
  }

  let format = null;
  const meaningful = [];
  lines.forEach((raw, i) => {
    const line = raw.replace(/\r$/, '');
    if (!line.trim() || /^\s*[#;]/.test(line) || /^-----(BEGIN|END) PGP/.test(line) || /^(Hash|Version|Comment):/.test(line)) return;
    meaningful.push([line, i + 1]);
  });

  // PowerShell em tabela: cabeçalho "Algorithm Hash Path", linha de traços e as linhas
  const header = meaningful.findIndex(([l]) => /^\s*Algorithm\s+Hash\s+Path\s*$/i.test(l));
  if (header >= 0) {
    for (const [l, n] of meaningful.slice(header + 1)) {
      if (/^[\s-]+$/.test(l)) continue;
      const m = /^\s*(\S+)\s+([0-9A-Fa-f]{32,128})\s+(.+?)\s*$/.exec(l);
      const algorithm = m && algorithmFromName(m[1]);
      if (algorithm && m[2].length === DIGEST_SIZE[algorithm] * 2) add({ hash: m[2].toLowerCase(), algorithm, name: m[3] }, n);
      else errors.push({ line: n, text: l, message: 'linha da tabela do PowerShell não reconhecida' });
    }
    return finish(entries, errors, 'powershell');
  }

  // Só o hash (às vezes seguido do nome, como no .sha256 de muitos sites)
  if (meaningful.length === 1) {
    const [l, n] = meaningful[0];
    const only = l.trim().replace(/\s/g, '');
    if (/^[0-9a-fA-F]+$/.test(only)) {
      const algorithm = algorithmFromHexLength(only.length);
      if (!algorithm) return finish(entries, [{ line: n, text: l, message: `hash com ${only.length} caracteres` }], 'hash');
      const target = String(fileName).split(/[\\/]/).pop().replace(/\.(md5|sha-?\d+)(sums?)?(\.txt)?$/i, '');
      add({ hash: only.toLowerCase(), algorithm, name: target && target !== fileName.split(/[\\/]/).pop() ? target : '' }, n);
      return finish(entries, errors, 'hash');
    }
  }

  for (const [l, n] of meaningful) {
    const parsed = parseLine(l, listAlgorithm);
    if (!parsed) errors.push({ line: n, text: l, message: 'linha não reconhecida' });
    else if (parsed.error) errors.push({ line: n, text: l, message: parsed.error });
    else {
      format ??= GNU.test(l) ? 'gnu' : 'bsd';
      add(parsed, n);
    }
  }
  return finish(entries, errors, format ?? 'desconhecido');
}

function finish(entries, errors, format) {
  const algorithms = [...new Set(entries.map((e) => e.algorithm))];
  return { entries, errors, format, algorithms };
}

/** Chave de comparação de caminho: barras do Windows viram "/", sem "./" no começo. */
export const normalizePath = (name) => name.replace(/\\/g, '/').replace(/^(\.\/)+/, '').replace(/\/{2,}/g, '/');

/**
 * Acha, para cada linha da lista, qual dos arquivos disponíveis ela descreve.
 * Tenta o caminho exato; depois ignorando maiúsculas (Windows); depois só o nome, se ele for
 * único — assim uma lista com "./iso/ubuntu.iso" confere o "ubuntu.iso" solto.
 * Devolve [{ entry, name (ou null), note }].
 */
export function matchEntries(entries, names) {
  const byPath = new Map();
  const byLower = new Map();
  const byBase = new Map();
  for (const name of names) {
    const key = normalizePath(name);
    byPath.set(key, name);
    byLower.set(key.toLowerCase(), name);
    const base = key.split('/').pop();
    byBase.set(base, byBase.has(base) ? null : name); // null = mesmo nome em pastas diferentes
  }
  return entries.map((entry) => {
    const key = normalizePath(entry.name ?? '');
    if (byPath.has(key)) return { entry, name: byPath.get(key), note: '' };
    if (byLower.get(key.toLowerCase())) return { entry, name: byLower.get(key.toLowerCase()), note: 'nome com maiúsculas/minúsculas diferentes' };
    const base = key.split('/').pop();
    if (base && byBase.get(base)) return { entry, name: byBase.get(base), note: 'encontrado pelo nome, em outra pasta' };
    return { entry, name: null, note: '' };
  });
}

/**
 * Confere uma lista contra os arquivos calculados.
 * `files`: [{ name (caminho relativo), digests: { sha256: … } }]
 * Resultado por linha: ok, falhou, faltando (está na lista e não foi aberto) e, à parte,
 * os arquivos abertos que não estão na lista.
 */
export function verifyList(parsed, files) {
  const byName = new Map(files.map((f) => [f.name, f]));
  const used = new Set();
  const results = matchEntries(parsed.entries, files.map((f) => f.name)).map(({ entry, name, note }) => {
    if (!name) return { ...entry, status: 'faltando' };
    const file = byName.get(name);
    used.add(name);
    const actual = file.digests?.[entry.algorithm];
    if (!actual) return { ...entry, file: name, status: 'sem-algoritmo', note };
    return { ...entry, file: name, actual, status: actual === entry.hash ? 'ok' : 'falhou', note };
  });
  const extra = files.filter((f) => !used.has(f.name)).map((f) => f.name);
  const count = (s) => results.filter((r) => r.status === s).length;
  return { results, extra, summary: { ok: count('ok'), falhou: count('falhou'), faltando: count('faltando'), semAlgoritmo: count('sem-algoritmo'), total: results.length } };
}

/** Parece um arquivo de lista de hashes? (SHA256SUMS, arquivo.iso.sha256, checksums.txt) */
export const isListFileName = (name) => /(^|[\/])([A-Z0-9]*SUMS|checksums?)(\.txt|\.asc)?$|\.(md5|sha1|sha224|sha256|sha384|sha512)(sum)?$/i.test(name);

/** Gera a lista no formato do `sha256sum` (padrão) ou do `shasum --tag` (BSD). */
export function formatList(files, algorithm, format = 'gnu') {
  return (
    files
      .map(({ name, digests }) => {
        const path = normalizePath(name);
        const escaped = /[\\\n\r]/.test(path);
        // como o coreutils: nome com barra invertida ou quebra de linha vai escapado, com "\" no começo
        if (format === 'bsd') return `${escaped ? '\\' : ''}${algorithm.toUpperCase()} (${escaped ? escapeGnu(path) : path}) = ${digests[algorithm]}`;
        return `${escaped ? '\\' : ''}${digests[algorithm]}  ${escaped ? escapeGnu(path) : path}`;
      })
      .join('\n') + '\n'
  );
}

/** Nome padrão da lista: SHA256SUMS, MD5SUMS… */
export const listFileName = (algorithm) => `${algorithm.toUpperCase()}SUMS`;

/** Valor para o atributo `integrity` de <script>/<link> (Subresource Integrity). */
export function sri(algorithm, hex) {
  if (!['sha256', 'sha384', 'sha512'].includes(algorithm)) throw new Error('SRI só aceita SHA-256, SHA-384 e SHA-512');
  const bytes = Uint8Array.from(hex.match(/../g), (h) => parseInt(h, 16));
  return `${algorithm}-${toBase64(bytes)}`;
}

/** Hex em maiúsculas, minúsculas ou Base64, para copiar. */
export function formatDigest(hex, style) {
  if (style === 'HEX') return hex.toUpperCase();
  if (style === 'base64') return toBase64(Uint8Array.from(hex.match(/../g), (h) => parseInt(h, 16)));
  return hex;
}
