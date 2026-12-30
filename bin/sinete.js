#!/usr/bin/env node
/**
 * Sinete na linha de comando: calcula e confere hashes de arquivos, pastas e textos.
 * Usa o `node:crypto` (nativo, mais rápido); a leitura das listas é a mesma do painel.
 *
 * Códigos de saída: 0 confere / calculado · 1 não confere (ou arquivo faltando) · 2 erro.
 */
import { createReadStream, realpathSync } from 'node:fs';
import { readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { createHash, createHmac } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { ALGORITHMS, LABELS, WEAK } from '../shared/hash.js';
import { algorithmFromName, compare, formatList, normalizePath, parseChecksums, parseExpected, sri, verifyList } from '../shared/checksums.js';

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const bold = paint(1);
const dim = paint(2);
const green = paint(32);
const red = paint(31);
const yellow = paint(33);

export const USAGE = `Uso:
  lacre <arquivo|pasta>... [opções]       calcula (SHA-256 por padrão)
  lacre <arquivo> --comparar <hash>       confere com o hash publicado
  lacre --conferir SHA256SUMS             confere todos os arquivos de uma lista
  lacre --texto "conteúdo"                hash de um texto (UTF-8, sem quebra no final)

Opções:
  -a, --algoritmo <a[,b]>   md5, sha1, sha224, sha256, sha384, sha512 ou "todos"
  -r, --recursivo           entra nas pastas (caminhos relativos com "/")
  --tag                     formato BSD: SHA256 (arquivo) = hash
  --comparar <hash>         hex, SRI (sha384-…) ou a linha da lista; o algoritmo é deduzido
  -c, --conferir <lista>    SHA256SUMS, .sha256, .md5, saída do certutil ou do Get-FileHash
  --ignorar-faltando        na conferência, não falha por arquivo que não está na pasta
  --texto <texto>           calcula o hash do texto em vez de arquivos
  --hmac-env <VARIAVEL>     HMAC com a chave lida da variável de ambiente
  --sri                     valor para o atributo integrity (padrão SHA-384)
  --json                    resultado em JSON
  -o, --saida <arquivo>     grava a lista (ex.: SHA256SUMS)
  -h, --ajuda               esta ajuda

Use "-" para ler da entrada padrão. NO_COLOR=1 desliga as cores.
Códigos de saída: 0 ok · 1 não confere · 2 erro`;

export function parseArgs(argv) {
  const args = { inputs: [], algorithms: null, recursive: false, tag: false, json: false, ignoreMissing: false };
  const need = (i, flag) => {
    if (i + 1 >= argv.length || (argv[i + 1].startsWith('-') && argv[i + 1] !== '-')) throw new Error(`${flag} precisa de um valor`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '-a':
      case '--algoritmo': {
        const v = need(i++, a);
        const list = v.toLowerCase() === 'todos' ? ALGORITHMS : v.split(',').map((x) => {
          const alg = algorithmFromName(x.trim());
          if (!alg) throw new Error(`algoritmo desconhecido: ${x} (use ${ALGORITHMS.join(', ')})`);
          return alg;
        });
        args.algorithms = [...new Set(list)];
        break;
      }
      case '-r':
      case '--recursivo':
        args.recursive = true;
        break;
      case '--tag':
        args.tag = true;
        break;
      case '--comparar':
        args.compare = argv[++i];
        if (args.compare === undefined) throw new Error('--comparar precisa do hash esperado');
        break;
      case '-c':
      case '--conferir':
        args.check = need(i++, a);
        break;
      case '--ignorar-faltando':
        args.ignoreMissing = true;
        break;
      case '--texto':
        args.text = argv[++i];
        if (args.text === undefined) throw new Error('--texto precisa do texto');
        break;
      case '--hmac-env':
        args.hmacEnv = need(i++, a);
        break;
      case '--sri':
        args.sri = true;
        break;
      case '--json':
        args.json = true;
        break;
      case '-o':
      case '--saida':
        args.out = need(i++, a);
        break;
      case '-h':
      case '--ajuda':
      case '--help':
        args.help = true;
        break;
      default:
        if (a.startsWith('-') && a !== '-') throw new Error(`opção desconhecida: ${a}`);
        args.inputs.push(a);
    }
  }
  if (args.check && (args.inputs.length || args.text !== undefined)) throw new Error('--conferir lê os arquivos da própria lista; não informe arquivos junto');
  if (args.text !== undefined && args.inputs.length) throw new Error('use --texto ou arquivos, não os dois');
  if (args.compare !== undefined && (args.inputs.length + (args.text !== undefined ? 1 : 0)) !== 1) throw new Error('--comparar confere um arquivo (ou um --texto) por vez');
  if (args.sri && args.algorithms?.some((x) => !['sha256', 'sha384', 'sha512'].includes(x))) throw new Error('--sri só aceita sha256, sha384 e sha512');
  if (args.hmacEnv && args.sri) throw new Error('--sri não combina com --hmac-env');
  return args;
}

function hashers(algorithms, key) {
  return algorithms.map((a) => [a, key === undefined ? createHash(a) : createHmac(a, key)]);
}

async function hashStream(stream, algorithms, key, onProgress) {
  const hs = hashers(algorithms, key);
  let read = 0;
  for await (const chunk of stream) {
    for (const [, h] of hs) h.update(chunk);
    read += chunk.length;
    onProgress?.(read);
  }
  return Object.fromEntries(hs.map(([a, h]) => [a, h.digest('hex')]));
}

async function listFiles(input, recursive) {
  const st = await stat(input).catch(() => {
    throw new Error(`Não encontrado: ${input}`);
  });
  if (st.isFile()) return [{ path: input, name: input, size: st.size }];
  if (!st.isDirectory()) throw new Error(`Não é arquivo nem pasta: ${input}`);
  if (!recursive) throw new Error(`${input} é uma pasta; use -r para calcular todos os arquivos dela`);
  const out = [];
  const walk = async (dir) => {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name, 'en'));
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) await walk(full);
      else if (e.isFile()) out.push({ path: full, name: full, size: (await stat(full)).size });
    }
  };
  await walk(input);
  return out;
}

function progress(err, name, size) {
  if (!process.stderr.isTTY || size < 64 * 1024 * 1024) return undefined;
  let last = 0;
  return (read) => {
    const now = Date.now();
    if (now - last < 200 && read < size) return;
    last = now;
    err(`\r${dim(`${name}: ${Math.floor((read / size) * 100)}%`)}`, true);
  };
}

async function runCheck(args, io) {
  const { log } = io;
  const raw = await readFile(args.check).catch(() => {
    throw new Error(`Lista não encontrada: ${args.check}`);
  });
  const parsed = parseChecksums(raw.toString('utf8'), args.check);
  if (!parsed.entries.length) throw new Error(`Nenhum hash reconhecido em ${args.check}${parsed.errors.length ? ` (${parsed.errors.length} linha(s) inválida(s))` : ''}`);
  const base = path.dirname(args.check);
  const files = [];
  for (const entry of parsed.entries) {
    if (!entry.name) throw new Error('A lista tem só o hash, sem o nome do arquivo. Use: lacre <arquivo> --comparar <hash>');
    // o nome como está (no Linux "\" pode fazer parte do nome) e, se não achar, com "\" como separador
    const candidates = [...new Set([entry.name, normalizePath(entry.name)])].map((n) => (path.isAbsolute(n) || /^[A-Za-z]:[\\/]/.test(n) ? n : path.join(base, n)));
    let p;
    let st;
    for (const c of candidates) {
      st = await stat(c).catch(() => null);
      if (st?.isFile()) {
        p = c;
        break;
      }
    }
    if (!p) continue;
    const digests = await hashStream(createReadStream(p), [entry.algorithm], undefined, progress(io.err, entry.name, st.size));
    files.push({ name: entry.name, digests });
  }
  const result = verifyList(parsed, files);
  if (args.json) {
    log(JSON.stringify({ lista: args.check, formato: parsed.format, ...result, linhasInvalidas: parsed.errors }, null, 2));
  } else {
    for (const r of result.results) {
      if (r.status === 'faltando' && args.ignoreMissing) continue;
      const tag = { ok: green('OK'), falhou: red('FALHOU'), faltando: yellow('NÃO ENCONTRADO'), 'sem-algoritmo': yellow('?') }[r.status];
      log(`${r.name}: ${tag}${r.status === 'falhou' ? dim(` (${LABELS[r.algorithm]})`) : ''}`);
    }
    for (const e of parsed.errors) log(yellow(`linha ${e.line} ignorada: ${e.message}`));
    const s = result.summary;
    const parts = [`${s.ok} de ${s.total} conferem`];
    if (s.falhou) parts.push(red(`${s.falhou} com hash diferente`));
    if (s.faltando) parts.push(yellow(`${s.faltando} não encontrado(s)${args.ignoreMissing ? ' (ignorados)' : ''}`));
    log(`\n${bold(parts.join(' · '))}`);
    const weak = [...new Set(parsed.entries.map((e) => e.algorithm))].filter((a) => WEAK.has(a));
    if (weak.length) log(dim(`${weak.map((a) => LABELS[a]).join(' e ')} detecta arquivo corrompido, mas não protege contra adulteração proposital.`));
  }
  const s = result.summary;
  return s.falhou || (!args.ignoreMissing && s.faltando) || parsed.errors.length ? 1 : 0;
}

export async function main(argv = process.argv.slice(2), io = {}) {
  const log = io.log ?? console.log;
  const err = io.err ?? ((s, inline) => process.stderr.write(inline ? s : `${s}\n`));
  const stdin = io.stdin ?? process.stdin;
  const env = io.env ?? process.env;
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    log(red(e.message));
    return 2;
  }
  if (args.help || (!args.inputs.length && args.text === undefined && !args.check)) {
    log(USAGE);
    return args.help ? 0 : 2;
  }
  try {
    if (args.check) return await runCheck(args, { log, err });

    let key;
    if (args.hmacEnv) {
      key = env[args.hmacEnv];
      if (!key) throw new Error(`A variável de ambiente ${args.hmacEnv} está vazia ou não existe.`);
    }
    let expected;
    if (args.compare !== undefined) {
      expected = parseExpected(args.compare);
      if (expected.error) throw new Error(expected.error);
    }
    const algorithms = args.algorithms ?? (expected ? [expected.algorithm] : [args.sri ? 'sha384' : 'sha256']);
    if (expected && !algorithms.includes(expected.algorithm)) algorithms.push(expected.algorithm);

    const items = [];
    if (args.text !== undefined) {
      items.push({ name: '(texto)', digests: await hashStream([Buffer.from(args.text, 'utf8')], algorithms, key) });
    } else {
      for (const input of args.inputs) {
        if (input === '-') {
          items.push({ name: '-', digests: await hashStream(stdin, algorithms, key) });
          continue;
        }
        for (const f of await listFiles(input, args.recursive)) {
          // a lista sendo gravada não entra nela mesma
          if (args.out && path.resolve(f.path) === path.resolve(args.out)) continue;
          const onProgress = progress(err, f.name, f.size);
          const digests = await hashStream(createReadStream(f.path), algorithms, key, onProgress);
          if (onProgress) err('\r\x1b[K', true);
          items.push({ name: normalizePath(f.name), digests, size: f.size });
        }
      }
    }

    if (expected) {
      const item = items[0];
      if (key) throw new Error('--comparar confere hash comum, não HMAC');
      const result = compare(expected, item.digests);
      if (args.json) log(JSON.stringify({ arquivo: item.name, esperado: expected.hex, calculado: item.digests[expected.algorithm], ...result }, null, 2));
      else {
        log(`${item.name}`);
        log(`  esperado:  ${expected.hex}`);
        log(`  calculado: ${item.digests[expected.algorithm]}`);
        log(result.status === 'ok' ? green(bold(`✓ ${result.message}`)) : red(bold(`✗ ${result.message}`)));
        if (WEAK.has(expected.algorithm)) log(dim(`${LABELS[expected.algorithm]} detecta arquivo corrompido, mas não protege contra adulteração proposital.`));
      }
      return result.status === 'ok' ? 0 : 1;
    }

    if (args.sri) {
      const lines = items.flatMap((it) => algorithms.map((a) => ({ name: it.name, integrity: sri(a, it.digests[a]) })));
      if (args.json) log(JSON.stringify(lines, null, 2));
      else for (const l of lines) log(items.length > 1 ? `${l.integrity}  ${l.name}` : l.integrity);
      return 0;
    }

    if (args.json) {
      log(JSON.stringify(items.map((it) => ({ arquivo: it.name, ...(it.size !== undefined ? { bytes: it.size } : {}), ...(key ? { hmac: it.digests } : it.digests) })), null, 2));
    } else if (algorithms.length === 1 && !args.tag && !key) {
      log(formatList(items, algorithms[0], 'gnu').trimEnd());
    } else {
      for (const a of algorithms) log(formatList(items, a, 'bsd').trimEnd().replace(/^([A-Z0-9]+) /gm, key ? `HMAC-$1 ` : '$1 '));
    }
    if (args.out) {
      if (key) throw new Error('--saida grava lista de hashes comuns, não de HMAC');
      const content = algorithms.length === 1 && !args.tag ? formatList(items, algorithms[0], 'gnu') : algorithms.map((a) => formatList(items, a, 'bsd')).join('');
      await writeFile(args.out, content);
      log(dim(`Lista gravada em ${args.out}`));
    }
    return 0;
  } catch (e) {
    log(red(e.message));
    return 2;
  }
}

const isMain = (() => {
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();
if (isMain) main().then((code) => (process.exitCode = code));
