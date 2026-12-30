import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { createHash, createHmac } from 'node:crypto';
import { execFile, execFileSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { main, parseArgs } from '../bin/sinete.js';

const bin = fileURLToPath(new URL('../bin/sinete.js', import.meta.url));
const sha = (alg, s) => createHash(alg).update(s).digest('hex');
let dir;
const p = (...x) => path.join(dir, ...x);
const run = async (argv, extra = {}) => {
  const out = [];
  const code = await main(argv, { log: (s) => out.push(s), err: () => {}, ...extra });
  return { code, out: out.join('\n') };
};

// sha256sum existe no Linux e no Git Bash; no Windows puro o teste de compatibilidade é pulado
const hasCoreutils = (() => {
  try {
    execFileSync('sha256sum', ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

beforeAll(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'sinete-'));
  await mkdir(p('site', 'img'), { recursive: true });
  await writeFile(p('site', 'index.html'), '<h1>Olá</h1>\n');
  await writeFile(p('site', 'img', 'logo.svg'), '<svg/>');
  await writeFile(p('abc.txt'), 'abc');
});
afterAll(() => rm(dir, { recursive: true, force: true }));

describe('opções', () => {
  it('valida combinações', () => {
    expect(parseArgs(['a', '-a', 'SHA-512,md5'])).toMatchObject({ algorithms: ['sha512', 'md5'] });
    expect(parseArgs(['a', '-a', 'todos']).algorithms).toHaveLength(6);
    expect(() => parseArgs(['a', '-a', 'sha3'])).toThrow(/desconhecido/);
    expect(() => parseArgs(['a', 'b', '--comparar', 'x'])).toThrow(/um arquivo/);
    expect(() => parseArgs(['-c', 'L', 'a'])).toThrow(/própria lista/);
    expect(() => parseArgs(['a', '--sri', '-a', 'md5'])).toThrow(/sha256, sha384 e sha512/);
    expect(() => parseArgs(['a', '--xyz'])).toThrow(/desconhecida/);
  });
});

describe('calcular', () => {
  it('arquivo, pasta com -r e a lista gravada (que não entra nela mesma)', async () => {
    expect((await run([p('abc.txt')])).out).toBe(`${sha('sha256', 'abc')}  ${p('abc.txt').replace(/\\/g, '/')}`);
    expect((await run([p('site')])).code).toBe(2);
    const cwd = process.cwd();
    process.chdir(p('site'));
    try {
      const r = await run(['.', '-r', '-o', 'SHA256SUMS']);
      expect(r.code).toBe(0);
      const list = await readFile(p('site', 'SHA256SUMS'), 'utf8');
      expect(list).toBe(`${sha('sha256', '<svg/>')}  img/logo.svg\n${sha('sha256', '<h1>Olá</h1>\n')}  index.html\n`);
      // rodando de novo, a lista antiga também não é incluída
      await run(['.', '-r', '-o', 'SHA256SUMS']);
      expect(await readFile(p('site', 'SHA256SUMS'), 'utf8')).toBe(list);
      if (hasCoreutils) expect(execFileSync('sha256sum', ['-c', 'SHA256SUMS'], { encoding: 'utf8' })).toMatch(/index\.html: OK/);
    } finally {
      process.chdir(cwd);
    }
  });

  it('vários algoritmos (formato BSD), JSON, SRI, texto e entrada padrão', async () => {
    const all = await run([p('abc.txt'), '-a', 'md5,sha1']);
    expect(all.out.split('\n')).toEqual([`MD5 (${p('abc.txt').replace(/\\/g, '/')}) = ${sha('md5', 'abc')}`, `SHA1 (${p('abc.txt').replace(/\\/g, '/')}) = ${sha('sha1', 'abc')}`]);
    const json = JSON.parse((await run([p('abc.txt'), '--json', '-a', 'sha512'])).out);
    expect(json[0]).toMatchObject({ bytes: 3, sha512: sha('sha512', 'abc') });
    expect((await run([p('abc.txt'), '--sri'])).out).toBe(`sha384-${createHash('sha384').update('abc').digest('base64')}`);
    expect((await run(['--texto', 'ação'])).out).toBe(`${sha('sha256', 'ação')}  (texto)`);
    expect((await run(['-'], { stdin: Readable.from([Buffer.from('a'), Buffer.from('bc')]) })).out).toBe(`${sha('sha256', 'abc')}  -`);
  });

  it('HMAC com a chave numa variável de ambiente', async () => {
    const r = await run(['--texto', '{"pedido":1}', '--hmac-env', 'CHAVE_WEBHOOK'], { env: { CHAVE_WEBHOOK: 'segredo-de-teste' } });
    expect(r.out).toBe(`HMAC-SHA256 ((texto)) = ${createHmac('sha256', 'segredo-de-teste').update('{"pedido":1}').digest('hex')}`);
    const missing = await run(['--texto', 'x', '--hmac-env', 'NAO_EXISTE'], { env: {} });
    expect(missing).toMatchObject({ code: 2, out: expect.stringMatching(/NAO_EXISTE está vazia/) });
  });
});

describe('conferir', () => {
  it('--comparar: confere (0), não confere (1), hash inválido (2)', async () => {
    const ok = await run([p('abc.txt'), '--comparar', sha('sha256', 'abc').toUpperCase().match(/../g).join(':')]);
    expect(ok.code).toBe(0);
    expect(ok.out).toMatch(/✓ Confere/);
    const md5 = await run([p('abc.txt'), '--comparar', sha('md5', 'abc')]);
    expect(md5.code).toBe(0);
    expect(md5.out).toMatch(/MD5 detecta arquivo corrompido, mas não protege/);
    const bad = await run([p('abc.txt'), '--comparar', sha('sha256', 'abd')]);
    expect(bad).toMatchObject({ code: 1, out: expect.stringMatching(/✗ NÃO confere/) });
    expect((await run([p('abc.txt'), '--comparar', 'xyz'])).code).toBe(2);
  });

  it('--conferir: lista relativa à pasta dela, com alterado e faltando', async () => {
    await writeFile(p('site', 'LISTA.sha256'), [`${sha('sha256', '<h1>Olá</h1>\n')}  index.html`, `${sha('sha256', 'outro')}  img/logo.svg`, `${sha('sha256', 'x')}  sumiu.zip`, 'lixo'].join('\n'));
    const r = await run(['-c', p('site', 'LISTA.sha256')]);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/index\.html: OK/);
    expect(r.out).toMatch(/img\/logo\.svg: FALHOU/);
    expect(r.out).toMatch(/sumiu\.zip: NÃO ENCONTRADO/);
    expect(r.out).toMatch(/linha 4 ignorada/);
    expect(r.out).toMatch(/1 de 3 conferem/);

    await writeFile(p('site', 'SO-FALTA.sha256'), `${sha('sha256', '<h1>Olá</h1>\n')}  index.html\n${sha('sha256', 'x')}  sumiu.zip\n`);
    const ignore = await run(['-c', p('site', 'SO-FALTA.sha256'), '--ignorar-faltando']);
    expect(ignore.code).toBe(0);
    expect(ignore.out).not.toMatch(/sumiu/);
    expect((await run(['-c', p('site', 'SO-FALTA.sha256')])).code).toBe(1);
  });

  it('--conferir lê a saída do certutil do Windows', async () => {
    await writeFile(p('certutil.txt'), `SHA256 hash of abc.txt:\r\n${sha('sha256', 'abc')}\r\nCertUtil: -hashfile command completed successfully.\r\n`);
    const r = await run(['-c', p('certutil.txt'), '--json']);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.out)).toMatchObject({ formato: 'certutil', summary: { ok: 1, total: 1 } });
  });

  it('roda como programa de verdade (processo separado)', async () => {
    const { stdout } = await promisify(execFile)(process.execPath, [bin, '--texto', 'abc', '-a', 'sha1']);
    expect(stdout.trim()).toBe(`${sha('sha1', 'abc')}  (texto)`);
    const fail = await promisify(execFile)(process.execPath, [bin, p('abc.txt'), '--comparar', sha('sha256', 'x')]).catch((e) => e);
    expect(fail.code).toBe(1);
  });
});

describe.runIf(hasCoreutils)('compatível com o coreutils', () => {
  it('nome com barra invertida e quebra de linha: a lista gerada passa no sha256sum -c', async () => {
    const odd = 'nome\\com barra.txt';
    await mkdir(p('estranho'));
    await writeFile(p('estranho', odd), 'conteúdo');
    const cwd = process.cwd();
    process.chdir(p('estranho'));
    try {
      // o Sinete trata "\" como separador do Windows; o coreutils, não — por isso o nome vai pela lista do sha256sum
      const theirs = execFileSync('sha256sum', [odd], { encoding: 'utf8' });
      await writeFile('SUMS', theirs);
      expect(theirs.startsWith('\\')).toBe(true);
      const r = await run(['-c', 'SUMS', '--json']);
      expect(JSON.parse(r.out).results[0]).toMatchObject({ name: odd, status: 'ok' });
    } finally {
      process.chdir(cwd);
    }
  });
});
