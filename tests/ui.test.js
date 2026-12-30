// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { createHash, createHmac } from 'node:crypto';
import path from 'node:path';
import { beforeAll, describe, expect, it, vi } from 'vitest';

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const dir = path.resolve(__dirname, '../public/exemplos');
const downloads = [];
const copied = [];
const sha = (alg, s) => createHash(alg).update(s).digest('hex');

async function waitFor(check, { timeout = 4000, message = 'condição' } = {}) {
  const start = Date.now();
  for (;;) {
    try {
      const v = check();
      if (v) return v;
    } catch {
      // ainda não
    }
    if (Date.now() - start > timeout) throw new Error(`tempo esgotado esperando ${message}`);
    await new Promise((r) => setTimeout(r, 10));
  }
}
function text(el) {
  const node = typeof el === 'string' ? $(el) : el;
  return node?.textContent.replace(/\s+/g, ' ').trim();
}
// os hashes aparecem em blocos de 8 só no visual
const digestText = (node) => node.textContent.replace(/\s/g, '');
const blobText = (blob) =>
  new Promise((resolve) => {
    const r = new FileReader();
    r.onload = () => resolve(new TextDecoder().decode(r.result));
    r.readAsArrayBuffer(blob);
  });
function pick(id, files) {
  const input = $(id);
  Object.defineProperty(input, 'files', { value: files, configurable: true });
  input.dispatchEvent(new Event('change', { bubbles: true }));
}
const type = (id, value) => {
  $(id).value = value;
  $(id).dispatchEvent(new Event('input', { bubbles: true }));
};
const choose = (id, value) => {
  $(id).value = value;
  $(id).dispatchEvent(new Event('change', { bubbles: true }));
};
const inFolder = (name, content) => {
  const f = new File([content], name.split('/').pop());
  Object.defineProperty(f, 'webkitRelativePath', { value: name });
  return f;
};
const idle = () => waitFor(() => document.body.dataset.state === 'ready', { message: 'fim do cálculo' });

beforeAll(async () => {
  globalThis.fetch = vi.fn(async (url) => {
    const rel = String(url).replace(/^.*?exemplos\//, '');
    let buf;
    try {
      buf = readFileSync(path.join(dir, rel));
    } catch {
      return { ok: false, status: 404 };
    }
    // Blob do próprio jsdom: um Blob do Node dentro de um File do jsdom viraria "[object Blob]"
    return { ok: true, status: 200, blob: async () => new Blob([buf]), text: async () => buf.toString('utf8'), json: async () => JSON.parse(buf.toString('utf8')) };
  });
  Object.defineProperty(navigator, 'clipboard', { value: { writeText: vi.fn(async (t) => copied.push(t)) }, configurable: true });
  URL.createObjectURL = vi.fn((blob) => (downloads.push(blob), 'blob:lacre'));
  URL.revokeObjectURL = vi.fn();
  HTMLAnchorElement.prototype.click = function click() {
    downloads.at(-1).fileName = this.download;
  };
  document.documentElement.innerHTML = readFileSync(path.resolve(__dirname, '../index.html'), 'utf8').replace(/<script[\s\S]*?<\/script>/g, '');
  await import('../src/main.js');
  await idle();
});

describe('arquivos', () => {
  it('exemplo: o arquivo e o hash publicado conferem', async () => {
    $('#sample-files').click();
    await waitFor(() => $('#verdict[data-status="ok"]'), { message: 'veredito' });
    await idle();
    expect(text('#verdict .verdict__title')).toBe('Confere — manual.txt');
    expect(text('#expected-hint')).toBe('SHA-256.');
    const manual = readFileSync(path.join(dir, 'manual.txt'));
    expect(digestText($('.file .digest'))).toBe(sha('sha256', manual));
    expect(text('.file .badge')).toBe('✓ confere');
    expect($('#cancel').hidden).toBe(true);
  });

  it('hash esperado de outro algoritmo marca o algoritmo e calcula só o que falta', async () => {
    const manual = readFileSync(path.join(dir, 'manual.txt'));
    type('#expected', sha('sha512', manual).toUpperCase());
    await idle();
    expect($('#algs input[value="sha512"]').checked).toBe(true);
    expect(text('#expected-hint')).toBe('SHA-512. SHA-512 foi marcado.');
    expect($$('.file dt').map((d) => d.firstChild.textContent)).toEqual(['SHA-256', 'SHA-512']);
    expect($('#verdict').dataset.status).toBe('ok');
    expect(text('#download-list')).toBe('Baixar CHECKSUMS');
    // desmarcar volta à lista simples
    $('#algs input[value="sha512"]').click();
    expect(text('#download-list')).toBe('Baixar SHA256SUMS');
  });

  it('hash diferente: veredito vermelho com os caracteres diferentes marcados', async () => {
    const manual = readFileSync(path.join(dir, 'manual.txt'));
    const real = sha('sha256', manual);
    const typo = `${real.slice(0, 20)}${real[20] === 'a' ? 'b' : 'a'}${real.slice(21)}`;
    type('#expected', typo);
    await waitFor(() => $('#verdict[data-status="diferente"]'));
    expect(text('#verdict .verdict__title')).toBe('Não confere — manual.txt');
    expect($$('#verdict mark')).toHaveLength(2); // o mesmo caractere no esperado e no calculado
    expect(text('#verdict .verdict__note')).toBe('Só 1 caractere(s) diferente(s): confira se o hash foi copiado certo.');
    type('#expected', 'zz');
    expect($('#expected-hint').dataset.kind).toBe('error');
    expect($('#verdict').hidden).toBe(true);
    type('#expected', '');
  });

  it('vários arquivos de uma pasta: caminhos relativos, lista para baixar e copiar', async () => {
    $('#clear-files').click();
    pick('#pick-folder', [inFolder('projeto/a.txt', 'abc'), inFolder('projeto/src/b.js', 'console.log(1)\n')]);
    await idle();
    expect($$('.file__name').map((n) => n.textContent)).toEqual(['a.txt', 'src/b.js']);
    expect(text('#files-title')).toBe('2 arquivos · 18 B');
    $('#download-list').click();
    expect(downloads.at(-1).fileName).toBe('SHA256SUMS');
    expect(await blobText(downloads.at(-1))).toBe(`${sha('sha256', 'abc')}  a.txt\n${sha('sha256', 'console.log(1)\n')}  src/b.js\n`);
    $('#copy-list').click();
    await waitFor(() => copied.length);
    expect(copied.at(-1)).toBe(await blobText(downloads.at(-1)));
    // com vários, o esperado procura em todos
    type('#expected', sha('sha256', 'console.log(1)\n'));
    expect(text('#verdict .verdict__msg')).toBe('O SHA-256 esperado é o de "src/b.js".');
    type('#expected', '');
  });

  it('formatos de exibição e SRI', async () => {
    choose('#digest-style', 'HEX');
    expect(digestText($('.file .digest'))).toBe(sha('sha256', 'abc').toUpperCase());
    choose('#digest-style', 'base64');
    expect(digestText($('.file .digest'))).toBe(createHash('sha256').update('abc').digest('base64'));
    expect($$('.file:first-child .copy').map((b) => b.textContent)).toEqual(['Copiar']); // SRI não aparece em Base64
    choose('#digest-style', 'hex');
    $$('.file:first-child .copy').find((b) => b.textContent === 'SRI').click();
    await waitFor(() => copied.at(-1).startsWith('sha256-'));
    expect(copied.at(-1)).toBe(`sha256-${createHash('sha256').update('abc').digest('base64')}`);
  });

  it('não deixa desmarcar todos os algoritmos e tirar um arquivo', async () => {
    $('#algs input[value="sha256"]').click();
    expect($('#algs input[value="sha256"]').checked).toBe(true);
    expect(text('#toast')).toBe('Deixe ao menos um algoritmo marcado.');
    $('.file__remove').click();
    expect($$('.file__name').map((n) => n.textContent)).toEqual(['src/b.js']);
  });
});

describe('texto', () => {
  it('calcula enquanto digita, com informações do texto', async () => {
    $('#tab-texto').click();
    expect($('#panel-texto').hidden).toBe(false);
    type('#text', 'ação\n');
    await waitFor(() => text('#text-info')?.includes('7 bytes'));
    expect(text('#text-info')).toBe('5 caracteres · 7 bytes no hash · 2 linhas · termina com quebra de linha');
    await waitFor(() => digestText($$('#text-digests .digest')[3]) === sha('sha256', 'ação\n'));
    expect($$('#text-digests dt').map((d) => d.firstChild.textContent)).toEqual(['MD5', 'SHA-1', 'SHA-224', 'SHA-256', 'SHA-384', 'SHA-512']);
  });

  it('acha a diferença de quebra de linha quando o hash não bate', async () => {
    type('#text', 'linha 1\nlinha 2');
    type('#text-expected', sha('sha256', 'linha 1\r\nlinha 2'));
    await waitFor(() => $('#text-verdict[data-status="invalido"]'));
    expect(text('#text-verdict .verdict__msg')).toBe('O conteúdo é o mesmo: o hash esperado confere com quebras CRLF (Windows). Ajuste a opção abaixo do texto.');
    choose('#opt-eol', 'crlf');
    expect($('#text-verdict').dataset.status).toBe('ok');
    type('#text-expected', sha('sha256', 'linha 1\r\nlinha 2\r\n'));
    await waitFor(() => text('#text-verdict .verdict__msg')?.includes('com quebra de linha no final'));
    choose('#opt-final', 'adicionar');
    expect($('#text-verdict').dataset.status).toBe('ok');
    type('#text-expected', sha('sha256', 'outra coisa'));
    await waitFor(() => $('#text-verdict[data-status="diferente"]'));
    choose('#opt-eol', 'lf');
    choose('#opt-final', 'manter');
  });

  it('HMAC com chave', async () => {
    type('#text-expected', '');
    type('#text', '{"evento":"pago"}');
    type('#hmac-key', 'chave-de-teste');
    await waitFor(() => text('#text-title') === 'HMAC do texto');
    await waitFor(() => digestText($$('#text-digests .digest')[3]) === createHmac('sha256', 'chave-de-teste').update('{"evento":"pago"}').digest('hex'));
    type('#hmac-key', '');
  });
});

describe('conferir lista', () => {
  it('exemplo: lista achada na pasta, um alterado e um que falta', async () => {
    $('#tab-lista').click();
    $('#sample-list').click();
    await waitFor(() => $('#list-verdict[data-status="diferente"]'), { message: 'conferência' });
    await idle();
    expect(text('#list-name')).toBe('SHA256SUMS (achada na pasta)');
    expect(text('#list-info')).toBe('4 hashes SHA-256 · formato sha256sum');
    expect($$('#list-table tbody tr').map((tr) => [text(tr.cells[0]), tr.dataset.status])).toEqual([
      ['manual.txt', 'ok'],
      ['tabela-precos.csv', 'falhou'],
      ['img/logo.svg', 'ok'],
      ['instalador.zip', 'faltando'],
    ]);
    expect(text('#list-verdict .verdict__msg')).toBe('1 arquivo com hash diferente — corrompido ou alterado. 2 de 4 conferem; 1 não encontrado.');
  });

  it('lista colada do PowerShell e arquivos escolhidos soltos', async () => {
    type('#list-text', `\nAlgorithm       Hash                                                                   Path\n---------       ----                                                                   ----\nMD5             ${sha('md5', 'oi').toUpperCase()}                                       C:\\Users\\voce\\Downloads\\oi.txt\n`);
    pick('#pick-list-files', [new File(['oi'], 'oi.txt'), new File(['outro'], 'extra.txt')]);
    await waitFor(() => $('#list-verdict[data-status="ok"]'), { message: 'lista colada' });
    expect(text('#list-info')).toBe('1 hash MD5 · saída do Get-FileHash');
    expect(text('#list-table tbody tr .note')).toBe('encontrado pelo nome, em outra pasta');
    expect(text('#list-extra')).toBe('Fora da lista (não conferidos): extra.txt.');
  });

  it('pasta com a lista dentro de uma subpasta: os caminhos ficam relativos a ela', async () => {
    type('#list-text', '');
    pick('#pick-list-folder', [
      inFolder('download/release/SHA512SUMS', `${sha('sha512', 'app')}  app.exe\n`),
      inFolder('download/release/app.exe', 'app'),
      inFolder('download/leia-me.txt', 'x'),
    ]);
    await waitFor(() => text('#list-name') === 'release/SHA512SUMS (achada na pasta)', { message: 'lista achada' });
    await waitFor(() => $('#list-verdict[data-status="ok"]') && document.body.dataset.state === 'ready', { message: 'pasta' });
    expect(text('#list-verdict .verdict__msg')).toBe('Todos os 1 arquivos da lista conferem.');
  });

  it('lista inválida e lista sem arquivos', async () => {
    type('#list-text', 'isto não é uma lista');
    await waitFor(() => $('#list-info').dataset.kind === 'error');
    expect(text('#list-info')).toBe('Nenhum hash reconhecido (linha 1: linha não reconhecida).');
    pick('#pick-list-files', []);
    type('#list-text', `${sha('sha256', 'z')}  z.bin`);
    await waitFor(() => text('#list-verdict .verdict__title') === 'Falta escolher os arquivos');
  });
});
