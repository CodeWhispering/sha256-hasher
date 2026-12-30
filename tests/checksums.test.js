import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { algorithmFromFileName, compare, formatDigest, formatList, isListFileName, parseChecksums, parseExpected, sri, verifyList } from '../shared/checksums.js';
import { describeText, textBytes } from '../shared/text.js';

const sha = (alg, s) => createHash(alg).update(s).digest('hex');
const ABC = sha('sha256', 'abc');

describe('hash esperado', () => {
  it('aceita hex com espaços, dois-pontos, maiúsculas', () => {
    const spaced = ABC.toUpperCase().match(/../g).join(':');
    expect(parseExpected(spaced)).toEqual({ algorithm: 'sha256', hex: ABC, format: 'hex' });
    expect(parseExpected(` ${ABC.slice(0, 32)} ${ABC.slice(32)} `).hex).toBe(ABC);
    expect(parseExpected(sha('md5', 'x')).algorithm).toBe('md5');
    expect(parseExpected(sha('sha512', 'x')).algorithm).toBe('sha512');
  });

  it('aceita SRI e a linha da lista', () => {
    const integrity = `sha384-${createHash('sha384').update('abc').digest('base64')}`;
    expect(parseExpected(integrity)).toEqual({ algorithm: 'sha384', hex: sha('sha384', 'abc'), format: 'sri' });
    expect(parseExpected(`${ABC}  ubuntu.iso`)).toMatchObject({ algorithm: 'sha256', hex: ABC, name: 'ubuntu.iso' });
    expect(parseExpected(`SHA256 (ubuntu.iso) = ${ABC}`)).toMatchObject({ name: 'ubuntu.iso' });
  });

  it('erros que explicam o que houve', () => {
    expect(parseExpected('').error).toMatch(/Cole/);
    expect(parseExpected(`${ABC.slice(0, 63)}g`).error).toMatch(/"g" não é um caractere/);
    expect(parseExpected(ABC.slice(0, 63)).error).toMatch(/63 caracteres; SHA-256 tem 64\. Faltou/);
    expect(parseExpected('abcd').error).toMatch(/nenhum algoritmo/);
    expect(parseExpected('sha256-AAAA').error).toMatch(/3 bytes/);
  });

  it('compara e diz por que não bateu', () => {
    expect(compare(ABC, { sha256: ABC }).status).toBe('ok');
    const other = `${ABC.slice(0, 10)}${ABC[10] === '0' ? '1' : '0'}${ABC.slice(11)}`;
    expect(compare(other, { sha256: ABC })).toMatchObject({ status: 'diferente', firstDiff: 10 });
    expect(compare(sha('sha512', 'abc'), { sha256: ABC })).toMatchObject({ status: 'sem-algoritmo', algorithm: 'sha512' });
    expect(compare('zz', { sha256: ABC }).status).toBe('invalido');
  });
});

describe('listas', () => {
  it('formato do sha256sum: texto, binário (*), nome com espaço e nome escapado', () => {
    const list = `# gerado em 2026\n${ABC}  a.txt\n${sha('sha256', 'b')} *pasta/b c.bin\n\\${sha('sha256', 'c')}  dir\\\\nome\\nquebrado.txt\r\n\n`;
    const p = parseChecksums(list, 'SHA256SUMS');
    expect(p.format).toBe('gnu');
    expect(p.errors).toEqual([]);
    expect(p.entries.map((e) => [e.name, e.binary, e.line])).toEqual([
      ['a.txt', false, 2],
      ['pasta/b c.bin', true, 3],
      ['dir\\nome\nquebrado.txt', false, 4],
    ]);
  });

  it('formato BSD (shasum --tag, openssl) com vários algoritmos', () => {
    const p = parseChecksums(`MD5 (a.txt) = ${sha('md5', 'abc')}\nSHA256 (a.txt) = ${ABC}\nSHA2-256(b.txt)= ${ABC}\nSHA3-256 (c) = ${ABC}`);
    expect(p.format).toBe('bsd');
    expect(p.algorithms).toEqual(['md5', 'sha256']);
    expect(p.entries).toHaveLength(3);
    expect(p.errors).toEqual([expect.objectContaining({ line: 4, message: expect.stringMatching(/SHA3-256.*não suportado/) })]);
  });

  it('saída do certutil, nova e antiga (bytes separados por espaço)', () => {
    const novo = `SHA256 hash of C:\\Downloads\\a.txt:\r\n${ABC}\r\nCertUtil: -hashfile command completed successfully.\r\n`;
    const antigo = `SHA1 hash of file b.iso:\r\n${sha('sha1', 'b').match(/../g).join(' ')}\r\nCertUtil: -hashfile command completed successfully.\r\n`;
    expect(parseChecksums(novo).entries[0]).toMatchObject({ name: 'C:\\Downloads\\a.txt', algorithm: 'sha256', hash: ABC });
    expect(parseChecksums(antigo)).toMatchObject({ format: 'certutil', entries: [{ name: 'b.iso', algorithm: 'sha1', hash: sha('sha1', 'b') }] });
  });

  it('Get-FileHash do PowerShell, em tabela e em lista', () => {
    const tabela = `\r\nAlgorithm       Hash                                                                   Path\r\n---------       ----                                                                   ----\r\nSHA256          ${ABC.toUpperCase()}       C:\\tmp\\a.txt\r\n`;
    const lista = `\r\nAlgorithm : MD5\r\nHash      : ${sha('md5', 'abc').toUpperCase()}\r\nPath      : C:\\tmp\\a.txt\r\n`;
    expect(parseChecksums(tabela)).toMatchObject({ format: 'powershell', entries: [{ algorithm: 'sha256', hash: ABC, name: 'C:\\tmp\\a.txt' }] });
    expect(parseChecksums(lista)).toMatchObject({ format: 'powershell', entries: [{ algorithm: 'md5', name: 'C:\\tmp\\a.txt' }] });
  });

  it('arquivo .sha256 com só o hash: o nome vem do arquivo da lista', () => {
    expect(parseChecksums(`${ABC}\n`, 'ubuntu-24.04.iso.sha256').entries[0]).toMatchObject({ name: 'ubuntu-24.04.iso', hash: ABC });
    expect(parseChecksums(ABC, 'colado').entries[0].name).toBe('');
  });

  it('o nome da lista define o algoritmo e acusa hash do tamanho errado', () => {
    expect(algorithmFromFileName('SHA512SUMS')).toBe('sha512');
    expect(algorithmFromFileName('arquivo.iso.md5')).toBe('md5');
    const p = parseChecksums(`${ABC}  a.txt\nisso não é hash\n`, 'SHA512SUMS');
    expect(p.entries).toHaveLength(0);
    expect(p.errors.map((e) => e.message)).toEqual([expect.stringMatching(/a lista é SHA-512.*SHA-256/), 'linha não reconhecida']);
  });

  it('reconhece nomes de lista', () => {
    for (const n of ['SHA256SUMS', 'iso/SHA512SUMS.txt', 'MD5SUMS', 'a.iso.sha256', 'b.md5', 'checksums.txt', 'SHA256SUMS.asc']) expect(isListFileName(n), n).toBe(true);
    for (const n of ['a.txt', 'sha256.js', 'relatorio-sums.pdf']) expect(isListFileName(n), n).toBe(false);
  });
});

describe('conferência', () => {
  const list = parseChecksums(
    [`${sha('sha256', 'A')}  docs/a.txt`, `${sha('sha256', 'B')}  b.txt`, `${sha('sha256', 'C')}  ./C.TXT`, `${sha('sha256', 'D')}  instalador.zip`, `${sha('sha256', 'E')}  iso/e.iso`].join('\n'),
  );
  const files = [
    { name: 'docs\\a.txt', digests: { sha256: sha('sha256', 'A') } }, // barra do Windows
    { name: 'b.txt', digests: { sha256: sha('sha256', 'b minúsculo') } }, // alterado
    { name: 'c.txt', digests: { sha256: sha('sha256', 'C') } }, // maiúsculas diferentes
    { name: 'e.iso', digests: { sha256: sha('sha256', 'E') } }, // fora da pasta da lista
    { name: 'leia-me.txt', digests: { sha256: sha('sha256', 'x') } },
  ];

  it('ok, falhou, faltando e os que sobraram', () => {
    const r = verifyList(list, files);
    expect(r.results.map((x) => [x.name, x.status, x.note ?? ''])).toEqual([
      ['docs/a.txt', 'ok', ''],
      ['b.txt', 'falhou', ''],
      ['./C.TXT', 'ok', 'nome com maiúsculas/minúsculas diferentes'],
      ['instalador.zip', 'faltando', ''],
      ['iso/e.iso', 'ok', 'encontrado pelo nome, em outra pasta'],
    ]);
    expect(r.summary).toEqual({ ok: 3, falhou: 1, faltando: 1, semAlgoritmo: 0, total: 5 });
    expect(r.extra).toEqual(['leia-me.txt']);
  });

  it('nome repetido em pastas diferentes não é casado pelo nome sozinho', () => {
    const p = parseChecksums(`${ABC}  x/foto.jpg`);
    const r = verifyList(p, [{ name: 'a/foto.jpg', digests: { sha256: ABC } }, { name: 'b/foto.jpg', digests: { sha256: ABC } }]);
    expect(r.results[0].status).toBe('faltando');
  });

  it('a lista gerada é lida de volta (e é a do sha256sum)', () => {
    const items = [
      { name: 'a.txt', digests: { sha256: ABC, md5: sha('md5', 'abc') } },
      { name: 'pasta\\b.txt', digests: { sha256: sha('sha256', 'b'), md5: sha('md5', 'b') } },
      { name: 'nome\ncom quebra.txt', digests: { sha256: sha('sha256', 'z'), md5: sha('md5', 'z') } },
    ];
    const gnu = formatList(items.slice(0, 2), 'sha256');
    expect(gnu).toBe(`${ABC}  a.txt\n${sha('sha256', 'b')}  pasta/b.txt\n`);
    for (const format of ['gnu', 'bsd']) {
      for (const alg of ['sha256', 'md5']) {
        const back = parseChecksums(formatList(items, alg, format));
        expect(back.errors).toEqual([]);
        expect(back.entries.map((e) => [e.name, e.hash])).toEqual(items.map((i) => [i.name.replace('\\', '/'), i.digests[alg]]));
      }
    }
  });

  it('SRI e formatos de exibição', () => {
    expect(sri('sha256', ABC)).toBe(`sha256-${createHash('sha256').update('abc').digest('base64')}`);
    expect(() => sri('md5', sha('md5', 'abc'))).toThrow(/SRI/);
    expect(formatDigest(ABC, 'HEX')).toBe(ABC.toUpperCase());
    expect(formatDigest(ABC, 'base64')).toBe(createHash('sha256').update('abc').digest('base64'));
  });
});

describe('texto', () => {
  it('descreve quebras, quebra final e espaços', () => {
    expect(describeText('a\r\nb\r\n')).toMatchObject({ lineEnding: 'crlf', finalNewline: true, lines: 3 });
    expect(describeText('a\nb\r\n')).toMatchObject({ lineEnding: 'misturado' });
    expect(describeText('ação ')).toMatchObject({ chars: 5, bytes: 7, trailingSpaces: true, nonAscii: true, lineEnding: 'nenhuma' });
  });

  it('as opções mudam os bytes do hash como esperado', () => {
    const dec = (b) => new TextDecoder().decode(b);
    expect(dec(textBytes('a\nb', { lineEnding: 'crlf' }))).toBe('a\r\nb');
    expect(dec(textBytes('a\r\nb\r\n', { lineEnding: 'lf' }))).toBe('a\nb\n');
    expect(dec(textBytes('a\nb', { finalNewline: 'adicionar' }))).toBe('a\nb\n');
    expect(dec(textBytes('a\nb', { lineEnding: 'crlf', finalNewline: 'adicionar' }))).toBe('a\r\nb\r\n');
    expect(dec(textBytes('a\nb\n\n', { finalNewline: 'remover' }))).toBe('a\nb');
    expect(dec(textBytes('  token  \n', { trim: true }))).toBe('token');
  });
});
