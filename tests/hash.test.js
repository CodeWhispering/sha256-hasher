import { describe, expect, it } from 'vitest';
import { createHash as nodeHash, createHmac, randomBytes } from 'node:crypto';
import { ALGORITHMS, MultiHash, createHash, fromBase64, hash, hmac, toBase64, toHex } from '../shared/hash.js';
import { CanceledError, hashBlob } from '../shared/stream.js';

const hex = (alg, data) => toHex(hash(alg, data));

describe('vetores oficiais (FIPS 180-4 / RFC 1321)', () => {
  it('"abc"', () => {
    expect(hex('md5', 'abc')).toBe('900150983cd24fb0d6963f7d28e17f72');
    expect(hex('sha1', 'abc')).toBe('a9993e364706816aba3e25717850c26c9cd0d89d');
    expect(hex('sha224', 'abc')).toBe('23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7');
    expect(hex('sha256', 'abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(hex('sha384', 'abc')).toBe('cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7');
    expect(hex('sha512', 'abc')).toBe('ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f');
  });

  it('vazio e mensagem de 448 bits (preenchimento cai no bloco seguinte)', () => {
    expect(hex('sha256', '')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(hex('md5', '')).toBe('d41d8cd98f00b204e9800998ecf8427e');
    const m = 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq';
    expect(hex('sha256', m)).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    expect(hex('sha1', m)).toBe('84983e441c3bd26ebaae4aa1f95129e5e54670f1');
  });

  it('um milhão de "a", em pedaços de tamanho irregular', () => {
    const h = createHash('sha512');
    const chunk = new Uint8Array(997).fill(0x61);
    let left = 1_000_000;
    while (left) {
      const n = Math.min(left, chunk.length);
      h.update(chunk.subarray(0, n));
      left -= n;
    }
    expect(toHex(h.digest())).toBe('e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b');
  });

  it('texto vira UTF-8', () => {
    expect(hex('sha256', 'ação')).toBe(nodeHash('sha256').update('ação', 'utf8').digest('hex'));
  });
});

describe('igual ao node:crypto', () => {
  it('todos os tamanhos em volta das fronteiras de bloco, em pedaços aleatórios', () => {
    const sizes = [0, 1, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 191, 192, 255, 256, 1000, 4097, 70_000];
    for (const alg of ALGORITHMS) {
      for (const n of sizes) {
        const data = randomBytes(n);
        const h = createHash(alg);
        let p = 0;
        while (p < n) {
          const step = 1 + Math.floor(Math.random() * 150);
          h.update(data.subarray(p, p + step));
          p += step;
        }
        expect(toHex(h.digest()), `${alg} com ${n} bytes`).toBe(nodeHash(alg).update(data).digest('hex'));
      }
    }
  });

  it('HMAC, inclusive chave maior que o bloco (RFC 2104 / RFC 4231)', () => {
    // RFC 4231, caso 2
    expect(toHex(hmac('sha256', 'Jefe', 'what do ya want for nothing?'))).toBe('5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
    for (const alg of ALGORITHMS) {
      for (const keyLen of [0, 20, 64, 128, 131]) {
        const key = randomBytes(keyLen);
        const data = randomBytes(300);
        expect(toHex(hmac(alg, key, data)), `${alg}, chave de ${keyLen}`).toBe(createHmac(alg, key).update(data).digest('hex'));
      }
    }
  });
});

describe('uso', () => {
  it('MultiHash lê uma vez e devolve todos', () => {
    const data = randomBytes(5000);
    const all = new MultiHash(ALGORITHMS).update(data).digest();
    for (const a of ALGORITHMS) expect(all[a]).toBe(nodeHash(a).update(data).digest('hex'));
    expect(() => new MultiHash([])).toThrow(/ao menos um/);
  });

  it('erros claros', () => {
    expect(() => createHash('sha3-256')).toThrow(/desconhecido/);
    const h = createHash('sha256');
    h.digest();
    expect(() => h.update(new Uint8Array(1))).toThrow(/finalizado/);
    expect(() => h.digest()).toThrow(/finalizado/);
  });

  it('Base64 de ida e volta', () => {
    const bytes = randomBytes(48);
    expect(fromBase64(toBase64(bytes))).toEqual(new Uint8Array(bytes));
  });
});

describe('arquivo em pedaços (Blob)', () => {
  it('progresso a cada pedaço e resultado igual ao do arquivo inteiro', async () => {
    const data = randomBytes(1_000_003);
    const steps = [];
    const d = await hashBlob(new Blob([data]), ['sha256', 'md5'], { chunkSize: 100_000, onProgress: (done, total) => steps.push([done, total]) });
    expect(d.sha256).toBe(nodeHash('sha256').update(data).digest('hex'));
    expect(d.md5).toBe(nodeHash('md5').update(data).digest('hex'));
    expect(steps[0]).toEqual([0, 1_000_003]);
    expect(steps.at(-1)).toEqual([1_000_003, 1_000_003]);
    expect(steps).toHaveLength(12);
  });

  it('cancelar interrompe a leitura', async () => {
    const controller = new AbortController();
    const blob = new Blob([randomBytes(500_000)]);
    const p = hashBlob(blob, ['sha256'], {
      chunkSize: 50_000,
      signal: controller.signal,
      onProgress: (done) => done >= 100_000 && controller.abort(),
    });
    await expect(p).rejects.toBeInstanceOf(CanceledError);
  });

  it('arquivo vazio', async () => {
    expect((await hashBlob(new Blob([]), ['sha256'])).sha256).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });
});
