// Hash de um Blob/File lido em pedaços: memória constante, mesmo com arquivos de vários GB.
import { MultiHash } from './hash.js';

export const CHUNK_SIZE = 4 * 1024 * 1024;

export class CanceledError extends Error {
  constructor() {
    super('cancelado');
    this.name = 'CanceledError';
  }
}

/**
 * Calcula vários algoritmos de uma vez sobre um Blob.
 * onProgress(bytesLidos, total) é chamado a cada pedaço; signal (AbortSignal) cancela.
 */
export async function hashBlob(blob, algorithms, { chunkSize = CHUNK_SIZE, onProgress, signal } = {}) {
  const multi = new MultiHash(algorithms);
  const total = blob.size;
  let done = 0;
  onProgress?.(0, total);
  while (done < total) {
    if (signal?.aborted) throw new CanceledError();
    const end = Math.min(done + chunkSize, total);
    const buffer = await blob.slice(done, end).arrayBuffer();
    if (buffer.byteLength !== end - done) throw new Error('o arquivo mudou de tamanho durante a leitura');
    multi.update(new Uint8Array(buffer));
    done = end;
    onProgress?.(done, total);
  }
  if (signal?.aborted) throw new CanceledError();
  return multi.digest();
}
