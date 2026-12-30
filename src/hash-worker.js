// Worker: calcula o hash fora da thread da página, para a interface não travar com arquivos grandes.
import { hashBlob } from '../shared/stream.js';

self.onmessage = async ({ data }) => {
  const { id, file, algorithms } = data;
  let last = 0;
  try {
    const digests = await hashBlob(file, algorithms, {
      onProgress: (done, total) => {
        const now = performance.now();
        if (now - last > 80 || done === total) {
          last = now;
          self.postMessage({ id, type: 'progress', done, total });
        }
      },
    });
    self.postMessage({ id, type: 'done', digests });
  } catch (error) {
    self.postMessage({ id, type: 'error', message: error?.message ?? String(error) });
  }
};
