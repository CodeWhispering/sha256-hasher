// Fila de cálculo: um arquivo por vez, num Web Worker quando o navegador tem (sempre, nos atuais).
// Sem Worker (testes em jsdom), calcula na própria página com o mesmo código.
import { CanceledError, hashBlob } from '../shared/stream.js';

export { CanceledError };

export function createEngine() {
  const hasWorker = typeof Worker === 'function';
  let worker = null;
  let current = null; // { id, resolve, reject, onProgress }
  let seq = 0;
  let controller = null;

  const spawn = () => {
    worker = new Worker(new URL('./hash-worker.js', import.meta.url), { type: 'module' });
    worker.onmessage = ({ data }) => {
      if (!current || data.id !== current.id) return;
      if (data.type === 'progress') current.onProgress?.(data.done, data.total);
      else if (data.type === 'done') {
        const c = current;
        current = null;
        c.resolve(data.digests);
      } else {
        const c = current;
        current = null;
        c.reject(new Error(data.message));
      }
    };
    worker.onerror = (e) => {
      e.preventDefault?.();
      if (current) {
        const c = current;
        current = null;
        c.reject(new Error(e.message || 'falha no worker de hash'));
      }
    };
  };

  return {
    mode: hasWorker ? 'worker' : 'pagina',
    run(file, algorithms, onProgress) {
      if (!hasWorker) {
        controller = new AbortController();
        return hashBlob(file, algorithms, { onProgress, signal: controller.signal });
      }
      if (!worker) spawn();
      return new Promise((resolve, reject) => {
        current = { id: ++seq, resolve, reject, onProgress };
        worker.postMessage({ id: current.id, file, algorithms });
      });
    },
    /** Interrompe o arquivo em andamento (o worker é descartado e recriado no próximo). */
    cancel() {
      if (!hasWorker) {
        controller?.abort();
        return;
      }
      if (worker) worker.terminate();
      worker = null;
      if (current) {
        const c = current;
        current = null;
        c.reject(new CanceledError());
      }
    },
  };
}
