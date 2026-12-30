// Preparação de texto para hash. O mesmo texto dá hashes diferentes conforme a quebra de linha
// (Windows CRLF × Linux LF) e a quebra no final — é a causa nº 1 de "o hash não bate".
const encoder = new TextEncoder();

/** Como o texto está: quebras de linha, quebra no final, espaços no fim, BOM. */
export function describeText(text) {
  const crlf = (text.match(/\r\n/g) ?? []).length;
  const lf = (text.match(/(?<!\r)\n/g) ?? []).length;
  return {
    chars: [...text].length,
    bytes: encoder.encode(text).length,
    lines: text ? text.split(/\r?\n/).length : 0,
    lineEnding: crlf && lf ? 'misturado' : crlf ? 'crlf' : lf ? 'lf' : 'nenhuma',
    finalNewline: /\n$/.test(text),
    trailingSpaces: /[ \t]+(\r?\n|$)/.test(text),
    bom: text.startsWith('﻿'),
    nonAscii: /[^\x00-\x7F]/.test(text),
  };
}

/**
 * Aplica as opções e devolve os bytes (UTF-8) que vão para o hash.
 * - lineEnding: 'manter' | 'lf' | 'crlf'
 * - finalNewline: 'manter' | 'adicionar' | 'remover'  (o `echo` do Linux adiciona uma)
 * - trim: tira espaços no começo e no fim do texto todo (útil para tokens copiados)
 */
export function textBytes(text, { lineEnding = 'manter', finalNewline = 'manter', trim = false } = {}) {
  let t = text;
  if (trim) t = t.trim();
  if (lineEnding === 'lf') t = t.replace(/\r\n/g, '\n');
  if (lineEnding === 'crlf') t = t.replace(/\r?\n/g, '\r\n');
  const nl = lineEnding === 'crlf' || (lineEnding === 'manter' && /\r\n/.test(t)) ? '\r\n' : '\n';
  if (finalNewline === 'remover') t = t.replace(/\r?\n+$/, '');
  if (finalNewline === 'adicionar' && !/\n$/.test(t)) t += nl;
  return encoder.encode(t);
}
