// Gera os arquivos de exemplo de public/exemplos e a lista SHA256SUMS deles.
// Para a conferência mostrar os três resultados possíveis, de propósito:
// - tabela-precos.csv foi alterada DEPOIS de a lista ser gerada (um preço mudou) → hash diferente;
// - instalador.zip está na lista, mas não na pasta → não encontrado.
// Tudo fictício: "Papelaria Exemplo" não existe.
import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public', 'exemplos');
const sha256 = (data) => createHash('sha256').update(data).digest('hex');

const manual = `Papelaria Exemplo — Manual do caixa
====================================

1. Abertura
   Confira o troco inicial (R$ 200,00) e registre no caderno.

2. Vendas
   Leia o código de barras; para itens sem código, use a tabela de preços.

3. Fechamento
   Imprima o relatório do dia e confira o dinheiro, o cartão e o Pix separadamente.
`;
const precos = (caderno) => `codigo;produto;preco
7891000100103;Caderno universitário 10 matérias;${caderno}
7891000200207;Caneta esferográfica azul;2,50
7891000300301;Lápis HB;1,20
7891000400405;Borracha branca;1,80
7891000500509;Cola branca 90 g;4,90
`;
const logo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="#2f5d50"/><path d="M18 46V18h16a10 10 0 0 1 0 20H26" fill="none" stroke="#fff" stroke-width="6" stroke-linecap="round"/></svg>
`;
// O instalador só existe na lista: o hash é de um conteúdo que não vai para a pasta.
const instaladorAusente = 'conteúdo do instalador que não foi baixado';

const files = { 'manual.txt': manual, 'tabela-precos.csv': precos('24,90'), 'img/logo.svg': logo };
await mkdir(path.join(dir, 'img'), { recursive: true });
for (const [name, content] of Object.entries(files)) await writeFile(path.join(dir, name), content);

const lista = [
  ['manual.txt', manual],
  ['tabela-precos.csv', precos('22,90')], // a versão de antes do reajuste
  ['img/logo.svg', logo],
  ['instalador.zip', instaladorAusente],
]
  .map(([name, content]) => `${sha256(content)}  ${name}`)
  .join('\n');
await writeFile(path.join(dir, 'SHA256SUMS'), `${lista}\n`);
await writeFile(
  path.join(dir, 'lista.json'),
  `${JSON.stringify({ files: Object.keys(files), list: 'SHA256SUMS', published: { file: 'manual.txt', hash: sha256(manual) } }, null, 2)}\n`,
);
console.log(`Exemplos gravados em ${path.relative(process.cwd(), dir)}`);
