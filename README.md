![Sinete — conferência de hash](.github/banner.png)

# Sinete — conferência de hash

[![Testes](https://github.com/CodeWhispering/sha256-hasher/actions/workflows/testes.yml/badge.svg)](https://github.com/CodeWhispering/sha256-hasher/actions/workflows/testes.yml)

Calcula e confere o hash (SHA-256, SHA-512, SHA-1, MD5…) de arquivos, pastas e textos. Serve para descobrir se o arquivo é **exatamente** o original: se a ISO baixou inteira, se o instalador não foi trocado, se a cópia do backup está igual.

Funciona **no navegador**, sem enviar os arquivos para lugar nenhum, e pela **linha de comando**.

![Sinete — manual.txt conferido contra o SHA-256 publicado](screenshots/desktop.png)

## O que faz

### Arquivos

- **Qualquer tamanho**: o arquivo é lido em pedaços de 4 MB, num **Web Worker**, e a página continua respondendo. Num teste no Chrome, 300 MB levaram 3,9 s (SHA-256) e o resultado bateu com o `sha256sum`.
- **Progresso, velocidade e cancelamento**. "Tentar de novo" retoma o arquivo cancelado.
- **Vários algoritmos de uma vez**, lendo o arquivo uma vez só. Marcar outro algoritmo depois **calcula só o que falta**.
- **Pastas inteiras**: escolhendo ou soltando a pasta, os caminhos ficam relativos a ela (`src/app.js`).
- **Hash esperado**: aceita
  - hexadecimal com espaços, dois-pontos ou maiúsculas (`AB:CD:…`, como o Windows mostra);
  - **SRI** (`sha384-…`, do atributo `integrity` do HTML);
  - a linha inteira da lista (`hash  arquivo.iso`).

  O algoritmo é deduzido pelo tamanho e marcado sozinho. O resultado aparece em verde ou vermelho, com **os caracteres diferentes destacados**. Assim dá para ver se é um erro ao copiar (1 caractere) ou um arquivo diferente (63 de 64).
- **Erros que explicam**: "O hash tem 63 caracteres; SHA-256 tem 64. Faltou um pedaço ao copiar?"
- **Saídas**:
  - `SHA256SUMS` no formato do `sha256sum`, para baixar ou copiar;
  - o valor **SRI** de cada arquivo, para `<script integrity="…">`;
  - o hash em hex minúsculo, MAIÚSCULO ou Base64.

### Texto

- O hash é calculado **enquanto você digita**, nos seis algoritmos, sobre os bytes em UTF-8.
- **Quebras de linha**: o mesmo texto dá hash diferente com quebras Windows (CRLF) e Linux (LF), ou com e sem quebra no final. Essa é a causa nº 1 de "o hash não bate". Quando o esperado não confere, o Sinete **testa essas variações e diz qual confere** ("o hash esperado confere com quebras CRLF").
- **HMAC** com chave, por exemplo para conferir a assinatura de um webhook. A chave fica só na página.

### Conferir lista

Lê os formatos em que os hashes costumam ser publicados:

| Formato | Exemplo |
|---|---|
| `sha256sum` / `md5sum` (GNU) | `ba7816bf…  arquivo.iso` ou `ba7816bf… *arquivo.iso` |
| BSD, `shasum --tag`, OpenSSL | `SHA256 (arquivo.iso) = ba7816bf…` |
| `certutil -hashfile` (Windows) | `SHA256 hash of arquivo.iso:` + o hash, inclusive o antigo com espaços entre os bytes |
| `Get-FileHash` (PowerShell) | em tabela ou em lista (`Format-List`) |
| Só o hash | `ubuntu.iso.sha256` com o hash dentro: o nome vem do arquivo da lista |

- Escolhendo a pasta, **a lista é encontrada sozinha** (`SHA256SUMS`, `*.sha256`, `checksums.txt`), inclusive em subpasta, e os caminhos ficam relativos a ela.
- **Só os arquivos que estão na lista são lidos**; os outros aparecem como "fora da lista".
- **Resultado por arquivo**: confere, hash diferente ou não encontrado.
- **Barras**: `docs\a.txt` (Windows) e `docs/a.txt` são o mesmo caminho.
- **Nomes parecidos**: maiúsculas diferentes ou o arquivo em outra pasta são aceitos, com aviso.
- **Nomes escapados** do coreutils (`\` no começo da linha) são lidos e gerados como ele faz.

## Sobre segurança

- **MD5 e SHA-1** têm colisões conhecidas. Servem para achar arquivo corrompido, mas **não** protegem contra adulteração proposital. O Sinete marca os dois como "fraco" e avisa na conferência.
- **Hash do mesmo lugar do arquivo não prova nada**: quem trocou o arquivo pode ter trocado o hash também. Pegue o hash de outra fonte, como o site oficial em HTTPS. O ideal é a lista assinada (`SHA256SUMS.gpg`). O Sinete **não confere assinaturas GPG**; para isso, use o `gpg --verify`.
- Os arquivos **não saem do computador**: o painel é uma página estática e o cálculo é feito no navegador.

## Painel

> **No Windows:** dois cliques em `iniciar.bat` instalam as dependências (só na primeira vez) e abrem o projeto.

```bash
npm install
npm run dev        # http://localhost:5173
npm run build      # site estático em dist/
```

"Abrir exemplo" usa arquivos de uma papelaria fictícia em `public/exemplos`, gerados por `npm run exemplos`. A lista `SHA256SUMS` foi feita para mostrar os três resultados: `tabela-precos.csv` foi alterada depois da lista (um preço mudou) e `instalador.zip` está na lista, mas não na pasta.

## Linha de comando

```bash
npm run sinete -- ubuntu.iso                                # SHA-256
npm run sinete -- ubuntu.iso --comparar "BA:78:16:BF:…"     # confere com o hash publicado
npm run sinete -- -c Downloads/SHA256SUMS                   # confere a lista inteira
npm run sinete -- dist -r -o SHA256SUMS                     # gera a lista de uma pasta
npm run sinete -- app.js --sri                              # integrity="sha384-…"
npm run sinete -- --texto "abc" -a todos
CHAVE=… npm run sinete -- --texto '{"id":1}' --hmac-env CHAVE
```

| Opção | Para |
|---|---|
| `-a <alg[,alg]>` | md5, sha1, sha224, sha256, sha384, sha512 ou `todos` |
| `-r` | Entra nas pastas |
| `--tag` | Formato BSD |
| `--comparar <hash>` | Hex, SRI ou linha da lista; o algoritmo é deduzido |
| `-c <lista>`, `--ignorar-faltando` | Confere uma lista (caminhos relativos à pasta da lista) |
| `--texto <texto>`, `-` | Hash de um texto ou da entrada padrão |
| `--hmac-env <VAR>` | HMAC com a chave de uma variável de ambiente (não fica no histórico do terminal) |
| `--sri`, `--json`, `-o <arquivo>` | Saídas |

Detalhes:

- **Códigos de saída**: 0 confere, 1 não confere ou arquivo faltando, 2 erro. Isso permite usar o comando em script.
- **Lista gerada**: é a do `sha256sum` (os testes conferem com `sha256sum -c` quando ele existe) e não inclui o próprio arquivo da lista.
- **Rapidez**: a linha de comando usa o `node:crypto` nativo.

## Tecnologias

- **JavaScript puro**, sem dependências de produção além das fontes.
- `shared/hash.js`: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 e HMAC **incrementais**, escritos a partir das especificações (RFC 1321, FIPS 180-4, RFC 2104).
  - O **Web Crypto** não lê arquivo em pedaços e não tem MD5, e é isso que permite arquivos maiores que a memória.
  - O SHA-512 usa pares de inteiros de 32 bits, porque BigInt seria muito mais lento.
- `shared/checksums.js`: leitura e geração de listas, hash esperado, conferência e SRI.
- `shared/stream.js`: leitura em pedaços com progresso e cancelamento.
- `shared/text.js`: quebras de linha e bytes do texto.
- **Painel**: Web Worker, **Vite** e as fontes Epilogue e Inconsolata (Fontsource).
- **Linha de comando**: **Node.js 20+** (`node:crypto` por stream).
- **Vitest** + **jsdom** nos testes.

## Estrutura

```
sha256-hasher/
├── bin/sinete.js            # Linha de comando
├── shared/                 # hash.js · checksums.js · stream.js · text.js
├── src/                    # Painel: main.js, engine.js (fila), hash-worker.js, style.css, dom.js
├── scripts/gerar-exemplos.mjs
├── public/exemplos/        # Arquivos e SHA256SUMS de exemplo (fictícios)
└── tests/
```

## Testes

```bash
npm test
```

51 testes:

- **Algoritmos**:
  - vetores oficiais (inclusive um milhão de "a" e a mensagem de 448 bits);
  - **comparação com o `node:crypto`** em todos os tamanhos em volta das fronteiras de bloco, alimentando em pedaços aleatórios;
  - HMAC com chave maior que o bloco (RFC 4231);
  - leitura em pedaços com progresso e cancelamento.
- **Listas**:
  - GNU com nome escapado, BSD, certutil novo e antigo, PowerShell em tabela e em lista, só o hash;
  - lista com algoritmo trocado;
  - conferência com barra do Windows, maiúsculas, arquivo em outra pasta, nome repetido, alterado e faltando;
  - a lista gerada lida de volta.
- **Hash esperado**: hex com dois-pontos, SRI, linha da lista e os erros.
- **Linha de comando**:
  - calcular, `-r` com `-o`, BSD, JSON, SRI, texto, entrada padrão e HMAC;
  - `--comparar` e `--conferir` com os códigos de saída e a saída do certutil;
  - **compatível com o `sha256sum -c`**;
  - processo separado.
- **Painel** (jsdom):
  - exemplo conferindo;
  - algoritmo marcado pelo hash colado;
  - caracteres diferentes destacados;
  - pasta com caminhos relativos e `SHA256SUMS` baixado;
  - hex/HEX/Base64 e SRI;
  - texto com a sugestão de CRLF e de quebra no final;
  - HMAC;
  - lista achada na pasta (e em subpasta), PowerShell colado, lista inválida.

Também verificado no Chrome (desktop e mobile), inclusive um arquivo de 300 MB cancelado no meio e calculado de novo.

## Licença

MIT
