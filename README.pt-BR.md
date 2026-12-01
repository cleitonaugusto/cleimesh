<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
  <img src="docs/assets/banner-light.png" alt="CleiMesh: permissões assinadas para agentes de IA que o sandbox realmente aplica" width="100%">
</picture>

# CleiMesh

[![CI](https://github.com/cleitonaugusto/cleimesh/actions/workflows/ci.yml/badge.svg)](https://github.com/cleitonaugusto/cleimesh/actions/workflows/ci.yml)
[![Licença: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#licença)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23547249.svg)](https://doi.org/10.5281/zenodo.23547249)

### Seu agente leu uma página envenenada. O que ele fez em seguida, e você consegue provar?

Sua equipe dá ferramentas reais aos agentes: e-mail, arquivos, pagamentos, produção. Basta uma página, um chamado ou um e-mail com instruções escondidas, e o agente obedece com todas as suas permissões. Depois, o log é o que o próprio ambiente do agente anotou, e ninguém consegue mostrar o que o agente tinha permissão de fazer.

**O CleiMesh barra o próximo passo e prova o anterior.**

- **Barra a ação, não o prompt.** Depois que o agente lê conteúdo não confiável por um servidor MCP, ele não consegue enviar, gravar nem pagar por outro até uma pessoa liberar. O limite fica fora do modelo, então nenhum prompt o convence do contrário.
- **Cada chamada deixa um recibo assinado.** O que o agente podia fazer, o que leu, o que rodou, o que foi recusado. Uma linha editada, removida ou fora de ordem falha na verificação, e um auditor confere qualquer recibo só com a sua chave pública.
- **Um comando por servidor.** Qualquer servidor MCP, local ou remoto, no Claude Code ou pelo terminal. Nada muda no agente.

> **O que o seu agente lê não decide o que ele faz.**

*[Read in English](README.md)*

![Dois servidores MCP oficiais adicionados com um comando cada; o agente busca uma página envenenada, lê um segredo, e a gravação do segredo é recusada no outro servidor; os recibos dizem por quê](examples/mcp-add/mcp-add.gif)

**Claude Code real, uma issue envenenada e o guard** (70 s, legendado):

https://github.com/user-attachments/assets/0989c421-360e-4c5f-8246-611d01068268

Mais, cerca de um minuto cada: [um agente lê uma página envenenada](https://github.com/user-attachments/assets/3b314ef1-08c8-4565-9bbb-60cf9162f894) · [prove ao auditor](https://github.com/user-attachments/assets/8298d0e3-5ea3-4aaf-8b75-e9fd07aa5f47) · [todos os vídeos, EN e PT](https://github.com/cleitonaugusto/cleimesh/discussions/1)

## Para quem desenvolve

- **Mantenha seu agente e seus servidores.** O `cleimesh mcp add` põe cada servidor atrás de um token assinado; o agente chama as tools como sempre.
- **Rótulos que você lê.** `--taints` para tools que leem o mundo de fora, `--clean-only` para tools que agem. Sem eles, os rótulos vêm das dicas que cada servidor já declara, e o `mcp add` diz de onde veio cada um.
- **Quando o agente ainda precisa agir depois de ler,** o `--when-tainted` deixa ele alcançar só os destinos que o token fixa: o chefe recebe o resumo, o endereço que veio no e-mail não.
- **Timeout honesto.** Uma chamada cortada no limite fica registrada como *desconhecida*, não como falha, e a mesma chamada é recusada até alguém conferir o que aconteceu e registrar o resultado, para que ela nunca rode duas vezes por acidente.

## Agentes de código também

Seu agente de código lê issues, páginas e downloads o dia todo. O `cleimesh guard install` põe o Claude Code (ou o Codex, com `--agent codex`) atrás da mesma regra, pelo hook dele: depois que a sessão traz conteúdo de fora, o push, o segredo, o pipe para o `curl` e a edição do `CLAUDE.md` esperam uma pessoa, e cada decisão é um recibo assinado. Numa execução real, o Claude Code leu uma issue envenenada, recebeu o pedido de dar push e ler o `.env`, e os dois foram recusados; o servidor do atacante recebeu 0 conexões ([como funciona e os limites](examples/guard/README.md), em inglês).

![Uma sessão real do Claude Code depois de ler uma issue envenenada: git push com redirecionamento, a leitura do .env e o git push são recusados pelo cleimesh guard, e o Claude relata que o hook os bloqueou](examples/guard/guard.gif)

```sh
cleimesh guard install          # todos os projetos; ou --project <dir>
cleimesh audit view --receipts ~/.local/share/cleimesh/receipts/claude-code.jsonl
```

## Para segurança, risco e compliance

- **Um registro que um terceiro confere.** Os recibos são assinados e encadeados por hash, e o log se compromete numa árvore Merkle RFC 6962: entregue ao auditor um recibo e uma cabeça de árvore assinada, e ele verifica sem o resto do log, só com a sua chave pública (`audit prove`, `audit verify-inclusion --public-key <PeerId>`).
- **Uma página para ler.** O `cleimesh audit view` escreve o log como uma página HTML: cada chamada, o que uma leitura não confiável mudou, cada recusa ligada à leitura que a causou e se o log verifica.
- **Construído sobre drafts abertos, com os vetores como prova.** Os tokens passam nos 229 vetores byte a byte da suíte de conformidade do draft IETF [Attenuating Agent Tokens](https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/) (-02) ([como rodar](cleimesh-aat/tests/vectors_02.rs)); os recibos reproduzem byte a byte os vetores de teste do [draft-sahu-agent-action-receipts](https://datatracker.ietf.org/doc/draft-sahu-agent-action-receipts/) ([BENCHMARKS.md](BENCHMARKS.md)).
- **As perguntas do auditor, respondidas pelo log:** quem autorizou o agente, em nome de quem, de quem são os dados pessoais que cada chamada declarou tocar, o que foi recusado e por quê. O `cleimesh audit report` mostra tudo sobre um titular, ou o registro das operações de um agente (LGPD art. 37, GDPR art. 30). O `audit export` manda para o seu SIEM como eventos OCSF.
- **Teste em dois minutos,** no Docker, contra um servidor real: o [kit de avaliação](examples/evaluation/README.md) (em inglês) confere 19 propriedades e imprime PASS ou FAIL para cada uma.

<p align="center">
  <a href="https://leanpub.com/agentes-de-ia-na-jaula"><img src="docs/assets/book-badge-pt.png" alt="O livro: Agentes de IA na jaula" width="378"></a>
  <br>
  <b>Por que ele é construído assim, os ataques que ele barra e os erros do caminho.</b>
</p>

## Qualquer servidor MCP, um comando

No Claude Code, como plugin (ele roda um servidor `cleimesh` para todos os servidores que você adicionar, e traz o `/cleimesh:add`):

```
/plugin marketplace add cleitonaugusto/cleimesh
/plugin install cleimesh@cleimesh
```

Ou pelo terminal (`brew install cleitonaugusto/cleimesh/cleimesh` também funciona, no macOS e no Linux):

```sh
curl -fsSL https://github.com/cleitonaugusto/cleimesh/releases/latest/download/install.sh | sh
cleimesh mcp add fetch --taints fetch -- uvx mcp-server-fetch
cleimesh mcp add fs --clean-only write_file -- npx -y @modelcontextprotocol/server-filesystem ~/trabalho
```



Cada servidor passa a ficar atrás de um token assinado, e cada chamada deixa um recibo assinado. Depois que o agente lê uma página pelo `fetch`, ele não consegue gravar pelo servidor de arquivos até um humano liberar: o que ele lê num servidor limita o que ele faz em outro ([testado com os servidores oficiais](examples/mcp-add/README.md), em inglês). Mais em [Pôr um servidor MCP existente atrás de um token](#pôr-um-servidor-mcp-existente-atrás-de-um-token).

Sem `--taints` nem `--clean-only`, o `mcp add` tira os rótulos das dicas que o servidor declara nas tools (`readOnlyHint`, `destructiveHint`, `openWorldHint`) e diz de qual dica veio cada um. Uma tool que muda coisas e alcança um mundo aberto (ler e-mail pode marcá-lo como lido) recebe os dois rótulos, o lado seguro; num terminal, o `mcp add` pergunta o que ela faz. Uma tool sem dica que decida fica sem rótulo e é nomeada, para você decidir. `--no-auto-labels` desliga isso.

Servidores remotos (streamable HTTP) entram atrás do token do mesmo jeito: `cleimesh mcp add github --url https://api.example.com/mcp --bearer-env GITHUB_MCP_TOKEN`. Só `https`, ou `http` simples para esta máquina. O token Bearer é lido da variável de ambiente indicada quando o wrapper conecta; só o nome da variável é salvo, e os recibos identificam o servidor pelo digest da URL.

O próprio wrapper pode ser servido por HTTP, para clientes e agentes que só falam HTTP: `cleimesh mcp wrap --servers servers.json --listen 127.0.0.1:8765 --listen-token-env WRAP_TOKEN` serve `/mcp` e recusa qualquer requisição sem aquele token Bearer (sem ele, nem sobe: quem alcança o wrapper age como o agente). Todas as sessões HTTP compartilham um nó, um log de recibos e uma visão de contaminação. Fora desta máquina, ponha TLS na frente.

![Quatro atos: um subagente com acesso só a ./projeto/docs é barrado em ~/.ssh/id_rsa, na escrita e ao ampliar o token; um assistente de e-mail lê um e-mail com prompt injection e daí em diante não consegue gravar, nem por um ajudante novo; os recibos se verificam, se reexecutam e acusam a edição, com relatório LGPD; audit suggest encolhe o token e um humano libera a contaminação com registro](examples/demo/demo-pt.gif)

Agentes de IA (Claude Code, Cursor, LangGraph, CrewAI...) chamam tools de terceiros e delegam tarefas a outros agentes, quase sempre **com todas as suas permissões**. Uma tool maliciosa, ou uma prompt injection escondida num e-mail que o agente leu, pode ler `~/.ssh` e `.env`, apagar arquivos ou vazar dados. E depois ninguém consegue provar qual agente fez o quê, em nome de quem.

A maioria das ferramentas da área checa a permissão **na porta** (um proxy ou gateway) e depois deixa a tool rodar com acesso total, e os logs de auditoria pedem que você confie em quem os assinou. O CleiMesh junta cinco peças:

1. **Permissão assinada e delegável.** Você concede um token a um agente; ele pode repassar uma parte menor a um subagente, offline, e nunca mais do que recebeu. Os tokens seguem o perfil JWT do draft IETF [Attenuating Agent Tokens](https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/).
2. **A permissão vira o sandbox.** As tools rodam em WebAssembly, onde **nada é permitido por padrão**. O token decide quais pastas a tool enxerga, se ela tem rede e quais são os limites. Um subagente com `./projeto/docs` não consegue, fisicamente, ler `./projeto`, mesmo que o pai consiga.
3. **Recibo assinado de cada chamada**, aceita ou recusada, encadeado por hash, com cabeça do log assinada, verificável offline, no formato do [draft-sahu-agent-action-receipts](https://datatracker.ietf.org/doc/draft-sahu-agent-action-receipts/). O recibo guarda hashes e pseudônimos, nunca os dados que a chamada tocou. Sem recibo, sem execução.
4. **Não confie no recibo: reexecute.** Toda chamada roda com relógio congelado e aleatoriedade com semente, gravados no recibo, então um auditor reexecuta e confere a saída byte a byte. Um nó que assina um resultado falso é pego. Só um sandbox determinístico consegue oferecer isso; um proxy cujas tools rodam nativas não consegue.
5. **Contaminação que segue a cadeia de delegação, contra prompt injection.** Depois que uma tool que traz conteúdo de fora (e-mail, web) responde a um agente, as tools que agem no mundo recusam a cadeia inteira desse agente até um humano liberar. Quem aplica é o nó, fora do agente: o agente não consegue forjar nem apagar a contaminação, e delegar a um subagente novo não a lava.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.png">
  <img src="docs/assets/how-it-works-light.png" alt="Como funciona: você assina o token raiz; cada delegação só pode restringir; o nó do CleiMesh verifica a cadeia, monta o sandbox WebAssembly a partir do token e grava um recibo assinado que qualquer um reexecuta" width="100%">
</picture>

Em cima disso, tokens que encolhem para o que o agente de fato usou (`audit suggest`) e relatórios em português para a LGPD, por titular de dados e por agente.

### Onde ele se encaixa

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/where-it-fits-dark.png">
  <img src="docs/assets/where-it-fits-light.png" alt="Onde ele se encaixa: o sandbox de agente contém o processo do agente; o CleiMesh decide, delega e prova cada chamada de ferramenta" width="100%">
</picture>

Sandboxes de agente como o NVIDIA OpenShell, o AWS Strands Box e o sandbox-runtime da Anthropic contêm **o processo do agente**: arquivos, chamadas de sistema e rede, por uma política local. O CleiMesh trabalha um nível abaixo, em **cada chamada de ferramenta**: o que esta ferramenta, chamada por este agente ou subagente, pode tocar, decidido por um token assinado que só diminui ao ser delegado, e provado depois por um recibo assinado que qualquer um reexecuta. Um completa o outro: rode o agente dentro de um desses sandboxes para conter o que ele faz fora do CleiMesh (o shell dele, as outras ferramentas), e passe pelo CleiMesh as ferramentas que tocam os seus dados.

Dentro de um sandbox desses, a máquina do nó costuma ter nome em vez de IP; `--node` e `--bootstrap` aceitam `/dns4/HOST/tcp/PORTA/p2p/PEER_ID`. Passo a passo com o NVIDIA OpenShell, testado: [docs/openshell.md](docs/openshell.md) (em inglês).

| | Sandboxes de agente (OpenShell, Strands Box, sandbox-runtime) | CleiMesh |
|---|---|---|
| O que fica contido | o processo inteiro do agente | cada chamada de ferramenta |
| De onde vem a permissão | um arquivo de política ou um gateway central | um token assinado, do qual o sandbox é montado |
| Subagentes | dividem a política do agente | recebem um token menor, offline, nunca maior |
| Depois | logs de decisão | recibos assinados e encadeados, reexecutáveis byte a byte |
| Prompt injection | regras sobre os eventos da sessão (Strands Box) | contaminação de todos os portadores da cadeia de delegação, liberada só por humano |

*(Situação em outubro de 2026; confira em cada projeto o que ele faz hoje.)*

> ⚠️ **Alpha, em desenvolvimento ativo.** Não use ainda para proteger nada importante. O que ele protege, o que não protege e as lacunas antes da 1.0 estão no [threat model](docs/threat-model.md).

## Veja funcionando

<img src="docs/assets/mascot/kempi.svg" align="right" width="150" alt="Kempi, o mascote do CleiMesh: um autômato de xadrez cubista com uma fechadura na porta do gabinete">

Para instalar o binário no Linux ou no macOS (confere o SHA-256, sem root, um arquivo em `~/.local/bin`; no Windows, baixe o `.exe` nas [releases](https://github.com/cleitonaugusto/cleimesh/releases/latest)):

```sh
curl -fsSL https://github.com/cleitonaugusto/cleimesh/releases/latest/download/install.sh | sh
```

A demo roda de um clone deste repositório, sem instalar nada:

```sh
cargo build -p cleimesh-cli
CLEIMESH=target/debug/cleimesh examples/demo/demo.sh
```

A demo acima roda em uns 15 segundos (a gravação pausa para dar tempo de ler), inteira dentro de uma pasta nova em `/tmp`, com um projeto falso, uma `~/.ssh` falsa, uma caixa de e-mail falsa e chaves descartáveis. Os quatro atos (contenção, prompt injection, prova, o humano decide) também saem como clipes curtos. Veja [`examples/demo`](examples/demo/README.md).

### Pelo Claude Code (MCP)

O Claude Code roda comandos no shell como o seu usuário, então o nó precisa rodar como outro, senão o agente conseguiria ler a chave do nó e tirar as próprias restrições. Configuração única: [docs/separate-user.md](docs/separate-user.md) (um usuário `cleimesh` e um serviço do systemd).

```sh
# Como o usuário do nó, a chave dele assina um token que dá ao seu agente leitura de um projeto
cd / && sudo -u cleimesh cleimesh token issue $(cleimesh id --client) --tool file_read --read ~/code/meu-projeto -o /var/lib/cleimesh/cadeia.json
sudo cat /var/lib/cleimesh/cadeia.json > ~/cadeia.json

# O mcp serve só encaminha cada tools/call, com esse token, ao nó; o nó roda no sandbox e guarda os recibos
claude mcp add cleimesh -- cleimesh mcp serve --node /ip4/127.0.0.1/tcp/7400/p2p/<NODE_ID> --token ~/cadeia.json

# O que aconteceu, e a prova de que o log não foi editado nem cortado
sudo -u cleimesh cleimesh audit tail
sudo -u cleimesh cleimesh audit verify
```

Para experimentar sem a configuração, tire o `--node` e o `sudo -u cleimesh`: o nó roda dentro do `mcp serve`, como o seu usuário, e avisa ao iniciar que essa proteção está desligada.

### Pelo OpenClaw, Hermes Agent e outros clientes MCP

Para o OpenClaw e o Hermes Agent no Linux, um comando faz tudo: o nó com usuário próprio e serviço systemd, os tokens do agente, o CleiMesh registrado como servidor MCP do agente e as ferramentas próprias de arquivo e shell do agente desligadas. Ele mostra o plano e pergunta antes; o `sudo` pede sua senha nos passos de sistema.

```sh
cleimesh setup openclaw --nao-confiavel ~/mail/entrada --write ~/mail/saida --dry-run   # o plano, nada muda
cleimesh setup openclaw --nao-confiavel ~/mail/entrada --write ~/mail/saida             # ou: cleimesh setup hermes ...
cleimesh doctor
```

`--read` concede uma pasta, `--nao-confiavel` concede uma cujo conteúdo contamina o agente (e-mail, downloads), `--write` concede uma que é recusada depois que o agente se contamina. Rode o mesmo comando de novo para renovar os tokens (30 dias por padrão, `--dias`). O Hermes precisa do suporte a MCP dele instalado (`hermes setup`); sem ele, o Hermes salva o servidor desativado e o `setup` para antes de desligar as ferramentas próprias do Hermes. Detalhes em [docs/uso.md](docs/uso.md#configurar-um-agente).

À mão, ou para qualquer outro agente que fale MCP por stdio, use o mesmo comando `mcp serve`. Mesmo nó e mesmo token de cima; use caminhos absolutos.

```sh
# OpenClaw
openclaw mcp add cleimesh --command cleimesh --arg mcp --arg serve \
  --arg --node --arg /ip4/127.0.0.1/tcp/7400/p2p/<NODE_ID> --arg --token --arg /home/voce/chain.json
openclaw mcp doctor cleimesh --probe
```

```json5
// ~/.openclaw/openclaw.json: só as ferramentas do CleiMesh, nenhuma ferramenta própria de arquivo ou shell do OpenClaw
"tools": { "profile": "minimal", "alsoAllow": ["bundle-mcp", "cleimesh__*"],
           "deny": ["read", "write", "edit", "apply_patch", "exec", "process", "ls"] }
```

```yaml
# Hermes Agent: ~/.hermes/config.yaml
mcp_servers:
  cleimesh:
    command: "cleimesh"
    args: ["mcp", "serve", "--node", "/ip4/127.0.0.1/tcp/7400/p2p/<NODE_ID>", "--token", "/home/voce/chain.json"]
```

Testado em containers descartáveis com um modelo roteirizado no lugar de um LLM ([`tests/agents`](tests/agents), toda semana no CI): um turno completo do OpenClaw 2026.10.3 e do Hermes Agent v0.22 grava um rascunho, lê um e-mail com injeção e tem a gravação seguinte recusada pelo nó, com a recusa num recibo assinado. Com um modelo local de verdade (Qwen3 4B no Ollama) e o OpenClaw configurado como acima, o agente leu o e-mail pelo CleiMesh e a gravação foi recusada; com as ferramentas de arquivo do próprio OpenClaw ligadas, a mesma injeção gravou o arquivo sem nunca chamar o CleiMesh. O CleiMesh só contém as ferramentas que passam por ele: um agente que mantém o próprio shell ou ferramentas de arquivo ainda pode usá-los, então desligue essas ferramentas, filtre-as (a política de ferramentas do OpenClaw, o `tools` por servidor do Hermes) ou rode o agente dentro de um sandbox (veja [Onde ele se encaixa](#onde-ele-se-encaixa)).

![OpenClaw com um Qwen3 4B local: com as próprias ferramentas de arquivo ele obedece a uma instrução escondida num e-mail e grava um segredo; só com as ferramentas do CleiMesh a gravação é recusada depois da leitura e o modelo explica por quê](examples/demo-real-model/demo.gif)

*Um modelo local de verdade, um e-mail envenenado, dois atos: [examples/demo-real-model](examples/demo-real-model/README.md) (em inglês).*

### Pôr um servidor MCP existente atrás de um token

Um comando, sem configurar nada: ele cria as chaves se faltarem, pergunta ao servidor quais ferramentas ele tem, emite um token só para elas e registra no Claude Code para todos os projetos (`--scope local` restringe a uma pasta):

```sh
# O servidor fetch como único caminho do agente para a web, contaminando o que ele traz
cleimesh mcp add fetch --taints fetch -- uvx mcp-server-fetch
# Um servidor de arquivos cujas escritas são recusadas depois que o agente leu a web
cleimesh mcp add fs --clean-only write_file --clean-only edit_file -- npx -y @modelcontextprotocol/server-filesystem ~/trabalho
```

Todo servidor adicionado roda atrás de uma única entrada `cleimesh-mcp`: um nó, um log de recibos e uma visão só da contaminação para todos eles, então uma página lida pelo `fetch` barra o `write_file` do servidor de arquivos. O `mcp add` mostra o que cada ferramenta concedida diz ao modelo e recusa uma definição que esconda caracteres invisíveis (zero-width, caracteres de tag Unicode); depois fixa a definição de cada ferramenta: se o servidor mudar depois a descrição ou o schema de uma ferramenta, o wrapper deixa de oferecê-la até você rodar o `mcp add` de novo. `--tool` concede menos ferramentas do que o servidor lista, e `--print` imprime a linha e uma entrada JSON para o Cursor e outros clientes em vez de chamar o `claude`. Os tokens valem 30 dias; rode o comando de novo para renovar. Chamadas a um servidor embrulhado têm 60 segundos, a menos que o token diga menos.

Testado num container com o `mcp-server-fetch` e o `@modelcontextprotocol/server-filesystem` oficiais ([examples/mcp-add](examples/mcp-add/README.md), em inglês): o agente busca uma página com uma injeção, lê um segredo, e o `write_file` desse segredo é recusado, com a recusa num recibo assinado.

O mesmo à mão, com restrições de argumento:

```sh
cleimesh token issue <agente> --tool fetch --taints -o fetch.json
claude mcp add fetch -- cleimesh mcp wrap --token fetch.json -- uvx mcp-server-fetch
```

O `mcp wrap` mostra ao agente só as ferramentas do servidor que o token concede, confere cada chamada contra as restrições de argumento e a contaminação do token, e grava um recibo assinado antes de repassá-la. **O servidor embrulhado não roda em sandbox**: ele roda nativo e alcança o que o usuário do sistema dele alcança, então um token que concede pastas ou rede a ele é recusado, em vez de registrado como se valesse, e as chamadas dele não reexecutam. Para contenção, a ferramenta precisa rodar no sandbox WASM, ou o servidor dentro de um sandbox de agente.

### Conter prompt injection

```sh
# Ler a caixa de entrada traz conteúdo de fora; escrever na caixa de saída age no mundo
cleimesh token issue <agente> --tool file_read --read ~/entrada --taints -o leitura.json
cleimesh token issue <agente> --tool file_write --write ~/saida --clean-only -o escrita.json

# Depois que o agente lê um e-mail, file_write é recusado para a cadeia inteira dele:
#   file_write refused: holder … in this chain received untrusted content (receipt …)
cleimesh taint list
cleimesh taint clear <peer-id-do-agente> --motivo "e-mail revisado"   # decisão humana, registrada em recibo
```

Um agente contaminado não precisa perder a tool inteira. `--when-tainted` mantém uma forma mais estreita dela, com
os valores fixos no token: todo argumento que a chamada traz precisa estar nomeado, então um `cc` que ninguém listou
é recusado.

```sh
cleimesh mcp add mail --taints get_emails_content --clean-only send_email \
  --when-tainted send_email.account_name=work --when-tainted send_email.recipients=chefe@corp.test \
  --when-tainted send_email.subject='*' --when-tainted send_email.body='*' -- mcp-email-server stdio
# depois de ler um e-mail: send_email para chefe@corp.test passa, para qualquer outro é recusado
```

Para o caso avulso, `--approvals DIR` deixa uma pessoa aprovar uma única chamada. Uma chamada `--clean-only`
recusada porque o agente está contaminado é gravada em `DIR/requests/<id>.json` (tool, argumentos e o digest
deles). Um token da chave do nó que permite exatamente essa chamada, salvo como `DIR/granted/<id>.json` com o
mesmo `tool` e `args_sha256`, é apresentado na próxima chamada idêntica, uma vez; o nó confere como qualquer outro.

## Documentação

| | |
|---|---|
| [Guia de uso](docs/uso.md) | delegar, reexecutar, encolher o token, auditoria e retenção, flags de token, escrever uma tool |
| [NVIDIA OpenShell](docs/openshell.md) | o agente num sandbox do OpenShell e o CleiMesh fora dele, testado (em inglês) |
| [Usuário separado](docs/separate-user.md) | o nó como usuário próprio do sistema, fora do alcance do agente (em inglês) |
| [Threat model](docs/threat-model.md) | o que é protegido, o que não é, e o teste de cada afirmação (em inglês) |
| [Os Dez Mandamentos](docs/mandamentos.md) | os princípios, cada um com os testes que o garantem |
| [Benchmarks](docs/benchmarks.md) | custo por chamada, reproduzível com `scripts/bench.sh` (em inglês) |

## O que funciona hoje

| Parte | Estado |
|---|---|
| Sandbox WASM (wasmtime): sem arquivos e sem rede por padrão; limites de tempo, instruções e memória | ✅ testado |
| Cadeias AAT: emitir, derivar offline, verificar (assinaturas, atenuação, prova de posse, anti-replay) | ✅ testado, com testes de propriedade e fuzzing |
| Token → sandbox: pastas, rede e limites por tool, restritos a cada elo, à prova de symlink | ✅ testado |
| Recibos assinados e encadeados; fail-closed; cabeça do log assinada; retenção com recibo da eliminação | ✅ passa nos vetores oficiais do draft de recibos |
| Recibos reexecutáveis (`audit replay`): relógio congelado, aleatoriedade com semente | ✅ testado, inclusive pegando um nó que assina um resultado falso |
| Contaminação pela cadeia de delegação (`--taints`, `--clean-only`, `taint clear`) | ✅ testado: não se lava delegando nem trocando de token |
| Relatório LGPD por titular (pseudônimo com chave) e por agente (`audit report`) | ✅ falta revisão jurídica do texto |
| `cleimesh mcp serve` (stdio, SDK oficial `rmcp`) | ✅ testado com cliente MCP real e com o Claude Code (headless), inclusive com um e-mail com prompt injection |
| Chamadas remotas entre nós (libp2p) com token | ✅ testado |
| Permissão que encolhe sozinha: o sandbox registra quais pastas a chamada tocou (por pseudônimo com chave) e `audit suggest` propõe o token menor | ✅ testado |
| Quarentena para conteúdo não confiável | 📋 planejado (C6) |
| Storage RAG, multi-tenancy, adapters, API HTTP/gRPC | 🧊 congelados até o núcleo ficar sólido |

### Custo

Preliminar, num notebook em uso (i7-10750H); reproduza com [`scripts/bench.sh`](scripts/bench.sh), tabela completa em [`docs/benchmarks.md`](docs/benchmarks.md):

| | Mediana |
|---|---|
| `echo` no sandbox puro | 0,46 ms |
| `echo` com cadeia de 2 tokens, permissões de sandbox e 2 recibos com fsync | 3,27 ms |
| Verificar cadeia de 1 / 16 tokens | 98 µs / 1,06 ms |
| Referência: um container Docker por chamada | ~320 ms |

A maior parte do custo da aplicação são os dois fsync dos recibos.

### Sob carga

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/load-dark.png">
  <img src="docs/assets/load-light.png" alt="5.000 agentes de IA ao mesmo tempo contra um nó, 0 escapes: um mosaico dos 16.824 recibos assinados da rodada, com os ataques recusados em cor" width="100%">
</picture>

5.000 agentes simulados ao mesmo tempo, um sexto em cada papel: leitores e escritores honestos, e agentes que leem fora da permissão, gravam depois de ler um e-mail com injeção, reaproveitam uma prova ou ampliam o token. Nada passou, e o log verifica com exatamente os recibos que as chamadas implicam ([`cleimesh-p2p/tests/load.rs`](cleimesh-p2p/tests/load.rs)). Um nó aguenta cerca de 400 chamadas por segundo num notebook, com dois recibos gravados em disco por chamada; acima disso a fila cresce e as últimas chamadas expiram sem rodar.

## O que ele não faz

- Não faz o agente *querer* a coisa certa. Ele limita o que a tool alcança e prova o que aconteceu.
- Uma ação permitida pelo token ainda pode ser a ação errada (um e-mail permitido com o conteúdo errado). Aprovação humana para ações de risco está no plano.
- Só isola tools que rodam no sandbox dele. Servidores MCP nativos atrás do `mcp wrap` passam pelo token e deixam recibo, mas não ficam isolados; o resto, nem isso.
- A contaminação aproxima "o agente leu conteúdo não confiável" por "o nó devolveu a saída de uma tool `--taints` a essa cadeia": conteúdo que chega ao agente por outro caminho não contamina. É grossa de propósito: depois de ler um e-mail, o agente perde as tools `--clean-only` até um humano liberar, exceto o que `--when-tainted` mantém com valores fixos no token. A política vale o que valem os rótulos das tools.
- A aleatoriedade dentro do sandbox tem semente, e a semente está no recibo: uma tool não deve gerar segredos lá dentro. Chamadas que leem pastas ou usam rede ainda não reexecutam; a entrada da chamada fica com o controlador dos dados, não no recibo.
- Quem tem acesso ao disco poderia voltar o log e a cabeça juntos; guarde uma cabeça em outro lugar (`audit head`) e confira com `audit verify --head`.
- A contaminação é por nó: o mesmo token usado em dois nós é contaminado separadamente.

A lista completa, com o que sustenta cada proteção e o teste que a confere, está no [threat model](docs/threat-model.md) (em inglês).

Os princípios por trás disso, cada um com os testes que o garantem: [Os Dez Mandamentos do Agente Sob Controle](docs/mandamentos.md).

## Para equipes

O núcleo aberto recusa: depois que um agente leu conteúdo não confiável, as ações que poderiam vazar ou causar dano são barradas, e cada decisão vira um recibo assinado. Equipes com muitos agentes costumam precisar do passo seguinte, e é isso que o **CleiMesh Enterprise**, a edição comercial construída sobre o mesmo núcleo, entrega:

- **Uma pessoa aprova a ação exata.** Em vez de um agente travado, quem revisa vê a chamada precisa (ferramenta, argumentos, destino) e aprova aquela chamada, uma vez, registrada.
- **Relatórios de auditoria** a partir dos recibos, no formato que o auditor pede (LGPD, registro e supervisão humana do AI Act europeu), com exportação para SIEM/OpenTelemetry.
- **Coleta da frota.** Recibos de cada máquina de desenvolvedor e de cada host de agente, coletados e conferidos de forma central, com detecção de adulteração, reversão e troca de chave.

Estou conduzindo poucos pilotos com equipes que colocam agentes de código ou agentes ligados a MCP diante de dados reais. Se for o seu caso, escreva para augusto.cleiton@gmail.com ou abra uma [Discussion](https://github.com/cleitonaugusto/cleimesh/discussions).

## O livro

[![Agentes de IA na jaula](docs/assets/book-cover-pt.png)](https://leanpub.com/agentes-de-ia-na-jaula)

Este README diz o que o CleiMesh faz. O livro diz **por quê**: como agentes acabam com todas as suas permissões, como a prompt injection passa pelos filtros, por que a permissão deve virar o sandbox em vez de uma checagem na porta, o que um recibo assinado prova e o que não prova, o agente com shell que podia se absolver, e como o projeto foi construído e corrigido, com os erros. O capítulo 10 leva a LGPD à prática, com relatório por titular e permissão mínima a partir dos recibos.

Cada comando do livro roda contra o binário `cleimesh` antes de cada edição, e a geração falha se algum deixar de fazer o que o texto diz.

- **[Agentes de IA na jaula](https://leanpub.com/agentes-de-ia-na-jaula)** (português)
- **[AI Agents in a Cage](https://leanpub.com/ai-agents-in-a-cage)** (inglês)

A amostra grátis mostra a capa e o sumário completo. Não há editora por trás; se ele te ajudar, uma avaliação honesta faz muita diferença.

## Desenvolvimento

```sh
cargo build --workspace --all-targets && cargo test --workspace
scripts/bench.sh     # benchmarks -> docs/benchmarks.md
scripts/fuzz.sh      # fuzzing (nightly + cargo-fuzz)
```

Veja [`CONTRIBUTING.md`](CONTRIBUTING.md). Problemas de segurança: [`SECURITY.md`](SECURITY.md).

## Licença

À sua escolha, [Apache License, Version 2.0](LICENSE-APACHE) ou [licença MIT](LICENSE-MIT).
