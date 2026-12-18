# Monitor M365 — LAB Tecnologia e Inovação

Dashboard hospedado pela LAB para monitorar e administrar o Microsoft 365 (Business Basic) dos clientes.
**Cada cliente tem a sua própria instalação** (seu `.env`, banco e endereço), ligada a um app registrado no Entra do próprio cliente.

| Módulo | Situação | O que faz |
|---|---|---|
| 1. Uso do plano | **pronto** | Última atividade por usuário e serviço (E-mail, OneDrive, SharePoint, Teams) e licenças |
| 2. Auditoria de arquivos | **pronto** | Quem abriu, baixou, editou, enviou, excluiu, moveu, copiou ou criou arquivos e pastas no SharePoint (log de auditoria do Purview) |
| 3. Gestão de permissões | **pronto** | Membros dos grupos de setor, acesso por biblioteca e exceções em pastas e arquivos (compartilhamentos, links, permissões próprias), a partir do log de auditoria. O técnico da LAB também pode conceder e remover acesso a pastas (tela *Acesso a pastas*) e incluir ou remover membros dos grupos de setor, com a própria conta |
| 4. Saúde do ambiente | **pronto** | Armazenamento (caixas de e-mail, SharePoint, OneDrive), licenças sem uso ou em contas bloqueadas, convidados externos, senhas antigas e apps usados para acessar o e-mail, com alertas no painel e por e-mail (resumo semanal e críticos no mesmo dia) |
| 5. Segurança | **pronto** | Administradores e funções, padrões de segurança (MFA), regras de caixa que encaminham e-mail para fora, saúde dos serviços e comunicados da Microsoft, Secure Score, eventos do Exchange (regras, permissões em caixas, exclusões em massa) e logins com sucesso e falha pelo log do Purview, com alertas |

A **Visão geral** traz também o quadro *Situação do ambiente*: alertas abertos, SharePoint, caixas perto do limite, padrões de segurança, Secure Score, administradores globais, encaminhamento externo, falhas de login, serviços da Microsoft e movimentação de arquivos, cada um com link para a tela de detalhe.

Stack: Python 3.12, FastAPI, msgraph-sdk, azure-identity, msal, Jinja2 + HTMX, PostgreSQL (SQLAlchemy 2 + Alembic), APScheduler, Docker Compose; o HTTPS fica no Nginx Proxy Manager do servidor.

---

## 1. Como funciona o acesso

Quem abre o endereço do painel vê primeiro a **tela de entrada** (`/login`) e só vai para o login da Microsoft ao clicar em *Entrar com Microsoft*. A sessão termina por inatividade (`SESSION_IDLE_MINUTES`) ou ao atingir a duração máxima (`SESSION_MAX_AGE_SECONDS`), e a tela de entrada diz o motivo.

- **Uma instalação por cliente.** O app é de **locatário único**, registrado no ambiente (tenant) do próprio cliente. A LAB não precisa de ambiente Microsoft próprio.
- **Leitura do Graph**: token de aplicativo na autoridade do cliente, autenticado por **certificado** (nunca client secret).
- **Login no dashboard**: OpenID Connect (authorization code + PKCE, via msal) na autoridade do cliente. Só entram contas daquele ambiente (membros ou convidados), e o acesso depende da claim `groups`:
  - **Técnico da LAB**: membro do grupo `LAB_STAFF_GROUP_ID` (ex.: *LAB-Suporte*) → painel + **Configurações**.
  - **Gestor do cliente**: membro do grupo `MANAGER_GROUP_ID` (*Gestores-Dashboard*) → painel, só consulta.
  - Conta de outro ambiente ou fora dos dois grupos → **403**.
- **Alterações (módulo 3)**: só o técnico da LAB, com a **própria conta** (token delegado obtido num login extra da Microsoft, botão *Autorizar com minha conta*). O Microsoft 365 só deixa fazer o que aquela conta já pode fazer. O token fica só na memória do servidor (nunca no cookie), vale cerca de 1 hora e some no logout. Toda alteração pede confirmação e fica em `audit_log`.
- O cliente vem do `.env` (`TENANT_ID`); o registro dele no banco é sincronizado na subida. Nenhuma rota aceita `tenant_id` vindo do navegador. Se o `TENANT_ID` for trocado, os dados do ambiente anterior ficam no banco, mas deixam de ser coletados e exibidos.

---

## 2. Registro do app (uma vez por cliente, no Entra do cliente)

Faça com uma conta de administrador do cliente (Administrador global ou Administrador de aplicativos).
Portal Entra (entra.microsoft.com) › **Identidade › Aplicativos › Registros de aplicativo › Novo registro**

1. **Nome**: `LAB Monitor M365`.
2. **Tipos de conta**: *Contas somente neste diretório organizacional (locatário único)*.
3. **URI de redirecionamento** (plataforma **Web**): `https://<dominio-do-cliente>/auth/callback`.
4. Anote o **ID do aplicativo (cliente)** → `CLIENT_ID` e o **ID do diretório (locatário)** → `TENANT_ID`.

### 2.1 Permissões de API (mínimas)

**Permissões de API › Adicionar › Microsoft Graph**:

| Tipo | Permissão | Uso |
|---|---|---|
| Aplicativo | `Reports.Read.All` | Os 5 relatórios de uso (`/reports/get…UserDetail`) e os 4 da saúde do ambiente (`getMailboxUsageDetail`, `getSharePointSiteUsageDetail`, `getOneDriveUsageAccountDetail`, `getEmailAppUsageUserDetail`) |
| Aplicativo | `LicenseAssignment.Read.All` | `GET /subscribedSkus` (licenças compradas × atribuídas) |
| Aplicativo | `User.Read.All` (opcional) | `GET /users?$select=…`: **setor** de cada usuário e, na saúde do ambiente, conta bloqueada, licenças atribuídas, tipo (membro ou convidado), data de criação e da última troca de senha |
| Aplicativo | `AuditLogsQuery-SharePoint.Read.All` (módulos 2 e 3) | `POST /security/auditLog/queries` e leitura dos registros do SharePoint (arquivos, compartilhamento e permissões) |
| Aplicativo | `GroupMember.Read.All` (módulo 3) | `GET /groups` e `GET /groups/{id}/members`: lista de grupos e membros dos grupos de setor |
| Aplicativo | `RoleManagement.Read.Directory` (segurança) | `GET /roleManagement/directory/roleAssignments?$expand=principal` e `roleDefinitions`: administradores e funções |
| Aplicativo | `Policy.Read.All` (segurança) | `GET /policies/identitySecurityDefaultsEnforcementPolicy`: padrões de segurança ligados ou não |
| Aplicativo | `MailboxSettings.Read` (segurança) | `GET /users/{upn}/mailFolders/inbox/messageRules`: regras que encaminham ou redirecionam e-mail |
| Aplicativo | `ServiceHealth.Read.All` (segurança) | `GET /admin/serviceAnnouncement/healthOverviews` e `issues`: situação dos serviços e incidentes |
| Aplicativo | `ServiceMessage.Read.All` (segurança) | `GET /admin/serviceAnnouncement/messages`: comunicados e mudanças anunciadas |
| Aplicativo | `SecurityEvents.Read.All` (segurança) | `GET /security/secureScores` e `secureScoreControlProfiles`: nota e ações recomendadas |
| Aplicativo | `AuditLogsQuery-Exchange.Read.All` (segurança) | Pesquisa no log de auditoria dos eventos do Exchange (regras de caixa, permissões em caixas, exclusões) |
| Aplicativo | `AuditLogsQuery-Entra.Read.All` (segurança) | Pesquisa no log de auditoria dos logins (`UserLoggedIn`, `UserLoginFailed`) |
| Delegada | `openid`, `profile`, `offline_access` | Apenas o login OIDC (não dão acesso a dados) |
| Delegada | `Files.ReadWrite.All` (módulo 3, alterações) | Navegar pelas pastas (`GET …/children`), ver os acessos atuais (`GET /drives/{id}/items/{id}/permissions`), conceder (`POST …/invite`) e remover um acesso (`DELETE …/permissions/{id}`) |
| Delegada | `Sites.Read.All` (módulo 3, alterações) | Localizar o site e a biblioteca pelo endereço (`GET /sites/{host}:/{caminho}`, `GET /sites/{id}/drives`) |
| Delegada | `GroupMember.ReadWrite.All` (módulo 3, alterações) | Incluir e remover membros dos grupos de setor (`POST /groups/{id}/members/$ref`, `DELETE /groups/{id}/members/{id}/$ref`) |

Remova a delegada `User.Read` que o portal adiciona por padrão (não é usada). **Não adicione outras permissões além destas.** Depois clique em **Conceder consentimento de administrador para <cliente>** (exige Administrador global ou Administrador de função privilegiada).

> **Setor (`department`):** nenhum relatório traz o setor, e `GET /users` exige no mínimo **`User.Read.All`** (aplicativo); `User.ReadBasic.All` não inclui `department` (conferido na documentação oficial). A permissão é opcional: sem ela a coleta funciona e o setor fica vazio. O setor vem do campo *Departamento* do usuário no Entra/Admin Center.

> **Auditoria (`AuditLogsQuery-SharePoint.Read.All`):** é a permissão por serviço, mais restrita que `AuditLogsQuery.Read.All` (que lê o log de todos os serviços). Sem ela, a coleta de auditoria fica como *ignorada* e o técnico vê um aviso na tela Arquivos; o módulo 1 não é afetado.

> **Grupos de setor (`GroupMember.Read.All`):** lê grupos e seus membros, sem acesso a arquivos nem a outros dados dos usuários. Consta como permissão aceita nas páginas `GET /groups` e `GET /groups/{id}/members` da documentação. Sem ela, a tela Permissões continua mostrando os eventos do log, e o técnico vê o aviso de coleta parcial.

> **Segurança (8 permissões de leitura, todas opcionais):** cada parte da tela Segurança depende de uma permissão. Sem ela, a parte aparece como *sem permissão* e as demais seguem; o teste de conexão lista o que falta. **Registro de MFA por usuário ficou de fora:** o relatório `userRegistrationDetails` exige Entra ID P1/P2 (conferido na documentação oficial). **Logins** vêm do log de auditoria do Purview (Audit Standard), que não exige P1; não vêm dos logs de login do Entra. O país não consta no registro, só o IP.

> **Por que não `Sites.FullControl.All`:** varrer as permissões atuais de cada biblioteca e item pelo Graph exige essa permissão, que daria controle total de todos os sites do cliente. O módulo 3 monta o quadro a partir do log de auditoria, sem permissão de arquivo de aplicativo.

> **Permissões delegadas das alterações:** valem só para a conta de quem clica, e só quando ela age. O app nunca altera nada sozinho. Elas não substituem o direito da conta no Microsoft 365: para ver **todos** os acessos de um item e removê-los, a conta do técnico precisa ser **proprietária do site** (Controle Total); quem não é vê só os acessos que se aplicam a ela. Para alterar membros, precisa ser **proprietária do grupo** ou ter a função **Administrador de grupos** no Entra. O consentimento de administrador é necessário (`GroupMember.ReadWrite.All` exige). Não há redirect URI novo: o login extra usa o mesmo `/auth/callback`. Sem essas permissões, o painel funciona normalmente e só as alterações ficam indisponíveis.

### 2.2 Certificado (nunca client secret)

```bash
# Certificado autoassinado de 2 anos (RSA 2048). Gere um por cliente.
openssl req -x509 -newkey rsa:2048 -sha256 -days 730 -nodes \
  -keyout monitor-m365.key -out monitor-m365.crt -subj "/CN=LAB Monitor M365 - Nome do Cliente"
# Arquivo único (chave + certificado) que o app lê em desenvolvimento
cat monitor-m365.key monitor-m365.crt > monitor-m365.pem
```

- No registro do app: **Certificados e segredos › Certificados › Carregar certificado** → envie **somente** `monitor-m365.crt` (parte pública).
- **Desenvolvimento**: `CERT_SOURCE=file`, `CERT_PATH` apontando para o `.pem` **fora do repositório** (o `.gitignore` bloqueia `*.pem`, `*.pfx`, `*.key`). PFX também é aceito (`CERT_PASSWORD` se houver senha).
- **Produção sem Azure**: o mesmo arquivo `.pem` no servidor, em `./secrets` (montado só leitura no container), com permissão restrita (`chmod 600`). É o caminho para quem não tem assinatura Azure.
- **Produção com Azure (opcional)**: Azure Key Vault › **Certificados › Gerar/Importar** (ex.: nome `monitor-m365`). Configure `CERT_SOURCE=keyvault`, `KEYVAULT_URL`, `KEYVAULT_CERT_NAME`. O app lê a chave privada pelo *secret* homônimo do certificado, então a identidade do servidor precisa da função **Key Vault Secrets User** no cofre. A identidade é resolvida pelo `DefaultAzureCredential`: identidade gerenciada (VM no Azure/Azure Arc) ou, fora do Azure, variáveis `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` e `AZURE_CLIENT_CERTIFICATE_PATH` de uma identidade **separada**, usada só para ler o cofre.
- Renove antes de vencer: carregue o novo `.crt` no registro, troque o arquivo/cofre, reinicie o app e só então remova o antigo.

### 2.3 Claim de grupos (groups claim)

**Configuração de token › Adicionar declaração de grupos** → marque **Grupos de segurança**; em *ID*, tipo **ID do Grupo**.

- O ID token passa a trazer `groups` com os **Object IDs** dos grupos do usuário no ambiente do cliente.
- Limite de 200 grupos por token (JWT). Acima disso a Microsoft omite a lista (*overage*) e o dashboard recusa o login com uma mensagem explicativa.
- A opção "grupos atribuídos ao aplicativo" exige Entra ID P1 e **não** é usada aqui.

### 2.4 Grupos e contas dos técnicos da LAB

No ambiente do cliente, crie dois **grupos de segurança** e anote o Object ID de cada um:

| Grupo | Variável | Quem entra |
|---|---|---|
| `Gestores-Dashboard` | `MANAGER_GROUP_ID` | Gestores do cliente |
| `LAB-Suporte` | `LAB_STAFF_GROUP_ID` | Técnicos da LAB |

Os técnicos da LAB precisam de uma identidade **no ambiente do cliente**. Duas opções:

- **Conta do cliente** (ex.: `suporte.lab@cliente.onmicrosoft.com`). Entrar no dashboard não exige licença do Microsoft 365.
- **Convidado (B2B)** com o e-mail da LAB: Entra › Usuários › **Convidar usuário externo**. Quem não tem conta Microsoft entra com **senha de uso único enviada por e-mail**. Confira se o provedor *Senha de uso único por e-mail* está habilitado em Entra › Identidades externas › Todos os provedores de identidade.

Quem estiver nos dois grupos entra como técnico.

---

## 3. Variáveis do `.env`

Copie `.env.example` para `.env` (o `.env` nunca vai para o repositório).

| Variável | Obrigatória | Descrição |
|---|---|---|
| `TENANT_ID` | sim | Tenant ID do cliente |
| `TENANT_NAME` | sim | Nome exibido no painel (ex.: `Nome do Cliente`) |
| `CLIENT_ID` | sim | ID do app registrado no Entra do cliente |
| `MANAGER_GROUP_ID` | sim | Object ID do grupo Gestores-Dashboard |
| `LAB_STAFF_GROUP_ID` | sim | Object ID do grupo dos técnicos da LAB (no ambiente do cliente) |
| `APP_BASE_URL` | sim | URL pública deste cliente, ex.: `https://monitor-cliente.labapp.com.br` (gera o redirect URI) |
| `PROXY_NETWORK` | sim (compose) | Nome da rede Docker onde o Nginx Proxy Manager (NPM) está |
| `APP_ALIAS` | não | Nome do app nessa rede, usado em *Forward Hostname* do NPM (padrão `monitor-app`; use um nome por cliente) |
| `FORWARDED_ALLOW_IPS` | sim (compose) | IP ou faixa CIDR da rede do NPM. Só dela o app aceita `X-Forwarded-For` e `X-Forwarded-Proto` (IP real do visitante) |
| `DATABASE_URL` | sim | `postgresql+psycopg://usuario:senha@host:5432/banco`: o PostgreSQL já existente da LAB ou, com o perfil `db-local`, o container (`@db:5432/monitor`) |
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | só com `db-local` | Credenciais do container opcional do PostgreSQL |
| `SESSION_SECRET` | sim | ≥ 32 caracteres aleatórios; assina o cookie de sessão |
| `SESSION_MAX_AGE_SECONDS` | não | Duração máxima de uma sessão, mesmo com uso. Padrão 28800 (8 h) |
| `MICROSOFT_SIGNOUT` | não | Padrão `false`: *Sair* encerra a sessão do painel e volta à tela de entrada (a conta continua entrada na Microsoft, e o login sempre pede para escolher a conta). Com `true`, encerra também a sessão da Microsoft; nesse caso cadastre `{APP_BASE_URL}/login` em **Autenticação › URL de logout** do app no Entra |
| `SESSION_IDLE_MINUTES` | não | Minutos sem uso até encerrar a sessão (padrão 30; `0` desliga). O painel avisa 1 minuto antes, com o botão *Continuar conectado*. Rolar, clicar ou digitar contam como uso; a atualização automática de uma coleta em andamento, não |
| `COOKIE_SECURE` | não | `true` em produção (HTTPS) |
| `CERT_SOURCE` | sim | `file` ou `keyvault` |
| `CERT_PATH`, `CERT_PASSWORD` | se `file` | Caminho do PEM/PFX (no compose: `/run/secrets/monitor-m365.pem`) |
| `KEYVAULT_URL`, `KEYVAULT_CERT_NAME` | se `keyvault` | Cofre e nome do certificado |
| `SCHEDULER_ENABLED` | não | Liga a coleta diária (padrão `true`) |
| `COLLECTION_HOUR`, `COLLECTION_MINUTE`, `TIMEZONE` | não | Horário da coleta (padrão 03:00 America/Sao_Paulo) |
| `AUDIT_FIRST_WINDOW_DAYS` | não | Dias que a primeira coleta de auditoria busca, de 1 a 180 (padrão 180, tudo o que o log guarda) |
| `DEFAULT_INACTIVE_DAYS` | não | Limite inicial de inatividade (padrão 30); depois é ajustável em Configurações |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY` | não | Servidor da caixa da LAB que envia os alertas. `SMTP_SECURITY`: `starttls` (587, padrão), `ssl` (465) ou `none` (só servidor local: com usuário e senha, o app recusa `none` em host remoto). Sem `SMTP_HOST`, os alertas ficam só no painel |
| `SMTP_USERNAME`, `SMTP_PASSWORD_FILE` ou `SMTP_PASSWORD`, `SMTP_FROM` | se `SMTP_HOST` | Login e remetente. Prefira a senha em arquivo (ex.: `/run/secrets/smtp_password`); use um ou outro, não os dois |
| `ALERTS_DIGEST_WEEKDAY`, `ALERTS_DIGEST_HOUR` | não | Dia (`mon` … `sun`) e hora do resumo semanal (padrão segunda, 08:00, no `TIMEZONE`) |
| `ANTHROPIC_API_KEY` ou `ANTHROPIC_API_KEY_FILE` | não | Chave da API da Anthropic (do próprio cliente) que liga a IA nos alertas (seção 11). Use um ou outro; prefira o arquivo (ex.: `/run/secrets/anthropic_api_key`). Sem chave, o painel não mostra o botão |
| `AI_MODEL` | não | Modelo da IA (padrão `claude-opus-5-5`). Use um modelo Claude 5.x |
| `AI_DAILY_LIMIT` | não | Análises por dia, somando alertas e resumo semanal (padrão 30) |
| `AI_DIGEST_ENABLED` | não | Parecer da IA no resumo semanal (padrão `true`; só vale com a chave) |

---

## 4. Roteiro para colocar um cliente no ar

1. **No ambiente do cliente** (com conta de administrador):
   - Registre o app, as permissões, o consentimento, o certificado e a claim de grupos (seção 2).
   - Crie os grupos `Gestores-Dashboard` e `LAB-Suporte` e as contas ou convites dos técnicos (seção 2.4).
   - Admin Center › **Configurações › Configurações da organização › Serviços › Relatórios** → **desmarque** *Ocultar nomes de usuários, grupos e sites em todos os relatórios*. Sem isso os relatórios trazem hashes no lugar dos e-mails e o painel mostra um aviso.
2. **No servidor**: crie a instalação do cliente (seção 5.1) com o `.env` preenchido e o `.pem` em `secrets/`.
3. **No dashboard** (técnico da LAB): **Configurações** → confira os IDs, ajuste os dias para "inativo" e os sites monitorados (ex.: `https://empresa.sharepoint.com/sites/Central`) e clique em **Testar conexão**. O teste pede um token na autoridade do cliente, confere se `Reports.Read.All` e `LicenseAssignment.Read.All` foram consentidas, lê `/subscribedSkus` e informa se o setor (`User.Read.All`), a auditoria (`AuditLogsQuery-SharePoint.Read.All`) e os grupos de setor (`GroupMember.Read.All`) estão ativos. Em **Grupos de setor › Escolher grupos**, marque os grupos do Entra que representam os setores (a lista vem do Entra na hora). No primeiro teste OK, a data do consentimento é registrada.
4. Em **Visão geral**, **Arquivos**, **Permissões**, **Segurança** e **Saúde**, clique em **Coletar agora** para a primeira carga.
   Em **Configurações › Alertas por e-mail**, informe os e-mails da LAB e dos gestores e use **Enviar resumo agora** para conferir o SMTP.
   Para as alterações do módulo 3, dê à conta do técnico o papel de proprietário do site monitorado e dos grupos de setor (ou a função Administrador de grupos). Daí em diante as coletas rodam todo dia de madrugada, uma depois da outra (a da saúde por último, porque usa as licenças e a atividade recém-coletadas).
5. **Auditoria no Purview**: o log de auditoria (Audit Standard) vem ligado por padrão. Para conferir, em purview.microsoft.com › **Auditoria**, uma pesquisa deve funcionar sem a faixa *Iniciar a gravação da atividade*. Se a faixa aparecer, clique nela e aguarde algumas horas.

Toda alteração de configuração, teste de conexão, coleta manual e login fica em `audit_log`.

---

## 5. Como rodar

### 5.1 Produção (servidor da LAB, Docker Compose + Nginx Proxy Manager)

O app não publica porta no servidor. O NPM, que já está no servidor, recebe o subdomínio, emite o certificado e encaminha para o app pela rede Docker dele.

**Antes de começar**
- Docker e Docker Compose no servidor, e o NPM em execução.
- Um subdomínio por cliente (ex.: `monitor-cliente.labapp.com.br`) com registro DNS `A` para o IP do servidor. Se o DNS estiver na Cloudflare, deixe a nuvem **cinza** (só DNS) até o certificado ser emitido.
- Portas 80 e 443 do servidor liberadas para a internet (o NPM usa a 80 para o Let's Encrypt).
- No registro do app no Entra do cliente, o redirect URI `https://<subdomínio>/auth/callback` (seção 2).

**1. Código e arquivos do cliente**

```bash
git clone https://github.com/joaovictormc/monitor-m365.git monitor-m365-cliente && cd monitor-m365-cliente
cp .env.example .env
mkdir -p secrets && chmod 700 secrets
cp /caminho/seguro/monitor-m365.pem secrets/            # certificado do app (CERT_SOURCE=file)
# opcional, em arquivo na mesma pasta: secrets/smtp_password e secrets/anthropic_api_key
chmod 600 secrets/*
```

**2. Descobrir a rede do NPM** e a faixa dela:

```bash
docker ps --format '{{.Names}}' | grep -i -E 'npm|proxy'                     # nome do container do NPM
docker inspect <container-do-npm> --format '{{json .NetworkSettings.Networks}}'   # nome da rede
docker network inspect <rede-do-npm> --format '{{(index .IPAM.Config 0).Subnet}}' # ex.: 172.18.0.0/16
```

**3. Preencher o `.env`** (seção 3): IDs do Entra, `APP_BASE_URL=https://<subdomínio>` (sem barra final), `DATABASE_URL` (passo 3.1), `SESSION_SECRET` (`python3 -c "import secrets; print(secrets.token_urlsafe(48))"`), `PROXY_NETWORK`, `APP_ALIAS` e `FORWARDED_ALLOW_IPS` com os valores do passo 2, `SMTP_*` e a chave da IA, se for usar. Mantenha `COOKIE_SECURE=true`.

**3.1 Banco de dados** (escolha um)
- **PostgreSQL que a LAB já tem (recomendado)**: no servidor do banco, crie um banco e um usuário só deste cliente (`CREATE USER monitor_cliente WITH PASSWORD '...'; CREATE DATABASE monitor_cliente OWNER monitor_cliente;`) e use `DATABASE_URL=postgresql+psycopg://monitor_cliente:senha@<host>:5432/monitor_cliente`. O app faz as migrações sozinho, só precisa ser dono do banco.
  - Banco no próprio servidor, com a porta 5432 publicada: use `host.docker.internal` como host (o compose já libera) e permita a conexão no `pg_hba.conf` e no `listen_addresses`, vinda da rede Docker.
  - Banco em outro container: ligue o `app` à rede dele com um `docker-compose.override.yml` (`services: app: networks: [internal, proxy, banco]` e `networks: banco: {name: <rede-do-banco>, external: true}`) e use o nome do container como host.
  - Banco em outra máquina: use o IP ou nome dela e libere o IP do servidor no firewall e no `pg_hba.conf`. Prefira `?sslmode=require` no fim da URL.
- **PostgreSQL em container desta instalação**: no `.env`, `DATABASE_URL=postgresql+psycopg://monitor:senha@db:5432/monitor`, `POSTGRES_PASSWORD=<a mesma senha>` (e `POSTGRES_USER`, `POSTGRES_DB`) e suba com `--profile db-local` (passo 4).

**4. Subir**

```bash
docker compose up -d --build                         # banco já existente
docker compose --profile db-local up -d --build      # banco em container desta instalação
docker compose logs -f app        # "Aplicando migrações do banco..." e depois o uvicorn; Ctrl+C sai dos logs
docker compose ps                 # app "healthy" (e db, se usar o perfil db-local)
```

**5. Cadastrar o subdomínio no NPM** (*Hosts › Proxy Hosts › Add Proxy Host*)
- **Details**: *Domain Names* = o subdomínio; *Scheme* `http`; *Forward Hostname / IP* = o valor de `APP_ALIAS`; *Forward Port* `8000`; ligue *Block Common Exploits*. Deixe *Websockets Support* desligado.
- **SSL**: *Request a new SSL Certificate*, ligue *Force SSL*, *HTTP/2 Support* e *HSTS Enabled* (o app também envia o cabeçalho HSTS) e aceite os termos do Let's Encrypt.
- Não use *Custom Locations* nem *Access List*: o login é o do Entra.

**6. Conferir**
- `curl -sI https://<subdomínio>/healthz` responde `200` e traz `Strict-Transport-Security`.
- Abra `https://<subdomínio>`: o login da Microsoft deve abrir e voltar para o painel. Se o Entra reclamar do redirect URI, o endereço registrado não é exatamente `{APP_BASE_URL}/auth/callback`.
- Em **Configurações** › **Testar conexão**, depois **Coletar agora** (seção 4).
- IP real do visitante: em `docker compose logs app`, as linhas de acesso devem mostrar o IP de quem acessou, não o do NPM. Se mostrarem o do NPM, `FORWARDED_ALLOW_IPS` não cobre a rede dele.

**Operação**
- Atualizar: `git pull && docker compose up -d --build` (as migrações rodam na subida do `app`).
- Backup do banco: no PostgreSQL já existente, entra na rotina de backup dele (`pg_dump` do banco do cliente). Com o container `db-local`: `docker compose exec -T db pg_dump -U monitor monitor | gzip > backup-$(date +%F).sql.gz`. Guarde também a pasta `secrets/` (o `.pem` e as chaves) em local seguro, fora do servidor.
- Restaurar (container): `gunzip -c backup.sql.gz | docker compose exec -T db psql -U monitor monitor`.
- Logs: `docker compose logs --tail=200 app`. Com `db-local`, os dados ficam no volume `pgdata`: `docker compose down` mantém o volume, `down -v` apaga.
- Problemas comuns: *502 Bad Gateway* no NPM (o NPM não está na `PROXY_NETWORK`, ou `APP_ALIAS` e porta 8000 diferentes dos cadastrados); *"network ... declared as external, but could not be found"* (nome errado em `PROXY_NETWORK`); login volta para uma página de erro (redirect URI diferente do `APP_BASE_URL`).
- **Versões fixas**: a imagem instala as dependências de `requirements.lock` (versões testadas, para Linux x86_64, conferidas por hash) e depois o app com `--no-deps`. Ao mudar uma dependência no `pyproject.toml`, atualize a `.venv`, rode os testes e gere o lock de novo com o comando do cabeçalho do arquivo. O teste `tests/test_packaging.py` confere que o lock cobre todas as dependências e que todo template, fonte e logo entra no pacote.
- **Mais de um cliente no mesmo servidor**: cada cliente fica numa pasta própria (seu `.env`, `secrets/` e banco), com `APP_ALIAS` diferente, e um *Proxy Host* próprio no NPM. Como o NPM é compartilhado, não há conflito de portas.

### 5.2 Desenvolvimento e testes

```bash
python -m pip install uv
python -m uv venv --python 3.12 .venv
python -m uv pip install --python .venv -e ".[dev]"
.venv/Scripts/python -m pytest --cov          # Windows (Linux/macOS: .venv/bin/python)
```

Os testes não chamam ambientes reais: o Graph é simulado em nível HTTP (inclusive o 302 para o CSV e o 429 com `Retry-After`) e o login usa um OIDC falso. O banco dos testes é criado pela própria migração Alembic (SQLite em arquivo temporário).

### 5.3 Modo demonstração (revisão visual, sem Microsoft)

```bash
.venv/Scripts/python scripts/dev_demo.py          # http://127.0.0.1:8765/demo/entrar?perfil=tecnico
```

Sobe o painel com login e Microsoft 365 simulados e dados fictícios (28 usuários, eventos de arquivos e de
permissões), num SQLite temporário recriado a cada execução. Não lê o `.env` e não chama a Microsoft. Use
`perfil=gestor` para ver a visão do gestor do cliente. Só para desenvolvimento: o script não faz parte da imagem
Docker de produção e não deve ser exposto na rede.

### 5.4 Identidade visual

Segue a identidade da LAB (proposta de 29/10/2025): vermelho `#e8263d`, preto `#070707`, branco `#fefefe` e os
complementares `#fce9eb`, `#3f3f3f`, `#212121`, `#6b6b6b`, `#9b9b9b`; fonte Montserrat. Moldura preta com o logo,
conteúdo em fundo claro; ações principais em preto e vermelho só para marca, seção atual e foco. O corte inclinado
das letras do logo marca o item ativo do menu. A fonte e os logos (`app/static/fonts/`, `app/static/lab-*.svg`)
ficam no próprio app, porque a CSP só aceita recursos de `'self'`. As decisões e os tokens estão no topo de
`app/static/app.css`.

### 5.5 Exportação em Excel

Os botões **Exportar Excel** das telas Usuários, Arquivos e Permissões › Histórico geram uma planilha `.xlsx` com o visual do painel:

- topo com a marca da LAB, o título, o cliente, os filtros aplicados e quem gerou e quando;
- cabeçalho preto com linha vermelha, fixo ao rolar e com filtro automático;
- situações, ações e categorias coloridas como na tela; datas e o ano como valores do Excel, não texto;
- largura das colunas ajustada ao título; impressão em paisagem, cabendo na largura da página.

Todo texto vindo do Microsoft 365 é gravado como texto, nunca como fórmula, mesmo que comece com `=`, `+`, `-` ou `@`. A geração usa a biblioteca `openpyxl`.

---

## 6. Detalhes do módulo 1

- **Relatórios (v1.0, `period='D30'`)**: `getOffice365ActiveUserDetail`, `getEmailActivityUserDetail`, `getOneDriveActivityUserDetail`, `getSharePointActivityUserDetail`, `getTeamsUserActivityUserDetail`. A API responde `302` para um CSV pré-autenticado; o SDK segue o redirecionamento (e não envia o token ao host do download). Cada coleta é gravada com a **Report Refresh Date** — recoletar a mesma data atualiza, uma data nova cria histórico.
- **Setor**: com `User.Read.All`, cada coleta lê `GET /users` (`$select` com `department`, páginas de 999) e atualiza o setor dos usuários dos relatórios, casando pelo e-mail (UPN). Se os nomes estiverem ocultos nos relatórios, o casamento não acontece. Erro nessa leitura não derruba a coleta; a situação fica em `job_runs.details.departments`.
- **Licenças**: `GET /subscribedSkus` — compradas = `prepaidUnits.enabled`, atribuídas = `consumedUnits`. SKUs gratuitos com 10.000+ unidades (ex.: `FLOW_FREE`) aparecem na tabela, mas ficam fora do total.
- **Situação**: *Ativo* com atividade em algum dos 4 serviços nos últimos *N* dias (N em Configurações, padrão 30), contados a partir da data de referência do relatório. Sem atividade nesse prazo, a conta é **Só recebe** se recebeu e-mails no período (`Receive Count` > 0) e **Inativo** se nem isso.
- **Último login**: o login com sucesso mais recente da conta (log de auditoria do Purview, módulo Segurança) também conta como atividade e aparece na coluna *Último login*. Assim, quem entrou na conta no prazo não fica como Inativo mesmo que o relatório de uso da Microsoft ainda não mostre atividade. Logins com falha não contam, e quem não teve login e só recebe e-mails continua como **Só recebe**. Vale a janela do log de auditoria coletado.
- **Por que "Só recebe"**: pela documentação, a última atividade de e-mail é "a última vez que o usuário leu ou enviou e-mail"; receber não conta. Caixas compartilhadas, contas usadas só por encaminhamento ou acessadas por um app que a Microsoft não registra aparecem assim. A tela **Saúde › Como cada conta acessa o e-mail** mostra os apps registrados de cada conta. Um uso recente também pode não aparecer ainda por causa do atraso de 1 a 2 dias (às vezes mais) dos relatórios.
- **Robustez**: 429/503/504 com respeito a `Retry-After` (RetryHandler do SDK) + nova tentativa com backoff para falhas de rede/5xx; falhas ficam registradas em `job_runs`.
- **Atrasos e janelas**: os relatórios chegam com 1–2 dias de atraso (aviso no rodapé). Pela documentação, o relatório de **e-mail cobre 28 dias**, os demais 30.
- **Não usado**: `signInActivity` e logs de entrada do Entra (exigem Entra ID P1).

## 7. Detalhes do módulo 2

- **API (v1.0)**: `POST /security/auditLog/queries` com `recordTypeFilters = SharePointFileOperation` e `operationFilters` com as operações de `app/modules/audit/operations.py`: abrir (`FileAccessed`, `FileAccessedExtended`, `FilePreviewed`), baixar (`FileDownloaded`, `FileSyncDownloadedFull`), editar (`FileModified`, `FileModifiedExtended`), enviar (`FileUploaded`, `FileSyncUploadedFull`), excluir (arquivo e pasta: lixeira, exclusão, exclusão da lixeira e de versões), mover/renomear, copiar e criar pasta. Nomes conferidos na lista oficial de atividades auditadas; `FileVersionsAllDeleted` não está na página, mas aparece no log real. `FolderModified` fica de fora (gerado sozinho quando o conteúdo da pasta muda). A Microsoft processa a pesquisa em segundo plano: o app acompanha `GET /security/auditLog/queries/{id}` (espera de 20 s, crescendo até 2 min, por no máximo 45 min) e depois lê `GET …/{id}/records`, seguindo `@odata.nextLink`. 429 e falhas transitórias têm nova tentativa.
- **Janela**: a primeira coleta pede `AUDIT_FIRST_WINDOW_DAYS` (padrão 180, tudo o que o log guarda; inclui, por exemplo, uma migração de servidor de arquivos feita nos últimos meses, que aparece como `FileUploaded`); as seguintes começam 1 dia antes do fim da última pesquisa concluída **com os mesmos sites e ações** (sobreposição para não perder eventos atrasados). Cada pesquisa guarda os sites e as ações usados: mudar os sites em Configurações ou incluir uma ação no código faz a próxima coleta buscar o período inicial de novo, mesmo que a mudança aconteça com uma coleta em andamento. Registros repetidos não duplicam (`record_id` único por cliente). Pesquisa que falha ou estoura o tempo é repetida na coleta seguinte.
- **Sites**: só ficam os eventos dos **sites monitorados** em Configurações; sem site configurado, ficam todos. Qualquer endereço do site colado em Configurações (ex.: `…/sites/Nome/SitePages/Home.aspx`) é guardado como a raiz `…/sites/Nome`. O que ficou de fora é contado por site em `job_runs.details.outside_sites` e aparece como aviso para o técnico na tela Arquivos. Ao mudar a lista de sites, a próxima coleta busca de novo o período inicial (sem duplicar o que já foi gravado).
- **Páginas ignoradas**: visitas a páginas do SharePoint (`.aspx`, como a tela da biblioteca `Forms/AllItems.aspx` e as páginas do site) e o ícone do site (`SiteAssets/__siteIcon__…`) também chegam como `FileAccessed`, mas não são arquivos de trabalho: não são gravadas e só são contadas em `job_runs.details.ignored_pages`. O detalhe da coleta também traz quantos registros chegaram por ação (`operations`).
- **Pastas**: eventos de pasta usam o caminho da própria pasta. Do caminho completo (`ObjectId`) saem a **biblioteca** (o setor), identificada pelo endereço, que o SharePoint grava sem as letras acentuadas (ex.: `Societrio`). A tela mostra o nome atual da biblioteca (`Societário`), tirado dos eventos de permissão do módulo 3; sem esses eventos, fica o endereço, a **Empresa** e o **Ano**:
  - dentro de uma pasta de empresas (`EMPRESAS`, `Empresas INATIVAS`…): a pasta seguinte é a empresa e o primeiro ano (4 dígitos) depois dela é o ano. Ex.: `EMPRESAS/ACME/ALVARÁS/2027` → ACME, 2027;
  - sem pasta de empresas, `{Empresa}/{Ano}/…` na raiz da biblioteca (estrutura da migração do servidor de arquivos). Ex.: `V L MACIEL/2024/DPTO FISCAL` → V L MACIEL, 2024.
- **Usuário**: envios feitos por ferramenta de migração vêm no formato interno do SharePoint (`i:0#.f|membership|fulano@org`) e são gravados só como o e-mail. Esses envios também não trazem IP.
- **Recalcular eventos antigos**: depois de mudar essas regras, `python -m app.modules.audit.reparse` recalcula biblioteca, pasta, nome, Empresa, Ano e usuário de todos os eventos (e os campos dos eventos de permissão do módulo 3) a partir do caminho e do `auditData` guardados, sem chamar a Microsoft (no Docker: `docker compose exec app python -m app.modules.audit.reparse`).
- **Tela Arquivos**: filtros por período (padrão 7 dias), ação (abriu, baixou, editou, enviou, excluiu, moveu/renomeou, copiou, criou pasta), com o destino de mover, renomear e copiar, usuário, biblioteca, Empresa, Ano e parte do nome; totais por ação; exportação em Excel (até 50.000 linhas); histórico de cada arquivo.
- **Limites da Microsoft**: o log guarda **180 dias** (Audit Standard). `FileAccessed` e `FileModified` não se repetem para o mesmo usuário e arquivo por **5 minutos**; o uso contínuo aparece como `…Extended` ("uso contínuo" na tela). Pela documentação, os eventos costumam levar de 60 a 90 minutos para entrar no log (às vezes mais).
- **Tabelas**: `file_events` (um evento por linha, com o `auditData` original) e `audit_query_runs` (cada pesquisa pedida ao Graph, com janela e situação).

## 8. Detalhes do módulo 3

- **Grupos de setor**: escolhidos pelo técnico em Configurações a partir da lista viva do Entra (`GET /groups?$select=id,displayName,description,groupTypes,securityEnabled,mailEnabled,mail&$top=999`); só ids presentes nessa lista são aceitos, e a mudança fica em `audit_log`. A coleta lê os membros **diretos** de cada um (`GET /groups/{id}/members?$select=id,displayName,userPrincipalName,mail`, com paginação). O tipo de cada membro vem de `@odata.type` (pessoa, grupo, dispositivo); o app não usa a conversão de tipo na URL, que exigiria `ConsistencyLevel: eventual`. Cada coleta compara com a anterior: quem entrou ganha um período novo e quem saiu tem o período encerrado (`group_memberships`). A data é a da coleta que percebeu a mudança. Na primeira coleta de um grupo, os membros aparecem como "antes de <data>". Grupo apagado no Entra (404) fica marcado e o técnico vê um aviso. Desmarcar um grupo apaga o histórico de membros dele.
- **Eventos de permissão**: mesma pesquisa do módulo 2, com `recordTypeFilters = SharePointSharingOperation, SharePoint` e as operações de `app/modules/permissions/operations.py`: acesso concedido ou removido (`SharingSet`, `SharingRevoked`), links (`SharingLinkCreated`, `SecureLink…`, `CompanyLink…`, `AnonymousLink…`), convites e pedidos de acesso, herança (`SharingInheritanceBroken`, `SharingInheritanceReset`), grupos do SharePoint (`AddedToGroup`, `RemovedFromGroup`, `Group…`) e configurações do site (níveis de permissão, administradores, política de compartilhamento). Os eventos de **uso** de link (`…Used`) ficam de fora. Nomes conferidos na lista oficial de atividades auditadas; `SharingLinkCreated` não está nela, mas aparece no log real. A janela é própria do módulo 3 (não se mistura com a do módulo 2) e segue as mesmas regras: primeira carga de `AUDIT_FIRST_WINDOW_DAYS` e só os sites monitorados.
- **Bibliotecas**: cada biblioteca é identificada pelo **endereço** (primeiro trecho do caminho, ex.: `Contbil`), que não muda quando ela é renomeada. O nome exibido é o mais recente que aparece no `SourceRelativeUrl` dos eventos da própria biblioteca (ex.: `Contábil`). Na Barboza, a biblioteca de endereço `/Arquivo Digital` se chama "Departamento Pessoal", e a de `/Documentos Compartilhados` se chama "Documentos". Quando o nome difere do endereço (além dos acentos), a tela mostra os dois.
- **Links**: cada link cria no SharePoint um grupo interno `SharingLinks.<item>.<tipo>.<link>`, que recebe a permissão. Esse grupo não vira uma exceção separada (o link já é a exceção) e aparece na tela como o tipo do link (ex.: "Link para a organização (edição)").
- **Leitura dos registros**: do `auditData` saem o tipo do item (`ItemType`), o caminho (`SourceRelativeUrl`), quem recebeu ou perdeu o acesso (`TargetUserOrGroupName`/`Type`), a permissão (`<PermissionsGranted>` do `EventData`, com as entidades HTML convertidas, ou `Permission` nos links), o grupo do SharePoint (`<Group>`) e o id do link (`UniqueSharingId`).
- **Tela Permissões**:
  - *Grupos de setor*: membros, entradas e saídas dos últimos 90 dias e as bibliotecas em que o grupo recebeu acesso. O SharePoint mostra o grupo do Microsoft 365 "Projetos" como "Membros de Projetos"; o app reconhece essas formas.
  - *Acesso por biblioteca*: se a biblioteca tem permissões próprias e o último estado de cada acesso dado ou removido nela.
  - *Exceções em pastas e arquivos*: permissões próprias, acesso direto, links e convites. Cada uma fica "desfeita" quando o item volta a herdar, o acesso é removido, o link é apagado ou o convite é cancelado.
  - *Histórico*: todos os eventos com filtro por período (padrão 90 dias), categoria e busca por item, pessoa ou grupo; exportação em Excel; histórico de cada item.
- **Alterações (só técnico da LAB, com a própria conta)**:
  - *Autorização*: o botão **Autorizar com minha conta** abre um login extra da Microsoft pedindo as três permissões delegadas. A conta precisa ser a mesma que entrou no painel. O token fica só na memória do servidor, indexado por uma chave aleatória da sessão, e o refresh token não é guardado: ao expirar (cerca de 1 hora), o painel pede a autorização de novo. O app roda com **1 processo** (Dockerfile); com mais processos, o técnico teria de autorizar em cada um.
  - *Acesso a pastas* (Permissões › Acesso a pastas): escolhe o site monitorado e a biblioteca, navega pelas subpastas e, na pasta, mostra quem tem acesso **agora**. Na mesma tela: **Conceder** (grupo de setor ou pessoa da coleta de uso, *Leitura* ou *Edição*) e **Remover**, com confirmação. A concessão usa `POST /drives/{id}/items/{id}/invite` com `sendInvitation=false` (sem e-mail), `requireSignIn=true` e **`retainInheritedPermissions=true`**: com `false` (o padrão do SDK) a Microsoft apagaria todos os acessos existentes da pasta no primeiro compartilhamento. Para grupos, o destinatário é o e-mail do grupo (a documentação não confirma o id de grupo); sem e-mail, o id do Entra. Pessoas vão pelo id do Entra. Só pastas abaixo da raiz: acessos da biblioteca inteira continuam no SharePoint. O navegador manda o índice do site, o id da biblioteca (conferido na lista do próprio site) e o caminho (sem `.`/`..`); pessoa e grupo são ids internos do cliente da sessão.
  - *Remover acesso de pasta ou arquivo pelo histórico*: no histórico do item (o nome do item nas exceções é um link), **Ver acessos atuais e remover** lê os acessos **agora** do Microsoft 365 (localiza o site, a biblioteca pelo endereço e o item pelo caminho) e oferece **Remover** em cada um, com confirmação. O histórico do log mostra a remoção depois da próxima coleta (o log leva de 60 a 90 minutos).
  - *Limites da API*: o SharePoint não informa pela API se um acesso é herdado (`inheritedFrom` não vem nas bibliotecas). Acessos herdados, como os grupos de Proprietários, Membros e Visitantes do site, não podem ser removidos, e a Microsoft devolve erro, que a tela mostra. **Voltar a herdar** as permissões da biblioteca não existe no Graph e continua sendo feito no SharePoint. Bibliotecas e sites inteiros não são alterados pelo painel.
  - *Membros dos grupos de setor*: na tela do grupo, **Incluir pessoa** (lista dos usuários da coleta de uso que ainda não são membros) e **Remover** em cada membro. A tela muda na hora e a próxima coleta confirma com o Entra. Grupos de distribuição, de segurança com e-mail ou não encontrados no Entra não podem ser alterados pela API.
  - *Registro*: `permissions.grant_access`, `permissions.remove_access`, `permissions.group_member_add`, `permissions.group_member_remove` e `auth.delegated` em `audit_log`, com quem fez, o item ou grupo e o acesso ou membro afetado.
  - *Segurança*: o navegador manda só ids internos (evento, grupo, usuário, período de membro), sempre conferidos contra o cliente da sessão; formulários com CSRF; o gestor recebe 403 em todas as rotas de alteração.
- **Limites**: o quadro mostra o que **mudou** nos últimos 180 dias. Permissões configuradas antes disso, ou herdadas do site, não aparecem no quadro (a tela de acessos atuais de um item mostra o estado real). Uma varredura do estado atual de todos os itens exigiria `Sites.FullControl.All`, que não é pedida.
- **Tabelas**: `sector_groups`, `group_memberships` e `permission_events`. `audit_query_runs.kind` separa as pesquisas dos módulos 2 (`files`) e 3 (`permissions`).

## 9. Detalhes da saúde do ambiente e dos alertas

- **Linguagem dos alertas**: títulos e textos são escritos em português simples, para gestores sem formação técnica: dizem o que aconteceu, por que importa e o que fazer (muitas vezes "peça à LAB"). Avisos da Microsoft, que chegam em inglês, mostram o nome do serviço em português (`app/core/plain.py`), uma explicação curta e o texto original rotulado como "Texto original da Microsoft (em inglês)". A IA também responde em linguagem simples. Os alertas já abertos ganham o novo texto na próxima coleta.
- **Relatórios (v1.0, `Reports.Read.All`)**: `getMailboxUsageDetail(period='D7')` (uso e limites de cada caixa, em bytes), `getSharePointSiteUsageDetail(period='D7')`, `getOneDriveUsageAccountDetail(period='D7')` e `getEmailAppUsageUserDetail(period='D30')` (apps usados por conta). Uma foto por data de referência: recoletar a mesma data substitui a anterior.
- **Sites e OneDrives sem endereço**: na prática a Microsoft devolve a coluna "Site URL" vazia nesses dois relatórios (conferido no ambiente da Barboza); só "Site Id" vem preenchida. Cada site é guardado pelo Site Id, e o endereço é completado a partir do log de auditoria (módulos 2 e 3), que traz o par `Site`/`SiteUrl`. Sites sem eventos de auditoria aparecem pelo nome do grupo dono ("Proprietários de X" vira "X"); OneDrives, pelo dono.
- **Contas (`User.Read.All`, opcional)**: `GET /users` com `accountEnabled`, `assignedLicenses`, `userType`, `createdDateTime`, `lastPasswordChangeDateTime` e `externalUserState`. Nenhum desses campos exige Entra ID P1 (só `signInActivity` exige, e não é usado). Sem a permissão, a parte de contas fica vazia e o restante segue.
- **Cota do SharePoint**: 1 TB + 10 GB por licença comprada de um plano que inclui SharePoint (Business Basic, Standard, Premium, E1/E3/E5 e equivalentes). Complementos como Power BI ou Defender não contam. Se nenhum plano for reconhecido, o painel usa todas as licenças pagas e avisa que a cota é estimada. OneDrive e caixas de e-mail têm cotas próprias, lidas do relatório.
- **Alertas** (tabela `health_alerts`, um por problema, com chave estável):

| Gravidade | Quando |
|---|---|
| Crítico | Caixa de e-mail no limite de envio; SharePoint em 95% ou mais da cota |
| Atenção | Caixa em 90% ou acima do aviso da Microsoft; OneDrive em 90%; SharePoint em 80%; licença em conta bloqueada |
| Informativo | Licenças compradas sem uso; contas licenciadas inativas (sem atividade e sem e-mails recebidos); convidado externo criado nos últimos 7 dias |

  Um alerta que deixa de valer é resolvido; se voltar, é reaberto. Se piorar (ex.: de "perto do limite" para "cheia"), volta a ser novo para o aviso imediato.
- **E-mails**: pelo SMTP de uma caixa da LAB (`SMTP_*`), sem nenhuma permissão de envio no Microsoft 365 do cliente. Críticos novos saem no fim da coleta em que aparecem, uma vez por abertura; se o envio falhar, a próxima coleta tenta de novo. O resumo semanal lista todos os alertas abertos e leva em anexo a planilha de uso dos usuários (`usuarios-AAAAMMDD.xlsx`, a mesma da tela Usuários, sem filtros); sem coleta de uso, vai sem anexo. O aviso de crítico não leva anexo. Destinatários (até 20 da LAB e 20 do cliente) e o liga/desliga ficam em **Configurações**, só para técnicos. Cada envio fica em `job_runs` (`alerts_email`) e o manual também em `audit_log`.

## 10. Detalhes da segurança

- **Coleta diária**, depois das permissões e antes da saúde (os avisos críticos por e-mail incluem os de segurança). Cada parte é independente: falta de permissão ou erro numa parte não impede as outras; se todas falharem, a coleta fica com erro.
- **Administradores**: atribuições de função no escopo do diretório inteiro. Recomendado de 2 a 4 Administradores globais.
- **Encaminhamento**: lê as regras da caixa de entrada de cada caixa do relatório de uso. Destino fora dos domínios dos usuários do ambiente é marcado como *externo*. O encaminhamento configurado direto na caixa pelo administrador não aparece pelo Graph (só pelo Exchange Online PowerShell).
- **Serviços da Microsoft**: incidentes em aberto ou alterados nos últimos 30 dias (até 50) e comunicados dos últimos 30 dias ou com prazo de ação futuro.
- **Secure Score**: histórico de 90 dias (uma nota por dia) e as 10 ações com mais pontos a ganhar.
- **Eventos do Exchange e logins**: pesquisa no log de auditoria, como no módulo 2. A primeira carga cobre 30 dias; as seguintes continuam de onde pararam. Exclusões guardam só a quantidade de itens e a pasta, nunca o assunto dos e-mails. `MoveToDeletedItems` (mandar para a lixeira) não entra.
- **Alertas** (categoria *Segurança*, mesma tabela da saúde):

| Gravidade | Quando |
|---|---|
| Crítico | Padrões de segurança desligados; regra ativa encaminhando e-mail para fora |
| Atenção | 1 ou mais de 4 Administradores globais; permissão em caixa de outra pessoa nos últimos 7 dias; 200 ou mais itens excluídos por um usuário num dia; 10 ou mais falhas de login de uma conta num dia |
| Informativo | Incidente em aberto num serviço da Microsoft; comunicado com ação exigida nos próximos 30 dias |

## 11. IA nos alertas, exceções e licenças

A IA explica um alerta, diz por que ele importa e propõe os passos para resolver. **Só lê e sugere**: nada é
alterado no Microsoft 365 nem no painel. Quem executa é o técnico, pelas telas que já existem.

- **Onde:** botão **Analisar com IA** em cada alerta da tela Saúde (inclui os de Segurança e Contas), para
  técnicos e gestores. O resultado fica guardado e é reaproveitado até o alerta mudar; **Analisar de novo**
  força outra análise. O **resumo semanal** por e-mail ganha um bloco "Parecer da IA" com as prioridades da semana.
- **Exceções de permissão:** em **Permissões > Exceções em pastas e arquivos**, o botão **Analisar com IA** em cada
  exceção ativa diz se parece normal ou precisa de revisão, o risco e como decidir ou remover. Vão só o tipo da
  exceção, o tipo do item, a biblioteca (setor), quantos níveis de pasta, para quem, a permissão, a data e quem
  criou; **nomes de pastas e de arquivos não vão**, e se o acesso é de um grupo de setor isso é informado.
- **Licenças e contas sem atividade:** em **Uso do plano > Assinaturas**, o botão **Analisar licenças e contas sem
  atividade com IA** sugere, por conta, liberar a licença, verificar com o gestor ou manter, e diz quantas licenças
  poderiam sobrar. Vão só as contas sem atividade (as mais paradas primeiro, até 60), com situação, dias sem
  atividade, e-mails recebidos e setor, mais os totais de licenças. "Só recebe" nunca vira "liberar" direto, porque
  costuma ser caixa de setor. O painel não sabe quais contas têm licença atribuída, então a sugestão é sempre
  condicional e precisa de confirmação do gestor.
- **Chave:** a do próprio cliente (`ANTHROPIC_API_KEY` ou `ANTHROPIC_API_KEY_FILE`), criada no Console da Anthropic.
  Cada instalação usa a sua, então o gasto de cada cliente fica separado.
- **Dados enviados:** só o alerta (gravidade, área, título, detalhe e data). Antes do envio, **e-mails, links,
  nomes das pessoas do ambiente e o nome do cliente viram códigos** (`[conta-1]`, `[pessoa-2]`, `[link-3]`,
  `[cliente]`); o painel desfaz os códigos na resposta. Endereços IP, números e tipos de alerta seguem como estão.
  Não vão tokens, certificados, senhas, conteúdo de e-mails nem de arquivos. Convém avisar o cliente e prever o
  envio ao serviço da Anthropic no contrato (LGPD).
- **Instruções:** o texto do alerta é tratado como dado, nunca como ordem. A IA só propõe o que existe no
  Microsoft 365 Business Basic e no Entra gratuito (nada de Entra P1, Defender ou Acesso Condicional).
- **Custo e limites:** em geral uns centavos de dólar por análise. `AI_DAILY_LIMIT` (padrão 30 por dia) trava o gasto
  se alguém clicar sem parar; análise já guardada não conta de novo. Cada análise fica no `audit_log`
  (`ai.analyze_alert`, `ai.analyze_exception`, `ai.review_licenses`) com quem pediu, o modelo e os tokens, sem o conteúdo.
- **Falhas:** erro da IA aparece na tela com mensagem curta e não afeta o resto. No resumo semanal, se a IA falhar o
  e-mail sai normalmente, sem o parecer. Se o modelo recusar por política, a API tenta o modelo substituto no mesmo
  pedido; se ele também recusar, a tela avisa.
- **Sem permissão nova no Microsoft 365:** a IA usa só os alertas que o painel já coletou.

## 12. Estrutura

```
app/
  core/            config, db, models (tenants, job_runs, audit_log), auth, tenancy, graph_client, mailer (SMTP), units,
                   certificates, scheduler, jobs (base das coletas), exports (planilhas Excel), security (CSRF), audit,
                   templating, routes, delegated (token do técnico), delegated_graph (Graph em nome dele),
                   security_graph (leituras da tela Segurança), ai_advisor (IA nos alertas), pseudonym
  modules/
    usage/         collector, reports (parse CSV), models, service, routes, templates
    admin/         configurações do cliente e teste de conexão (service, routes, templates)
    audit/         módulo 2: search (pesquisa no log, usada também pelo módulo 3), collector, paths
                   (biblioteca/Empresa/Ano), models, service, routes, templates
    health/        saúde do ambiente: collector, reports (parse CSV), rules (alertas), notify (e-mails), models,
                   service, routes, templates
    advisor/       IA nos alertas: service (limite, cache, pseudonimização), routes, models, templates
    security/      segurança: collector, events (eventos do Exchange e logins), rules (alertas), models,
                   service, routes, templates
    permissions/   módulo 3: collector (membros e eventos), parsing (auditData), state (bibliotecas e exceções),
                   sector_groups (escolha em Configurações), models, service, routes, actions, folders e
                   manage (alterações do técnico), templates
  templates/ static/ (app.css, fonts/ Montserrat com licença OFL, lab-*.svg logos da LAB)
scripts/           dev_demo.py (modo demonstração local)
alembic/           migrações
tests/             testes com Graph e login simulados
docker/ Dockerfile docker-compose.yml (o Caddyfile é de instalações sem NPM e não é usado pelo compose)
```
