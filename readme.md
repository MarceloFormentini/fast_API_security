# API de autenticação com FastAPI

[![Testes e cobertura](https://github.com/MarceloFormentini/fast_API_security/actions/workflows/tests.yml/badge.svg)](https://github.com/MarceloFormentini/fast_API_security/actions/workflows/tests.yml)
![Meta de cobertura: 95%](https://img.shields.io/badge/cobertura-m%C3%ADnima%2095%25-blue)

API de exemplo com cadastro opcional de usuários, login por formulário OAuth2, tokens JWT Bearer e rotas protegidas para gerenciamento de times. Os limites de requisições são aplicados em Redis de forma atômica e compartilhada entre workers.

## Organização

```text
app/
├── api/
│   ├── dependencies.py   # Dependências compartilhadas entre os domínios
│   └── v1/                # Composição dos endpoints da API
├── core/                  # Configuração, JWT, hashing, MFA e rate limit
├── domains/
│   ├── authentication/    # Login, sessões, senha, MFA e contratos HTTP
│   ├── authorization/     # Papéis, permissões e regras RBAC
│   ├── security_audit/    # Eventos de auditoria
│   ├── teams/             # Regras e contratos de equipes
│   └── users/             # Identidade e modelo de usuário
├── infrastructure/
│   ├── database/          # Engine, Base e sessões SQLAlchemy
│   └── repositories/     # Persistência concreta compartilhada
├── utils/                 # Adaptadores pequenos sem domínio específico
└── main.py
alembic/                  # Migrações versionadas do banco
tests/
├── domains/              # Testes organizados pelos mesmos contextos do app
├── infrastructure/       # Banco de dados e migrações
└── core/                 # Configuração e segurança compartilhadas
```

## Requisitos e configuração

Use Python 3.10 ou superior. Crie um ambiente virtual e instale as dependências:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

Para usar a configuração compatível com instalações atuais, gere uma chave secreta aleatória e configure-a em `.env`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Cole o resultado no campo `SECRET_KEY`. A aplicação recusa chaves com menos de 32 bytes. Não versione `.env` nem compartilhe chaves.

Gere também um pepper independente para senhas. Ele deve ser guardado fora do
banco de dados e distribuído separadamente dos hashes:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Cole o resultado no campo `PASSWORD_PEPPER`. A aplicação exige pelo menos 32
bytes e impede a inicialização em produção sem ele.

Para configurar um chaveiro e permitir rotação sem invalidar imediatamente tokens emitidos pela chave anterior, use `JWT_KEYS` como um objeto JSON de `kid` para segredo. Cada segredo deve ter pelo menos 32 bytes:

```text
JWT_KEYS={"2026-01":"<segredo-anterior>","2026-06":"<segredo-novo>"}
JWT_ACTIVE_KEY_ID=2026-06
```

Gere cada segredo independentemente com `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Distribua o chaveiro contendo as chaves antiga e nova a todos os validadores antes de mudar `JWT_ACTIVE_KEY_ID`. Novos tokens serão assinados com a chave ativa e incluirão seu identificador `kid`; tokens com `kid` anterior continuarão válidos enquanto essa chave permanecer em `JWT_KEYS`.

`SECRET_KEY` é opcional quando `JWT_KEYS` está configurado. Se definido, serve para validar tokens emitidos antes da adoção de `kid`. `JWT_ACCEPT_LEGACY_TOKENS` controla essa compatibilidade e é `true` por padrão. Depois que os tokens sem `kid` expirarem, defina-o como `false` e remova o segredo legado.

Configurações disponíveis:

| Variável | Padrão | Finalidade |
|---|---|---|
| `SECRET_KEY` | Obrigatória se `JWT_KEYS` não estiver configurado | Chave HS256 legada/compatível; usada também para tokens antigos sem `kid` |
| `PASSWORD_PEPPER` | Obrigatório em produção | Segredo independente usado pelo HMAC-SHA-256 antes do Argon2id; não deve ser armazenado no banco |
| `JWT_KEYS` | Vazio | Mapa JSON de `kid` para chaves HS256, usado para assinatura e validação durante rotação |
| `JWT_ACTIVE_KEY_ID` | `primary` | `kid` da chave usada para assinar novos tokens |
| `MFA_ENCRYPTION_KEY` | `SECRET_KEY` ou chave JWT ativa | Chave estável para criptografar segredos TOTP; configure uma chave própria para não vincular MFA à rotação JWT |
| `JWT_ACCEPT_LEGACY_TOKENS` | `true` | Aceita temporariamente tokens assinados com `SECRET_KEY` e sem `kid` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | Validade do token de acesso, máximo de 24 horas |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `30` | Validade absoluta da sessão e do refresh token, máximo de 30 dias |
| `SQLALCHEMY_DATABASE_URL` | PostgreSQL local (`localhost:5432`) | Banco de dados PostgreSQL; aceita também `DATABASE_URL` |
| `JWT_ISSUER` | `fast-api-security` | Emissor validado nos tokens |
| `JWT_AUDIENCE` | `fast-api-security-api` | Serviço destinatário dos tokens de acesso, exigido durante a validação |
| `ENVIRONMENT` | `development` | Em `production`, desabilita a documentação |
| `ALLOW_PUBLIC_REGISTRATION` | `false` | Habilita ou não o cadastro público |
| `ADMIN_USERNAME` | Não definido | Username previamente provisionado que receberá o papel `admin` após autenticação válida |
| `TRUSTED_PROXY_IPS` | Lista vazia | IPs ou redes CIDR autorizadas a fornecer `X-Forwarded-For` |
| `REGISTRATION_RATE_LIMIT` | `5` | Número máximo de cadastros por IP na janela |
| `REGISTRATION_RATE_WINDOW_SECONDS` | `3600` | Janela do limite de cadastros |
| `LOGIN_RATE_LIMIT` | `10` | Número máximo de tentativas por IP ou usuário na janela |
| `LOGIN_RATE_WINDOW_SECONDS` | `300` | Janela dos limites por IP e usuário |
| `PASSWORD_SPRAY_RATE_LIMIT` | `30` | Número máximo de tentativas de login por IP na proteção contra password spraying |
| `PASSWORD_SPRAY_WINDOW_SECONDS` | `900` | Janela da proteção contra password spraying |
| `REFRESH_RATE_LIMIT` | `30` | Número máximo de tentativas de refresh por IP na janela |
| `REFRESH_RATE_WINDOW_SECONDS` | `300` | Janela do limite de refresh por IP |
| `RATE_LIMITER_REDIS_URL` | `redis://localhost:6379/0` | Redis compartilhado usado para aplicar limites de requisição entre workers; suporta `redis://` e `rediss://` |
| `RATE_LIMITER_KEY_PREFIX` | `fast-api-security` | Prefixo de namespace para as chaves de limite no Redis |
| `RATE_LIMITER_MAX_KEYS` | `10000` | Máximo de chaves ativas por limitador; ao atingir o teto, novas chaves recebem HTTP 503 sem limpar limites ativos |
| `PASSWORD_RESET_RATE_LIMIT` | `5` | Número máximo de solicitações de recuperação por IP |
| `PASSWORD_RESET_RATE_WINDOW_SECONDS` | `3600` | Janela do limite de recuperação de senha |
| `PASSWORD_RESET_TOKEN_EXPIRE_MINUTES` | `30` | Validade dos tokens de recuperação, máximo de 24 horas |
| `EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS` | `24` | Validade do link de verificação, máximo de 7 dias |
| `EMAIL_VERIFICATION_RATE_LIMIT` | `5` | Solicitações de reenvio de verificação por IP |
| `EMAIL_VERIFICATION_RATE_WINDOW_SECONDS` | `3600` | Janela do limite de reenvio de verificação |
| `SMTP_HOST` | Não definido | Servidor SMTP; obrigatório para cadastro e envio de e-mail |
| `SMTP_PORT` | `587` | Porta SMTP |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | Não definidos | Credenciais SMTP opcionais; devem ser configuradas em conjunto |
| `SMTP_FROM_EMAIL` | Não definido | Endereço remetente obrigatório para entrega |
| `SMTP_USE_SSL` | `false` | Usa TLS implícito (por exemplo, porta 465); desativa `SMTP_STARTTLS` |
| `SMTP_STARTTLS` | `true` | Habilita STARTTLS na conexão SMTP |
| `SMTP_TIMEOUT_SECONDS` | `10` | Timeout da conexão SMTP |
| `EMAIL_VERIFICATION_URL` | `http://localhost:8000/email/verify` | URL base do endpoint de confirmação incluída no e-mail |

O cadastro público está desligado por padrão. Habilite-o apenas se esse for o fluxo esperado; em produção, prefira criação de contas por convite ou por uma operação administrativa autenticada.
Quando `ADMIN_USERNAME` estiver configurado, esse username é reservado no cadastro público. Ele só recebe o papel `admin` após uma autenticação válida.

### Alteração e recuperação de senha

Usuários autenticados podem alterar a senha em `POST /password/change` enviando `current_password` e `new_password`. O endpoint revoga todas as sessões do usuário após a alteração.

A recuperação usa `POST /forgot-password` com `username` e, em seguida, `POST /reset-password` com `token` e `new_password`. O token é enviado somente ao e-mail verificado da conta; a API nunca o inclui na resposta. Tokens são armazenados somente com hash, expiram e são invalidados após uso ou nova solicitação.

O cadastro exige um e-mail sintaticamente válido, com domínio que aceite e-mail, e rejeita domínios conhecidos de e-mail descartável. Um link de uso único enviado por SMTP confirma a posse do endereço; contas novas não verificadas não podem entrar. Configure `SMTP_HOST` e `SMTP_FROM_EMAIL` (e, quando necessário, credenciais SMTP) antes de habilitar o cadastro. Solicitações de reenvio usam `POST /email/verification/request`; a confirmação é `GET /email/verify?token=...`. Contas criadas antes desta migração mantêm o login existente, mas só poderão recuperar a senha por e-mail após receberem e verificarem um endereço.

### Limitação de taxa em produção

Os limites são mantidos em Redis com janelas deslizantes e operações atômicas, compartilhadas entre workers e instâncias. Configure `RATE_LIMITER_REDIS_URL` para o Redis comum a todos os processos; indisponibilidade do serviço retorna HTTP 503 para que as rotas protegidas não operem sem limite.

## Banco de dados

O projeto usa exclusivamente PostgreSQL; URLs SQLite são recusadas na configuração. As tabelas não são criadas durante a importação da aplicação. Para iniciar os bancos locais e configurar a aplicação:

```powershell
docker compose up -d redis postgres postgres-test
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
alembic upgrade head
```

A migração inicial adota tabelas preexistentes quando presentes, preservando dados; as migrações seguintes adicionam o estado ativo à conta, sessões, refresh tokens, autenticação multifator e trilha de auditoria. As credenciais de exemplo do Compose são somente para desenvolvimento local; configure credenciais próprias em outros ambientes.
Configure `ADMIN_USERNAME` para uma conta existente e confiável antes de seu primeiro login; não aponte essa variável para uma conta cujo nome possa ser registrado por terceiros. A migração RBAC cria o catálogo de permissões e os papéis `admin` e `user`, concede todas as permissões ao admin e atribui `teams.read` aos usuários existentes.

### Trilha de auditoria

Aplique `alembic upgrade head` para criar `security_audit_logs`. A tabela registra eventos de autenticação, sessões, alteração/recuperação de senha, MFA, cadastro de usuários, criação de times e mudanças de papéis/permissões. Cada registro inclui data/hora UTC, resultado, usuário quando conhecido, IP, User-Agent e um identificador de correlação (`X-Correlation-ID`). Identificadores de correlação recebidos só são aceitos se forem UUIDs válidos; caso contrário, um novo UUID é gerado e devolvido na resposta.

O campo `application_id` fica disponível para futura integração com aplicações cadastradas. Os metadados adicionais são selecionados explicitamente por evento. Senhas, tokens, códigos MFA, segredos TOTP e códigos de recuperação não são gravados. O modelo e `record_audit_event` podem ser reutilizados por novos serviços; passe somente metadados curados e não secretos em `details`.

## Executar e testar

O rate limiter precisa de Redis compartilhado entre as instâncias. Configure
`RATE_LIMITER_REDIS_URL` com uma URL `redis://` ou `rediss://`; se Redis não
estiver disponível, os endpoints protegidos pelo limite respondem HTTP 503
(fail closed). Para desenvolvimento, `docker compose up -d redis` inicia o
serviço local.

```powershell
uvicorn app.main:app --reload
python -m pytest --cov=app --cov-report=term-missing:skip-covered --cov-fail-under=95
```

Em desenvolvimento, a documentação fica em `/docs` e `/redoc`. Toda a suíte usa PostgreSQL e cria um schema temporário exclusivo por teste no banco dedicado cujo nome termina em `_test`. Configure a URL de teste e execute todos os testes:

```powershell
$env:POSTGRES_TEST_DATABASE_URL = "postgresql+psycopg://fast_api_security_test:fast_api_security_test@localhost:5433/fast_api_security_test"
python -m pytest --cov=app --cov-report=term-missing:skip-covered --cov-fail-under=95
```

Os fixtures recusam URLs que não sejam PostgreSQL ou cujo banco não termine em `_test`; eles criam e removem somente schemas aleatórios `test_*`, nunca tabelas no schema compartilhado nem o banco. Para parar os serviços sem remover os volumes, use `docker compose down`.

As listas paginadas (`/permissions`, `/permissions/roles`, `/teams` e `/sessions`) aceitam `limit` (padrão `100`, máximo `500`) e `offset` (padrão `0`), mantendo o formato de resposta como lista.

Para gerar também o relatório HTML:

```powershell
python -m pytest --cov=app --cov-report=term-missing --cov-report=html --cov-report=xml --cov-fail-under=95
```

Abra `htmlcov/index.html` para navegar pela cobertura linha a linha.

## CI e indicadores de cobertura

Além da matriz de testes, o workflow executa Ruff para verificações estáticas,
Bandit para análise de segurança do código Python e pip-audit para vulnerabilidades
conhecidas nas dependências.

O GitHub Actions em `.github/workflows/tests.yml` executa a suíte em Python 3.10, 3.11, 3.12 e 3.13 a cada `push` (commits enviados ao GitHub), em pull requests e por execução manual. O pipeline falha se a cobertura total (linhas e branches) de `app/` ficar abaixo de **95%**. As opções de testes e cobertura estão em `pyproject.toml`.

Cada execução publica no resumo do workflow os percentuais de linhas e branches cobertos. O relatório HTML e o `coverage.xml` ficam disponíveis como artefato para download por 14 dias. O badge no topo indica o estado mais recente do pipeline; a porcentagem exata aparece no resumo e no relatório de cada execução.

## Endpoints

### Criar usuário

`POST /register` (somente quando `ALLOW_PUBLIC_REGISTRATION=true`):

```json
{
  "username": "joao",
  "email": "joao@example.com",
  "password": "uma-senha-longa-e-unica"
}
```

O nome de usuário é normalizado para minúsculas e aceita de 3 a 50 caracteres ASCII alfanuméricos, ponto, hífen e sublinhado. O e-mail deve ter domínio que receba mensagens e não pode pertencer à lista de domínios descartáveis; a conta só pode entrar após confirmar o link enviado ao endereço. A senha exige ao menos 12 caracteres e aceita até 128 caracteres; hashes novos usam Argon2id. As respostas nunca incluem o hash da senha.

Se o e-mail de confirmação precisar ser reenviado, use `POST /email/verification/request` com `{"email":"joao@example.com"}`. O link recebido chama `GET /email/verify?token=...`.

### Login

`POST /login` com dados `application/x-www-form-urlencoded` (`username` e `password`). Quando MFA está ativado, inclua também `mfa_code` com o código TOTP de seis dígitos ou um código de recuperação ainda não utilizado. A resposta contém um JWT de acesso (15 minutos por padrão) e um refresh token aleatório opaco. O JWT inclui `sub`, `sid`, `iss`, `aud`, `iat` e `exp`, além de `kid` no cabeçalho; o `aud` é definido por `JWT_AUDIENCE` e validado em todas as requisições. O refresh token não é um JWT.

### Autenticação multifator (TOTP)

Use um aplicativo autenticador compatível com TOTP, como Google Authenticator ou Microsoft Authenticator. Todas as rotas abaixo exigem `Authorization: Bearer <access_token>`.

1. `GET /mfa` consulta se MFA está ativado.
2. `POST /mfa/setup` com `{"password":"senha-atual"}` inicia a configuração e retorna o segredo e a URI `otpauth://` para cadastrar no aplicativo. O segredo é criptografado no banco; a resposta contém o segredo em texto, então trate-a como credencial e não a registre em logs.
3. `POST /mfa/enable` com `{"code":"123456"}` confirma o primeiro TOTP e ativa MFA. A resposta contém dez códigos de recuperação; salve-os em local seguro, pois só são exibidos uma vez.
4. No login, envie o campo `mfa_code` além do usuário e senha. Um código TOTP só pode ser aceito uma vez; códigos de recuperação também são de uso único.
5. `POST /mfa/disable` com `{"password":"senha-atual","code":"123456"}` desativa MFA. O campo `code` pode ser um TOTP atual ou um código de recuperação não utilizado.

`MFA_ENCRYPTION_KEY` deve permanecer estável enquanto houver segredos MFA armazenados. Se não for configurada, a aplicação deriva a chave de `SECRET_KEY` ou da chave JWT ativa; rotacionar essa chave exige que os usuários configurem MFA novamente.

### Renovação e sessões

- `POST /refresh` recebe `{"refresh_token": "..."}`. Cada token só pode ser usado uma vez; a resposta inclui um novo par de tokens. Reutilizar um refresh token consumido revoga a sessão inteira. O servidor guarda somente o hash SHA-256 de cada token.
- `GET /sessions` lista as sessões ativas da conta, identifica a sessão atual e informa IP, User-Agent, criação, último uso e expiração.
- `POST /logout` revoga a sessão associada ao access token atual.
- `DELETE /sessions/{session_id}` revoga uma sessão específica da própria conta.
- `POST /logout-all` revoga todas as sessões da conta.

A validade da sessão é absoluta: renovações rotacionam o token, mas não estendem o prazo inicial de até 30 dias. Depois disso, é necessário autenticar novamente. Aplique a migração (`alembic upgrade head`) antes de usar esses endpoints.

### Rotas de times

`POST /teams` e `GET /teams` exigem:

```text
Authorization: Bearer <access_token>
```

As requisições autenticadas consultam o usuário e a sessão no banco; contas inativas ou sessões revogadas/expiradas deixam de aceitar access tokens existentes.

O perfil padrão recebe somente `teams.read`; por isso pode listar, mas não criar times. Todas as rotas validam autorização no backend. O administrador provisionado por `ADMIN_USERNAME` recebe o papel `admin`, com todas as permissões iniciais. As permissões são independentes dos papéis, ambos persistidos no banco:

- `GET /permissions` lista o catálogo e `GET /permissions/roles` lista papéis e suas permissões.
- `PUT /permissions/roles/{role_name}/permissions` substitui as permissões de um papel.
- `PUT /permissions/users/{user_id}/roles` substitui os papéis de uma conta.

Esses endpoints exigem `permissions.manage`. Essa permissão não pode ser removida do papel `admin`, não pode ser atribuída a outros papéis, e o último administrador ativo não pode ser despromovido.

## Controles de segurança e limites conhecidos

- Senhas novas usam Argon2id com 3 iterações, 64 MiB de memória e paralelismo 4. A política atual aceita senhas de 12 a 128 caracteres, sem o limite de 72 bytes do bcrypt.
- Hashes bcrypt existentes continuam verificáveis e são substituídos por Argon2id após o primeiro login bem-sucedido. Hashes Argon2id são verificados e podem ser atualizados automaticamente se os parâmetros configurados mudarem.
- JWTs de acesso aceitam somente HS256, exigem emissor, audiência e claims temporais, duram 15 minutos por padrão e estão vinculados a uma sessão revogável. O cabeçalho `kid` escolhe a chave do chaveiro; chaves desconhecidas são rejeitadas.
- O login aplica limites independentes por IP e usuário, além de um limite agregado por IP contra password spraying. Os contadores são configuráveis, sincronizados via Redis e limitados em quantidade por limitador.
- `TRUSTED_PROXY_IPS` aceita IPs ou redes CIDR separados por vírgula. Na cadeia `X-Forwarded-For`, o último endereço não confiável só é usado quando o IP direto da conexão está nessa lista.
- Refresh tokens aleatórios são armazenados somente como hashes, rotacionados em cada uso e invalidados por sessão, por usuário ou após detecção de reutilização. Cada refresh token consumido é mantido para detectar replay durante a vida da sessão.
- Segredos TOTP são criptografados com Fernet; códigos de recuperação são armazenados somente como hashes e consumidos atomicamente. Contadores TOTP impedem a reutilização do mesmo código dentro da janela de validade.
- Login e cadastro usam limites atômicos no Redis compartilhado entre workers e instâncias; sem Redis, as rotas protegidas falham com HTTP 503.
- A aplicação não confia automaticamente em `X-Forwarded-For`. Configure o proxy e a extração de IP de forma explícita antes de depender de limites por endereço.
- JWT é enviado como Bearer no cabeçalho, não como cookie. Portanto, o servidor não implementa CSRF para cookies nem fingerprint por IP/User-Agent. Se o cliente usar cookies, será necessário projetar proteção CSRF e atributos `Secure`, `HttpOnly` e `SameSite`.
- CSP e demais headers são aplicados às respostas; eles não substituem autorização ou codificação contextual no frontend. HSTS e redirecionamento HTTPS devem ser configurados no proxy/servidor TLS.
- Em produção, use uma chave gerenciada por secret store, banco adequado, HTTPS, migrações controladas e monitoramento. Não exponha endpoints administrativos sem autorização específica.
