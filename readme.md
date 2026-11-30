# API de autenticação com FastAPI

[![Testes e cobertura](https://github.com/MarceloFormentini/fast_API_security/actions/workflows/tests.yml/badge.svg)](https://github.com/MarceloFormentini/fast_API_security/actions/workflows/tests.yml)
![Meta de cobertura: 95%](https://img.shields.io/badge/cobertura-m%C3%ADnima%2095%25-blue)

API de exemplo com cadastro opcional de usuários, login por formulário OAuth2, tokens JWT Bearer e rotas protegidas para gerenciamento de times. O projeto é uma base de aprendizado; a limitação de requisições local não deve ser usada como controle distribuído em produção.

## Organização

```text
app/
├── api/
│   ├── dependencies.py
│   ├── router.py
│   └── routes/
├── core/                 # Configuração, JWT, hashing e rate limit
├── db/                   # Engine e sessões SQLAlchemy
├── models/               # Modelos ORM
├── repositories/         # Consultas e persistência
├── schemas/              # Validação e formatos de entrada/saída
├── services/             # Regras de autenticação e negócio
└── main.py
alembic/                  # Migrações versionadas do banco
tests/
├── api/routes/           # Testes de endpoints e dependências HTTP
├── core/                 # Configuração, segurança e rate limiting
├── db/                   # Sessões e migrações
├── repositories/         # Persistência
├── schemas/              # Validação de entrada e saída
└── services/             # Regras de negócio
```

## Requisitos e configuração

Use Python 3.10 ou superior. Crie um ambiente virtual e instale as dependências:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

Gere uma chave secreta aleatória e configure-a em `.env`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Cole o resultado no campo `SECRET_KEY`. A aplicação recusa chaves ausentes ou com menos de 32 bytes. Não versione `.env` nem compartilhe a chave.

Configurações disponíveis:

| Variável | Padrão | Finalidade |
|---|---|---|
| `SECRET_KEY` | Obrigatória | Assinatura dos JWTs |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | Validade do token, máximo de 24 horas |
| `SQLALCHEMY_DATABASE_URL` | `sqlite:///./test.db` | Banco de dados |
| `JWT_ISSUER` | `fast-api-security` | Emissor validado nos tokens |
| `ENVIRONMENT` | `development` | Em `production`, desabilita a documentação |
| `ALLOW_PUBLIC_REGISTRATION` | `false` | Habilita ou não o cadastro público |

O cadastro público está desligado por padrão. Habilite-o apenas se esse for o fluxo esperado; em produção, prefira criação de contas por convite ou por uma operação administrativa autenticada.

## Banco de dados

As tabelas não são criadas durante a importação da aplicação. Aplique as migrações:

```powershell
alembic upgrade head
```

A migração inicial adota tabelas preexistentes quando presentes, preservando dados; a migração seguinte adiciona o estado ativo à conta. Para novos campos ou tabelas, crie e revise uma migração Alembic antes de aplicá-la.

## Executar e testar

```powershell
uvicorn app.main:app --reload
python -m pytest --cov=app --cov-report=term-missing:skip-covered --cov-fail-under=95
```

Em desenvolvimento, a documentação fica em `/docs` e `/redoc`. Os testes usam um banco SQLite isolado em memória. Para gerar também o relatório HTML:

```powershell
python -m pytest --cov=app --cov-report=term-missing --cov-report=html --cov-report=xml --cov-fail-under=95
```

Abra `htmlcov/index.html` para navegar pela cobertura linha a linha.

## CI e indicadores de cobertura

O GitHub Actions em `.github/workflows/tests.yml` executa a suíte em Python 3.10, 3.11, 3.12 e 3.13 a cada `push` (commits enviados ao GitHub), em pull requests e por execução manual. O pipeline falha se a cobertura total (linhas e branches) de `app/` ficar abaixo de **95%**. As opções de testes e cobertura estão em `pyproject.toml`.

Cada execução publica no resumo do workflow os percentuais de linhas e branches cobertos. O relatório HTML e o `coverage.xml` ficam disponíveis como artefato para download por 14 dias. O badge no topo indica o estado mais recente do pipeline; a porcentagem exata aparece no resumo e no relatório de cada execução.

## Endpoints

### Criar usuário

`POST /register` (somente quando `ALLOW_PUBLIC_REGISTRATION=true`):

```json
{
  "username": "joao",
  "password": "uma-senha-longa-e-unica"
}
```

O nome de usuário é normalizado para minúsculas e aceita de 3 a 50 caracteres ASCII alfanuméricos, ponto, hífen e sublinhado. A senha exige ao menos 12 caracteres e está limitada a 72 bytes UTF-8 pelo bcrypt. As respostas nunca incluem o hash da senha.

### Login

`POST /login` com dados `application/x-www-form-urlencoded` (`username` e `password`). A resposta contém um token assinado com `sub`, `iss`, `iat` e `exp`.

### Rotas de times

`POST /teams` e `GET /teams` exigem:

```text
Authorization: Bearer <access_token>
```

As requisições autenticadas consultam novamente o usuário no banco; contas inativas ou removidas deixam de aceitar tokens existentes.

## Controles de segurança e limites conhecidos

- Senhas usam bcrypt com fator de custo 12. O algoritmo limita a entrada a 72 bytes, restrição validada antes do hashing.
- JWTs aceitam somente HS256, exigem emissor e claims temporais, e têm validade limitada.
- Login e cadastro têm limites de requisição atômicos dentro de um processo. **Esse armazenamento em memória não sincroniza workers nem instâncias**; em produção, substitua-o por Redis ou por um gateway com armazenamento compartilhado.
- A aplicação não confia automaticamente em `X-Forwarded-For`. Configure o proxy e a extração de IP de forma explícita antes de depender de limites por endereço.
- JWT é enviado como Bearer no cabeçalho, não como cookie. Portanto, o servidor não implementa CSRF para cookies nem fingerprint por IP/User-Agent. Se o cliente usar cookies, será necessário projetar proteção CSRF e atributos `Secure`, `HttpOnly` e `SameSite`.
- CSP e demais headers são aplicados às respostas; eles não substituem autorização ou codificação contextual no frontend. HSTS e redirecionamento HTTPS devem ser configurados no proxy/servidor TLS.
- Em produção, use uma chave gerenciada por secret store, banco adequado, HTTPS, migrações controladas e monitoramento. Não exponha endpoints administrativos sem autorização específica.
