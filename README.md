# opa-authz

Небольшой HTTP-сервис на Go с авторизацией через OPA (Open Policy Agent),
встроенный как библиотека (`github.com/open-policy-agent/opa/rego`).

Один защищённый эндпоинт `GET /resource`. Доступ проверяется по Bearer-токену
(JWT в формате Keycloak — берём роли из `realm_access.roles`) и решается
Rego-политикой.

## Логика доступа

Политика лежит в [`policy/authz.rego`](policy/authz.rego):

- `default allow = false` — по умолчанию запрещено;
- роль `reader` — разрешён только `GET`;
- роль `admin` — разрешён любой метод.

На каждый запрос middleware собирает `input` вида:

```json
{ "method": "GET", "path": "/resource", "roles": ["reader"] }
```

и спрашивает у OPA решение `data.authz.allow`. Запрос компилируется один раз
на старте через `PrepareForEval`, дальше переиспользуется (см.
[`authz/opa.go`](authz/opa.go)).

> Подпись JWT не проверяется — по условию claims можно мокать. В реальном
> сервисе тут должна быть валидация токена по JWKS Keycloak. Роли читаются как
> есть.

## Структура

```
.
├── main.go                  — http-сервер + middleware
├── authz/
│   ├── opa.go               — обёртка над OPA (Prepare/Eval, reload)
│   ├── token.go             — разбор Bearer-токена и ролей
│   ├── middleware.go        — http-middleware
│   ├── watch.go             — hot-reload политики (бонус)
│   └── middleware_test.go   — тест middleware (allow/deny)
├── policy/
│   ├── authz.rego           — политика
│   └── authz_test.rego      — opa-тесты политики
└── cmd/gentoken/            — утилита генерации тестовых JWT
```

## Запуск

Нужен Go 1.23+.

```bash
go run .
```

Сервер слушает `:8080` (можно поменять переменными `ADDR` и `POLICY_PATH`):

```bash
ADDR=:9000 POLICY_PATH=policy/authz.rego go run .
```

## Токены для проверки

Готовые тестовые токены (роль зашита в claim `realm_access.roles`):

```
# reader
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJwcmVmZXJyZWRfdXNlcm5hbWUiOiJ0ZXN0LXVzZXIiLCJyZWFsbV9hY2Nlc3MiOnsicm9sZXMiOlsicmVhZGVyIl19fQ.42r-5i0SAZMUwxGfCV7EQxOnUvFJYrZsm2K7SxgK8IM

# admin
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJwcmVmZXJyZWRfdXNlcm5hbWUiOiJ0ZXN0LXVzZXIiLCJyZWFsbV9hY2Nlc3MiOnsicm9sZXMiOlsiYWRtaW4iXX19.UEDiY8l2SuB_3hXnPxMh4Q3sTAq4ST1qi_sVDDqqKRo
```

Сгенерировать свой токен с нужными ролями:

```bash
go run ./cmd/gentoken reader
go run ./cmd/gentoken admin
go run ./cmd/gentoken reader writer   # несколько ролей
```

## Примеры curl

```bash
TOKEN=$(go run ./cmd/gentoken reader)

# reader + GET -> 200
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:8080/resource

# reader + POST -> 403
curl -i -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8080/resource

# admin + POST -> 200
curl -i -X POST -H "Authorization: Bearer $(go run ./cmd/gentoken admin)" \
  http://localhost:8080/resource

# без токена -> 401
curl -i http://localhost:8080/resource
```

При отказе возвращается 403 с понятным телом:

```json
{ "error": "access denied: insufficient role" }
```

## Тесты

Middleware (allow/deny кейсы) и обёртка над OPA:

```bash
go test ./...
```

Юнит-тесты самой политики (нужен `opa` CLI):

```bash
opa test policy/ -v
```

> `opa` ставится так: `go install github.com/open-policy-agent/opa@v0.70.0`
> (та же версия, что и библиотека в `go.mod`, поэтому синтаксис политики
> совпадает).

## Hot-reload (бонус)

Сервис раз в 2 секунды проверяет mtime файла политики и, если он изменился,
перечитывает политику без рестарта (`authz/watch.go`). Поменяйте
`policy/authz.rego` на работающем сервисе — в логах появится
`policy reloaded ...`. Если новая политика не компилируется, остаёмся на
старой и пишем ошибку в лог.
