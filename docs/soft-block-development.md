# CAPTCHA / soft-block: путь запроса, состояние и диагностика

Developer reference для реализации v0.8.23. Пользовательская процедура
настройки находится в [руководстве CAPTCHA](user/captcha.md). Источником истины
по поведению остаются код и тесты текущего checkout.

## Путь события и запроса

Решение о soft-block возникает при обработке access log daemon-ом отдельно от
проверки следующего запроса в Nginx:

```mermaid
flowchart LR
  A[Access log Nginx] --> B[reader follower]
  B --> C[parser: nginx_custom + origin]
  C --> D[engine: окно, порог, фильтры]
  D --> E[app dispatcher]
  E --> F[softblock.Manager]
  F --> G[(SQLite lease + audit)]
  F --> H[soft-feed Unix socket]
  H --> I[checker: snapshot и индекс site/IP в памяти]
  J[Запрос в защищённый Nginx location] --> K[auth_request]
  K --> L[checker check.sock]
  I --> L
  L -->|решения нет / cookie допуска| M[204: запрос идёт в приложение]
  L -->|решение активно, допуска нет| N[403 challenge]
  N --> O[ALTCHA через checker]
  O -->|proof принят| P[подписанная cookie + 303]
  P --> J
```

Основные точки в исходниках:

- `internal/app/run.go`: подписка на журналы, parser и rule engines,
  сохранение detection, выбор действия и вызов soft-block manager.
- `internal/softblock/manager.go`: проверка source/rule/site/IP, создание и
  отзыв lease, восстановление из SQLite, подготовка snapshot.
- `internal/storage/soft_blocks.go`: транзакции для lease и audit-событий.
- `internal/softfeed/feed.go` и `internal/softfeed/client.go`: read-only feed,
  ревизии, in-memory индекс и проверка его свежести.
- `internal/nginxsnippet/render.go`: Nginx locations и доверенные метаданные
  для checker.
- `internal/challenge/http.go` и `internal/challenge/service.go`: решение
  auth subrequest, выдача ALTCHA, проверка proof и установка cookie.

Daemon не ждёт пользовательский запрос: он читает access log, применяет
правило и публикует решение. Nginx вызывает checker синхронно через
`auth_request` для каждого запроса в подключённом location. Checker получает
site, host, IP, scheme, URI и method из внутренних заголовков Nginx; клиентские
`X-Forwarded-For` и `Authorization` не считаются доверенным источником этих
значений. Поддерживаемый snippet задаёт для check subrequest socket timeouts
200 ms.

Checker отвечает `204`, если действующего решения нет, запрос нужно обойти
(например, метод не GET/HEAD), либо cookie допуска валидна. Если решение
активно и cookie не прошла проверку, check endpoint отвечает `403` с decision
`challenge`; Nginx внутренне направляет браузер в ALTCHA handler, который
обычно возвращает страницу со статусом `429`. Успешный `POST
/__antiddos/verify` выдаёт подписанную cookie и `303` на сохранённый исходный
URL. Следующий запрос к приложению снова проходит auth subrequest и при
валидной cookie получает `204`.

Строки, записанные с origin `challenge` и `service`, исключаются из обычных
окон анализа. Обычные ответы приложения, включая его собственный `401`, `403`
или `429`, остаются обычными событиями приложения.

## Где находится состояние и как оно истекает

| Состояние | Где хранится | Срок / поведение |
| --- | --- | --- |
| Решение soft-block | SQLite в таблицах `soft_block_decisions` и `soft_block_events`; по умолчанию БД `/var/lib/antiddos/antiddos.sqlite`, путь задаёт конфиг | Верхнеуровневый `block_duration`: по умолчанию `5m`, допустимо `1m`–`60m` целыми минутами. Ключ lease — site, rule и IP. Повторное срабатывание по активному ключу не продлевает его срок. |
| Активные leases daemon-а | In-memory map `softblock.Manager` плюс SQLite как постоянное хранилище | При старте совместимые неистёкшие решения восстанавливаются с исходным `expires_at`; истёкшие, несовместимые с новой конфигурацией или попавшие в whitelist решения удаляются и аудируются. |
| Feed и индекс checker-а | Snapshot и индекс site/IP в памяти процесса checker; доставка через `/run/antiddos-soft-feed/feed.sock` | Daemon публикует ревизии через long-poll с heartbeat 2 s. Checker считает feed устаревшим после 5 s без успешного обновления; нет snapshot/stale feed означает fail-open. |
| ALTCHA task и браузерная сессия | Только память checker-а | `TaskTTL = 2m`; browser session cookie имеет тот же Max-Age. Task связан с site, IP, host, session, return URL и revision конфигурации. После рестарта checker task теряется; SQLite его не восстанавливает. |
| Cookie допуска | У браузера; claims подписаны cookie key checker-а | `soft_block.cookie_ttl`: от `1m` до `24h`. Подпись содержит site, host, issued-at и expiry; cookie проверяется по текущему TTL и конфигурации. Секреты загружаются systemd credential `keys.json` из `/etc/antiddos-challenge/keys.json`. |
| Audit события soft-block | SQLite, таблица `soft_block_events` | Очистка оставляет до 7 дней и не более 100 000 последних строк. |

`block_duration` — срок решения по IP. `cookie_ttl` — срок пропуска браузера
после CAPTCHA. Истечение одного не продлевает другой. `TaskTTL` ограничивает
время на решение конкретной задачи и не является ни одним из этих сроков.

В отличие от firewall-режима, soft-block не создаёт nftables/iptables entry.
Лизинг решения обслуживается отдельным `internal/softblock.Manager`, а не
`internal/blockmanager.Manager`.

## Где искать отказы

Сверяйте один и тот же интервал времени в трёх местах:

```sh
sudo journalctl -u antiddos --since '-15 min' --no-pager
sudo journalctl -u antiddos-challenge --since '-15 min' --no-pager
sudo tail -n 100 /var/log/nginx/<site-error-log>
```

- **Daemon (`antiddos`)**: `soft-block decision result` показывает outcome,
  site, rule и IP; ищите ошибки записи SQLite, чтения/разбора access log,
  инициализации config и восстановления lease.
- **Checker (`antiddos-challenge`)**: ищите `soft-block feed unavailable`,
  ошибки feed socket, метрик, credential, check/admin sockets. Недоступный или
  stale feed переводит проверку в fail-open.
- **Nginx error log сайта**: ищите connect/permission errors для
  `/run/antiddos-challenge-check/check.sock`, ошибки `auth_request`, upstream
  timeout и конфликты `error_page`/locations.
- **Backend access log**: используйте `$antiddos_response_origin` и HTTP-коды,
  чтобы отличить обычный запрос приложения от checker/challenge/service.

Проверьте синтаксис интеграции и состояние checker:

```sh
sudo nginx -t
sudo /usr/local/bin/antiddos soft-block doctor \
  --config /etc/antiddos/config.json --site main
sudo curl --unix-socket /run/antiddos-challenge-admin/admin.sock \
  http://localhost/v1/status
```

В status проверьте `health`, `mode`, `config_revision`, `revision`, число
`sites`, `metrics_health` и `metrics_dropped`. `health=degraded` обычно означает
нет свежего feed snapshot; сопоставьте это с логом checker и состоянием
`antiddos.service`. Для диагностики запроса смотрите decision/reason headers
из checker и origin в backend access log. Не включайте в отчёты cookie, ключи,
ALTCHA task payload или полный вывод `nginx -T`.

## Тесты

Команды выполняются из корня репозитория. Быстрый набор для soft-block пути:

```sh
go test ./internal/challenge ./internal/softblock ./internal/softfeed \
  ./internal/storage ./internal/app ./internal/config \
  ./internal/nginxsnippet ./cmd/antiddos
```

Перед отправкой изменения прогоните race detector и static analysis:

```sh
go test -race ./cmd/... ./internal/... ./tests/integration/softblock/cmd/...
go vet ./cmd/... ./internal/... ./tests/integration/softblock/cmd/...
```

### Сквозной Nginx + браузер

Прогон запускает настоящие daemon, checker и локальный Nginx, создаёт временную
SQLite, Unix sockets и TLS-сертификат, а затем проходит ALTCHA через Chromium.
Нужны Go, Nginx с `http_auth_request`, OpenSSL, Python 3, Node, установленный
Playwright из `web` (`npm ci --prefix web`) и Chromium. Путь к Chromium можно
переопределить через `CHROME_PATH`. Используйте новый короткий каталог без
пробелов; runner требует, чтобы output-каталог ещё не существовал.

```sh
python3 tests/integration/softblock/nginx_mvp.py \
  --output runtime/softblock/mvp-local
```

Тест включает правило после двух обычных GET к `/trigger`, проверяет challenge,
успешный proof, cookie, возврат на исходный URL с query и expiry. Для whitelist
клиент подключается с адреса `127.0.0.2`, без подмены forwarded headers.
Результаты и логи остаются в output-каталоге (`results.json`, `browser.json`,
`commands.json`, логи и сгенерированный Nginx config); тест останавливает свои
процессы и удаляет временные приватные ключи.

### Контракт Nginx и UDS

Runner проверяет subrequest-контракт, upstream-ошибки/таймауты, сохранение
метода и тела, origin-маркеры и UDS-интеграцию. Каждому запуску нужен новый
пустой output-каталог:

```sh
bash tests/integration/softblock/run.sh \
  --scenario nginx-contract --output runtime/softblock/contract-local
bash tests/integration/softblock/run.sh \
  --scenario nginx-uds --output runtime/softblock/uds-local
```

Контрактному runner нужны Nginx, OpenSSL и Python 3. Сценарий UDS дополнительно
проверяет реальные Unix sockets; для частей FastCGI может понадобиться
PHP-FPM. Детали каждого шага и команды сохраняются в output-каталоге.
