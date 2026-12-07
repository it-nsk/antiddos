# Разработка и диагностика CAPTCHA

1. Nginx пишет выделенный access log в формате `nginx_custom`, с `$antiddos_response_origin`. `internal/parser` разбирает события, `internal/engine` применяет фильтры, окно, порог и whitelist. Ответы с метками `challenge` и `service` исключены из окон правила. Приложение с собственным `429` остаётся источником обычных событий.
2. Dispatcher в `internal/app/run.go` передаёт detections с эффективным действием `soft_block` в `internal/softblock`. Менеджер записывает решение и аудит в SQLite (`soft_block_decisions`, `soft_block_events`), затем публикует обновление. Ключ решения — сайт, правило, IP. Пока решение активно, новое совпадение того же ключа сохраняет исходный expiry.
3. `internal/softfeed` доставляет снимки через приватный Unix socket `/run/antiddos-soft-feed/feed.sock`. Checker применяет валидный снимок атомарно и индексирует решения в памяти по сайту и IP. При разрыве feed checker подключается заново. По умолчанию отсутствие снимка или stale feed после 5 секунд дают fail-open.
4. Сгенерированный `auth_request` отправляет внутренний подзапрос на `/__antiddos_check` через `/run/antiddos-challenge-check/check.sock`. Nginx подставляет доверенные IP, host, authority, исходные URI и метод. Тело запроса и Authorization удалены. `internal/challenge/http.go` возвращает `204` при обычном допуске, неподходящем методе или валидной cookie. Для действующего решения без допуска он возвращает `403` с `X-AntiDDoS-Decision: challenge`, после чего named location Nginx отдаёт страницу с `429`. Ошибка checker 5xx и таймаут подзапроса обрабатываются в auth location с fail-open.
5. ALTCHA решает одноразовое задание в браузере с локальными assets. Задание, browser-session и исходный URL хранятся в памяти checker. `POST /__antiddos/verify` проверяет Origin, CSRF, сессию и proof, устанавливает подписанную `__Host-antiddos_pass` и отвечает `303` на сохранённый URL. Допуск находится в cookie браузера. Он проверяется по подписи, сайту, host, времени выпуска, текущему TTL и подписанному expiry. Запрос проверки не обращается к SQLite или daemon.
6. Lookup сравнивает expiry решения с текущим временем независимо от удаления истёкших строк. SQLite хранит время решения в Unix milliseconds. Cookie содержит подписанные Unix seconds. При рестарте daemon восстанавливает совместимые действующие решения с исходным expiry.

Для диагностики начните с `nginx -t` и `antiddos soft-block doctor --config /etc/antiddos/config.json --site main`. Затем сопоставьте Nginx error log (UDS, timeout), выделенный access log (маршрут, статус, origin), daemon log (`soft-block decision result`, ошибки чтения лога/SQLite) и checker log (feed, метрики). Для проверки состояния снимка используйте отдельный admin socket с учётной записью из разрешённой группы.

```sh
curl -sS --unix-socket /run/antiddos-challenge-admin/admin.sock http://localhost/v1/status
```

Проверьте `health`, `mode`, `revision` и `metrics_health`. При `ready` для установленного режима сравните правило, site, IP и сроки. Диагностируйте URI и навигацию по HTTP-статусам и заголовку `Location`. Оставляйте значения cookie, ключи и данные задания за пределами отчётов.

## Тесты

Из корня репозитория:

```sh
go test ./internal/challenge ./internal/softblock ./internal/softfeed ./internal/storage ./internal/app ./internal/config ./internal/nginxsnippet ./cmd/antiddos
go test -race ./cmd/... ./internal/... ./tests/integration/softblock/cmd/...
go vet ./cmd/... ./internal/... ./tests/integration/softblock/cmd/...
```

Для сквозного теста нужны Go с поддерживаемым toolchain, Nginx с `http_auth_request`, OpenSSL, Python 3, Node, Chrome и зависимости Playwright из `web` (`npm ci --prefix web`). Путь Chrome переопределяется через `CHROME_PATH`. Используйте новый каталог с коротким путём без пробелов из-за лимита Unix socket и синтаксиса Nginx.

```sh
python3 tests/integration/softblock/nginx_mvp.py --output runtime/softblock/mvp-local
bash tests/integration/softblock/run.sh --scenario nginx-contract --output runtime/softblock/mvp-contract
```

Первый прогон занимает чуть больше двух минут. Он собирает CLI, запускает реальный daemon и checker, создаёт SQLite, сокеты, временный TLS и Nginx на localhost. [Конфигурация Nginx](../tests/integration/softblock/nginx_mvp.conf) использует сгенерированные snippets с подстановкой тестового пути check socket. Правило включается после двух обычных GET к `/trigger`. Для whitelist runner привязывает клиентское соединение к `127.0.0.2`, без подмены forwarded-заголовков. Браузер ждёт фактического истечения допуска, затем runner ждёт expiry решения. В каталоге остаются `results.json`, `browser.json`, `commands.json`, логи и конфигурация. Runner завершает свои процессы и удаляет временные приватные ключи.

Второй прогон проверяет Nginx-контракт с тестовым checker. Он покрывает upstream-ошибки, сохранение тела и метода, обработку отказов/таймаутов и маркеры лога. Для части FastCGI нужен PHP-FPM, а статус пропуска или ошибки виден в артефактах этого runner.
