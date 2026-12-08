# CAPTCHA для разработчика

Поток запроса проходит Nginx auth_request → checker Unix socket →
проверка snapshot и cookie → 204 allow или 403 challenge.
Named location получает страницу CAPTCHA. После verify браузер получает
host-bound cookie и редирект на сохранённый сервером исходный URL.

Основной daemon хранит мягкие блокировки в основной SQLite через
internal/storage и internal/softblock. Feed передаёт checker снимок решений.
Checker хранит задания в ограниченной памяти, допуск находится в подписанной
cookie браузера. Отдельная SQLite checker содержит агрегированные метрики.
Сроки проверяются при обращении, очистка хранилища не является условием
прекращения блокировки.

Фрагменты находятся в internal/nginxsnippet. Планировщик активной
конфигурации и транзакция записи находятся в scripts/discover-nginx-domains.py.
Список файлов поступает из nginx -T. Команда не должна выбирать
неподключённую копию сайта из sites-enabled.

Проверки из корня репозитория:

```sh
go test ./...
go vet ./...
npm run test:e2e --prefix web
go build -buildvcs=false -o /tmp/antiddos-captcha ./cmd/antiddos
python3 -B scripts/test_nginx_captcha_config.py /tmp/antiddos-captcha
python3 -B tests/integration/softblock/wildcard_nginx.py /tmp/antiddos-captcha
```

Для browser harness установите зависимости web. Он использует реальный
Nginx, PHP-FPM, checker, daemon, отдельную SQLite, сертификат, порты и сокеты.
В текущем сценарии cookie живёт минуту, блокировка две минуты.
Проверка истечения занимает больше двух минут.

Ошибки установки смотрите в выводе команды, ошибки runtime в journalctl
для antiddos и antiddos-challenge и error_log выбранного Nginx-сайта.
Текст challenge temporarily unavailable в прежних версиях мог означать
лимит заданий или ошибку provider. Проверяйте HTTP-статус и метрику fail_open.

Пользовательский порядок настройки приведён в
[руководстве CAPTCHA](user/captcha.md). Перед изменением checker сверяйте
параметры CLI и конфигурацию с кодом текущего релиза.
