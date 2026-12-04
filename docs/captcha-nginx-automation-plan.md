# План автоматического подключения CAPTCHA к Nginx

## Уточнения после проверки реализации

Общий HTTP-фрагмент реализован для статических страниц, uWSGI, SCGI и
memcached. Их конфигурации прошли реальный nginx -t. Полный запрос к backend
для этих вариантов ещё требует интеграционного прогона.

gRPC требует отдельной обработки. Клиент RPC не проходит HTML CAPTCHA.
Текущая CAPTCHA рассчитана на браузерные HTTPS GET/HEAD. gRPC, WebSocket
upgrade и остальные методы должны обходить HTML-проверку. Наличие grpc_pass
на сайте само по себе не означает поддержку CAPTCHA для RPC.

Документация Nginx подтверждает независимость auth_request от backend
и его доступность в http/server/location. Модуль должен присутствовать
в сборке Nginx.

- https://nginx.org/en/docs/http/ngx_http_auth_request_module.html
- https://nginx.org/en/docs/http/ngx_http_grpc_module.html
- https://nginx.org/en/docs/http/ngx_http_core_module.html#error_page

## Что нужно поддержать

`auth_request` подключается к HTTP `server` и `location`, поэтому тип
приложения не должен определять саму проверку. В Nginx встречаются такие
варианты upstream:

- `proxy_pass` для reverse proxy и контейнеров;
- `fastcgi_pass` для PHP-FPM;
- `uwsgi_pass` для Python uWSGI;
- `scgi_pass` для SCGI-приложений;
- `grpc_pass` для gRPC;
- `memcached_pass` и `redis2_pass` для специализированных upstream;
- статический сайт через `root`/`try_files`, где upstream-директивы нет.

Для CAPTCHA нужен один общий механизм `auth_request`. Фрагменты, связанные с
конкретным протоколом, нужны только для сохранения заголовков и настроек
перехвата ошибок. Поэтому `proxy_pass` и `fastcgi_pass` нельзя считать
полным описанием всех клиентов.

## Целевая схема

1. Установщик проверяет модуль `auth_request`, checker, Unix-сокет, права всех
   пользователей Nginx и доступность активного конфига из `nginx -T`.
2. UI сохраняет сайт и показывает его кандидаты доменов. После сохранения
   daemon или root-owned helper получает запрос на подключение сайта.
3. Helper разбирает фактически загруженные конфиги, выбирает HTTPS `server`
   по точному host pattern и строит план изменений.
4. В `http` добавляются `http-shared.conf` и `http-site.conf` один раз.
5. В выбранный HTTPS `server` добавляется `server-context.conf`.
6. В application locations добавляется общий `auth_request` и условный
   `access_log`. Для `proxy_pass` и `fastcgi_pass` применяются их фрагменты.
   Для `uwsgi_pass`, `scgi_pass`, `grpc_pass`, memcached и статических
   locations используется общий фрагмент без proxy/FastCGI директив.
7. Перед записью helper проверяет существующие `auth_request`, `error_page`,
   `satisfy`, `allow`, `deny`, `add_header` и вложенные `include`. Конфликт
   выдаётся как понятная причина, автоматическая перезапись запрещена.
8. Helper делает резервные копии, пишет изменения атомарно, выполняет
   `nginx -t`, восстанавливает копии при ошибке и только после успеха делает
   reload.

## Минимизация ручных действий

Для типовых конфигураций администратор выбирает сайт и домен в UI. Установщик
сам подключает уже сохранённые CAPTCHA-сайты при обновлении. Для новых сайтов
UI вызывает root-owned helper через ограниченный Unix-сокет. В UI остаётся
только результат проверки, путь резервной копии и кнопка повторного запуска.

## Границы автоматизации

Конфигурации с динамическим `include`, неоднозначными server blocks,
конфликтующими access rules или неизвестным пользовательским `error_page`
останавливаются до записи. UI показывает конкретный файл и директиву,
которая требует ручной проверки. Запросы к административным и challenge
location всегда получают `auth_request off`.

## Порядок реализации

1. Разделить текущий location-фрагмент на общий и protocol-specific варианты.
2. Расширить parser и планировщик для `uwsgi_pass`, `scgi_pass`, `grpc_pass`
   и статических locations.
3. Добавить root-owned helper с ограниченным API для UI.
4. Перенести установочное подключение и повторное подключение в helper.
5. Добавить изолированные real-Nginx сценарии для каждого типа upstream,
   нескольких server blocks, wildcard hosts, symlink-файлов и конфликтов.
6. Выпустить только после успешных `nginx -t`, browser CAPTCHA flow,
   fail-open checker outage и rollback-теста.

