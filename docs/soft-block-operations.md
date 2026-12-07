# CAPTCHA для одного HTTPS-сайта на Nginx

Пример рассчитан на отдельный виртуальный хост с `proxy_pass` и одним access log для LogBan. Подключение добавляет локальный подзапрос к checker для каждого защищённого запроса. Для активного решения по IP на GET/HEAD браузер получает ALTCHA, проходит проверку и продолжает работу с cookie допуска. Другие методы и upgrade проходят к приложению.

## Подготовка

Выполняйте команды на согласованном стенде. Сначала установите фактические пути, версию и состояние. Ниже использованы пути штатной установки. Передайте вывод этих команд и версию или тег из записи о развёртывании. `go version -m` показывает VCS commit, если он встроен в бинарник.

```sh
systemctl show antiddos antiddos-challenge nginx -p FragmentPath -p DropInPaths -p ExecStart -p ActiveState
go version -m /usr/local/bin/antiddos
nginx -V 2>&1
ps -eo user,group,args | rg 'nginx: worker process'
```

У Nginx проверьте `--with-http_auth_request_module`, а у приложения — реальный адрес посетителя в `$remote_addr`. За доверенным прокси используйте настроенный real IP и ограничивайте доверие адресами этого прокси. Сохраните копии текущего JSON и затрагиваемых конфигураций Nginx. Перед изменениями подтвердите путь к конфигу и исходный режим. Сохраните существующие директивы авторизации, заголовки безопасности и журналы приложения.

Если checker ещё отсутствует, установщик поддерживает `sudo bash /tmp/antiddos-install.sh --version v0.8.14 --soft-block --no-start` с уже полученным штатным скриптом. Для приёмки исправления возврата с query используйте локальную сборку этой ветки. Выполните `go build -o antiddos ./cmd/antiddos`, затем на согласованном стенде `sudo bash scripts/install.sh --local --soft-block --no-start`. Установщик размещает unit, создаёт группы и credential. Совместимость с предыдущим установленным выпуском и переключение с действующего firewall требуют отдельной проверки.

## Правило и сроки

Пример для выделенного стенда в [JSON](../deploy/config.captcha.example.json). Перенесите настройки источника, сайта и правила в действующий JSON, сохраняя остальные настройки. Для одного правила назначьте `action: "soft_block"` в режиме `hybrid`. В этом режиме у каждого правила требуется явный `action`. В режиме `soft_block` CAPTCHA становится действием всех правил. Для предварительного наблюдения задайте правилу `action: "dry_run"`. Оставьте `group_by: "ip"`. Адреса и сети, которые нужно исключить, задаются в `engine.ignore_ips` для всех правил или `ignore_ips` у конкретного правила.

| Параметр | Значение по умолчанию | Как менять |
| --- | --- | --- |
| Верхнеуровневый `block_duration` | `5m` | Длительность мягкого решения для IP. Допустимо от `1m` до `60m` целыми минутами. Для CAPTCHA действует общее значение. Одноимённое поле правила используется для firewall, а не для CAPTCHA. |
| `soft_block.cookie_ttl` | Обязательное поле для режима с CAPTCHA. В примерах часто `30m`. | Длительность допуска браузера с момента успешной проверки. Go duration от `1m` до `24h`, например `1m30s`. Уменьшение сокращает допустимый возраст уже выданной cookie. Увеличение действует в пределах подписанного срока каждой cookie. |

Примените изменения JSON перезапуском `antiddos`. Выдача допуска оставляет решение для IP действующим до его собственного срока. Если допуск закончится первым, браузер снова увидит CAPTCHA. Если первым закончится решение, страница снова откроется для всех браузеров с этого IP до нового срабатывания.

## Проверка и подключение

Для подготовленного JSON с действием CAPTCHA выполните предварительную проверку без записи snippets. Затем создайте файлы в новом каталоге с помощью `--write`.

```sh
sudo /usr/local/bin/antiddos nginx-snippet --config /etc/antiddos/config.json \
  --site main --output /etc/nginx/snippets/antiddos-main
sudo /usr/local/bin/antiddos nginx-snippet --config /etc/antiddos/config.json \
  --site main --output /etc/nginx/snippets/antiddos-main --write
```

Для примера `main` добавьте в `http` оба include. `http-shared.conf` подключается один раз.

```nginx
include /etc/nginx/snippets/antiddos-main/http-shared.conf;
include /etc/nginx/snippets/antiddos-main/http-site.conf;
```

В существующий HTTPS `server` для `example.test` добавьте server include. Включайте проверку только в выбранных динамических маршрутах приложения. Не подключайте её в locations статики, health-check, служебных URL и маршрутах, которые должны оставаться публичными. Существующий бизнес-журнал сохраните; CAPTCHA использует отдельный источник с `response_origin`, но пишет его только из защищённого location.

```nginx
# Внутри существующего server с listen ... ssl и сертификатом
include /etc/nginx/snippets/antiddos-main/server-context.conf;

# Только внутри выбранного прикладного location с proxy_pass
include /etc/nginx/snippets/antiddos-main/proxy-location.conf;
access_log /var/log/nginx/example-access.log combined;
access_log "/var/log/nginx/example-captcha.log" antiddos_main_web if=$antiddos_main_host;
```

Сверьте конфликты `auth_request`, `satisfy`, `error_page 403`, наследуемые `add_header` и маршруты `/__antiddos`. У LogBan должен быть доступ на чтение выделенного лога и его каталога. У worker Nginx должен быть доступ к check socket через группу `antiddos-check`. Для подтверждённого worker user `www-data` команда добавления — `sudo usermod -aG antiddos-check www-data`. Для применения новых групп запланируйте перезапуск Nginx, при обычном изменении конфигурации достаточно reload.

Следующие команды применяют конфигурацию LogBan и подключают проверку на выбранном HTTPS-сайте. Выполните их только после согласования изменения. При ошибке `nginx -t` верните сохранённый сайт-конфиг до применения. Порядок отката описан ниже.

```sh
sudo nginx -t
sudo systemctl restart antiddos
sudo systemctl start antiddos-challenge
sudo /usr/local/bin/antiddos soft-block doctor --config /etc/antiddos/config.json --site main
sudo systemctl reload nginx
```

Если меняли группу worker, вместо последней команды используйте `sudo systemctl restart nginx`. Для `doctor` проверьте каждую строку про сайт, модуль и сокеты, поскольку сведения о сокетах выводятся диагностически. После подключения пришлите HTTP-статусы и метки origin, состояние checker и строки о создании мягкого решения за время проверки.

На изолированном сайте с примером откройте `/page`, сделайте два обычных GET к `/trigger` за 10 секунд, затем откройте `/page?view=mvp&value=a%2Bb`. После доставки решения ожидается `429` с ALTCHA. Дождитесь `Verified`, нажмите `Continue` и проверьте `303`, исходный URL с query и `200` при повторе. В логе ожидаются метки `application`, `challenge` и `service`. Для приёмки всех сценариев используйте изолированный прогон из [инструкции разработчику](soft-block-development.md).

## Отключение и откат

Для временного отключения действия поменяйте `action` соответствующих правил на `dry_run` при `block_mode: "hybrid"`. Если применялся глобальный `soft_block`, верните режим `dry_run` и явно смените оставшиеся `action: "soft_block"`. После `sudo systemctl restart antiddos` запрос с тестового адреса должен получать ответ приложения. Старые несовместимые CAPTCHA-решения daemon отменяет при запуске.

Для полного отката восстановите сохранённые конфигурации Nginx и LogBan, включая логи, которые читает daemon. Проверьте `sudo nginx -t`, примените конфигурацию через `sudo systemctl reload nginx`, затем выполните `sudo systemctl restart antiddos`. Проверьте HTTP-ответ сайта, запись в прежний журнал и штатный режим LogBan. После отсоединения всех сайтов, использовавших checker, его можно остановить командой `sudo systemctl stop antiddos-challenge`. Для удаления unit штатным установщиком предусмотрено `sudo bash scripts/install.sh --disable-soft-block --confirm-nginx-detached`. Если checker обслуживает другие сайты, оставьте его запущенным. Порядок восстановления рабочего firewall-режима согласуйте отдельно.

При диагностике проверьте `sudo journalctl -u antiddos -u antiddos-challenge --since '-10 min' --no-pager` и error log конкретного Nginx. Передавайте только строки по времени теста и без чувствительных данных. Если checker недоступен либо feed устарел, проверка пропускает запрос к приложению. Поэтому один успешный `200` без срабатывания правила не подтверждает подключение.
