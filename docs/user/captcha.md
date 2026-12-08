# Настроить CAPTCHA для HTTPS-сайта

Это руководство подключает CAPTCHA (soft-block) к выбранному сайту Nginx. При
срабатывании правила запрос проходит локальную ALTCHA-проверку. После успеха
браузер получает подписанную cookie допуска. Решение soft-block относится к
IP и сайту, поэтому ограничьте защиту прикладными маршрутами, которым нужна
проверка; не включайте без отдельного теста статику, публичные страницы и
health-check.

## Что потребуется

- Установленный AntiDDoS с веб-панелью и checker-компонентом CAPTCHA.
- HTTPS-сайт с Nginx и access log, доступный на чтение службе `antiddos`.
- Обычная конфигурация `proxy_pass` или PHP `fastcgi_pass` для защищаемого
  приложения. При `auth_request`, `satisfy`, `error_page 403`, вложенных или
  неоднозначных locations остановитесь и разберите конфигурацию Nginx вручную.
- Правило, проверенное в режиме **Наблюдение**. Для действия CAPTCHA требуется
  группировка `ip`.

Здесь два независимых срока:

- **Срок блокировки (`block_duration`)** — как долго IP остаётся в soft-block
  после срабатывания правила. По умолчанию `5m`; допустимо от `1m` до `60m`,
  целое число минут. В v0.8.23 для CAPTCHA его меняют вручную в
  `/etc/antiddos/config.json` (верхнеуровневое поле `block_duration`) и
  применяют перезапуском daemon.
- **Срок допуска (`soft_block.cookie_ttl`)** — как долго браузер после
  успешной CAPTCHA может проходить без повторной проверки. Допустимо от `1m`
  до `24h`; Quick Start задаёт `30m`. Его можно изменить в Web-панели в поле
  **TTL прохождения CAPTCHA** при добавлении или редактировании CAPTCHA-правила;
  значение общее для подключённых CAPTCHA-сайтов. Через CLI поменяйте
  `soft_block.cookie_ttl` в `/etc/antiddos/config.json`.

Если срок допуска закончится раньше срока блокировки, браузер снова увидит
CAPTCHA. Если блокировка закончится раньше допуска, IP больше не ограничивается.
Срок блокировки CAPTCHA задаётся для решения по IP; не путайте его со сроком
cookie и со сроками firewall-правил.

## Настроить через Web-панель

1. Откройте **Настройки → Правила → Добавить правило** или откройте нужное
   правило для редактирования.
2. Выберите источник access log сайта, задайте условие пути или query,
   `window`, `threshold` и `group_by: ip`. Сначала оставьте действие
   **Наблюдение** и проверьте срабатывания.
3. В поле действия выберите **Проверка CAPTCHA**. Укажите точный HTTPS-домен
   и срок допуска в поле **TTL прохождения CAPTCHA**. При необходимости
   включите защиту поддоменов. Срок блокировки задаётся отдельно в конфиге
   daemon, как описано выше.
4. Нажмите **Подготовить конфигурацию**. Панель покажет идентификатор сайта,
   команду генерации файлов Nginx и места, куда подключить snippets.
5. Скопируйте резервную копию каждого изменяемого файла Nginx. Выполните показанную
   команду на сервере и подключите фрагменты по инструкции панели. Общие
   фрагменты подключаются в `http`, фрагмент сайта — в его HTTPS `server`, а
   proxy- или FastCGI-фрагмент — только в нужный application `location`.
   Сохраните существующий access log и убедитесь, что в формате журнала есть
   `$antiddos_response_origin`.
6. Проверьте конфигурацию командой `sudo nginx -t`. Добавьте фактического
   пользователя worker Nginx в группу `antiddos-check`, если панель этого
   требует; после смены группы нужен перезапуск Nginx.
7. Вернитесь в панель, обновите её, сохраните правило с действием CAPTCHA и
   проверьте статус применения настроек. При выключенном автоматическом
   применении выполните указанную панелью команду перезапуска daemon.

При выборе поддоменов мастер добавляет основной домен и шаблон поддоменов.
После изменения списка хостов сгенерируйте новые snippets и замените старые
includes; `http-shared.conf` должен подключаться только один раз.

## Настроить через CLI и вручную

Этот вариант настраивает и конфигурацию AntiDDoS, и Nginx вручную. Сначала
установите компоненты, не разрешая установщику менять активный Nginx:

```sh
sudo bash /tmp/antiddos-install.sh --web --soft-block --skip-nginx-setup
```

Откройте `/etc/antiddos/config.json` и добавьте необходимые параметры в
существующий JSON, сохранив остальные настройки. Для изменения срока блокировки
укажите `block_duration` от `1m` до `60m` целым числом минут; для срока допуска
укажите `soft_block.cookie_ttl` от `1m` до `24h`. Пример минимальной структуры
для одного сайта:

```json
{
  "log_sources": {
    "web": {
      "path": "/var/log/nginx/example-access.log",
      "format": "nginx_custom",
      "log_format": "$remote_addr [$time_local] \"$request\" $status $body_bytes_sent $antiddos_response_origin"
    }
  },
  "block_mode": "hybrid",
  "block_duration": "5m",
  "soft_block": {
    "cookie_ttl": "30m",
    "sites": {
      "main": {
        "hosts": ["example.test"],
        "log_sources": ["web"]
      }
    }
  },
  "engine": {
    "rules": [
      {
        "id": "captcha-login",
        "action": "dry_run",
        "log_source": "web",
        "path_regex": "^/login$",
        "window": "10s",
        "threshold": 5,
        "group_by": "ip"
      }
    ]
  }
}
```

Сохраните правило сначала с `action: "dry_run"`, проверьте его срабатывания,
а затем замените действие на `soft_block`. В режиме `hybrid` действие задаётся
у каждого правила отдельно. Укажите реальные hostname и путь журнала. Формат
журнала должен содержать `$antiddos_response_origin`, чтобы отличать запросы
приложения, checker и служебные запросы. `soft_block.sites.*.log_sources`
должен ссылаться на ID существующего источника.

Сгенерируйте preview для ID сайта из `soft_block.sites`:

```sh
sudo /usr/local/bin/antiddos nginx-snippet \
  --config /etc/antiddos/config.json \
  --site main \
  --output /etc/nginx/snippets/antiddos-main
```

Без `--write` команда выводит содержимое и инструкции в терминал. Чтобы создать
preview-файлы и README в каталоге, добавьте `--write`:

```sh
sudo /usr/local/bin/antiddos nginx-snippet \
  --config /etc/antiddos/config.json \
  --site main \
  --output /etc/nginx/snippets/antiddos-main \
  --write
sudo less /etc/nginx/snippets/antiddos-main/README.txt
```

Генератор только создаёт preview. Он не меняет активные файлы Nginx и не
выполняет reload. Сделайте резервные копии, затем вручную добавьте include по
инструкциям из `README.txt`: `http-shared.conf` и `http-site.conf` в контекст
`http`, `server-context.conf` в нужный HTTPS `server`, а
`proxy-location.conf` **или** `fastcgi-location.conf` — в защищаемый
application `location`. Включайте только реально используемый тип location;
не подключайте checker для статики и health-check.

Определите worker-пользователя Nginx по конфигурации и добавьте его в группу
checker (пример для `www-data`):

```sh
sudo usermod -aG antiddos-check www-data
```

Проверьте конфигурацию Nginx до её применения. Если `nginx -t` сообщает об
ошибке, не выполняйте reload или restart Nginx: восстановите резервные копии
затронутых файлов, снова выполните `nginx -t` и только после успешной проверки
примените конфигурацию. Например, если отдельно сохранена копия файла сайта:

```sh
sudo cp -a /etc/nginx/sites-enabled/example.conf.antiddos-backup \
  /etc/nginx/sites-enabled/example.conf
sudo nginx -t
sudo systemctl reload nginx
```

Пути и имена backup-файлов замените на фактически сохранённые. После успешной
проверки, если изменений не требуется откатывать, примените конфигурацию
AntiDDoS перезапуском daemon, перезапустите checker и Nginx, затем выполните
диагностику сайта:

```sh
sudo nginx -t
sudo systemctl restart antiddos
sudo systemctl restart antiddos-challenge nginx
sudo /usr/local/bin/antiddos soft-block doctor \
  --config /etc/antiddos/config.json --site main
```

Перезапуск Nginx нужен, чтобы worker получил новую группу. Если группу не
меняли и менялись только includes, после `nginx -t` обычно достаточно
`sudo systemctl reload nginx`. Команда `doctor` должна подтвердить доступность
настроенного сайта и checker.

## Проверить работу, изменить сроки или отключить CAPTCHA

Проверьте тестовое правило отдельным клиентом и посмотрите журнал служб:

```sh
sudo journalctl -u antiddos -u antiddos-challenge --since '-10 min' --no-pager
```

Ожидаемый сценарий: правило достигает порога, браузер получает ALTCHA,
успешная проверка возвращает его на исходный URL вместе с query-параметрами,
затем приложение отвечает обычным ответом. При недоступности checker
интеграция fail-open: запрос передаётся приложению.

Чтобы временно прекратить CAPTCHA, но оставить правило и сайт настроенными,
в UI откройте **Настройки → Правила**, выберите правило и переключите действие
на **Наблюдение** либо выключите правило, затем сохраните настройки. При ручной
настройке установите для правила `action: "dry_run"` или `enabled: false` и
перезапустите только daemon:

```sh
sudo systemctl restart antiddos
```

### Полностью убрать настройку CAPTCHA

1. Отключите CAPTCHA-правило в панели или переведите его в **Наблюдение** и
   сохраните. При CLI настройке установите `action: "dry_run"` (или
   `enabled: false`) и перезапустите `antiddos`.
2. Удалите добавленные для этого сайта `include` из Nginx либо восстановите
   резервные копии всех изменённых файлов. Если удаляете include вручную,
   удалите только строки и фрагменты AntiDDoS, сохранив остальные настройки
   сайта.
3. Проверьте конфигурацию. При ошибке верните последнюю рабочую копию и
   повторяйте проверку; не применяйте Nginx, пока `nginx -t` не завершится
   успешно.

```sh
sudo nginx -t
sudo systemctl reload nginx
```

4. Для полного удаления site-конфигурации через CLI уберите этот сайт из
   `soft_block.sites`. Если ни одно правило и ни один другой сайт больше не
   используют CAPTCHA, удалите объект `soft_block` и переключите режим на
   `dry_run` (либо оставьте `hybrid`, если другие правила используют разные
   действия). Сохраните копию JSON, перезапустите daemon и убедитесь, что
   конфигурация загрузилась без ошибок:

```sh
sudo cp -a /etc/antiddos/config.json /etc/antiddos/config.json.before-captcha-removal
sudoedit /etc/antiddos/config.json
sudo systemctl restart antiddos
```

5. Удалите каталог с preview-файлами только после того, как убедились, что
   конфигурация Nginx больше не включает его. Останавливайте checker только
   если ни один другой сайт его не использует:

```sh
# Укажите фактический каталог, показанный командой nginx-snippet
sudo rm -r /etc/nginx/snippets/antiddos-main
# Выполните из checkout релиза v0.8.23 после отключения всех сайтов
sudo bash scripts/install.sh --disable-soft-block --confirm-nginx-detached
```

Если нужен только откат Nginx после неудачной проверки, восстановите backup,
повторно проверьте и примените прежнюю конфигурацию:

```sh
sudo nginx -t
sudo systemctl reload nginx
```

Останавливайте `antiddos-challenge` только после того, как все использующие
его сайты отключены от checker. Не публикуйте полный вывод `nginx -T`: он может
содержать внутренние настройки и секреты.

## Дополнительно

- [Источники и правила](rules.md)
- [Quick Start](quick-start.md)
- [Docker](docker.md)
- [Пример конфигурации CAPTCHA](../../deploy/config.captcha.example.json)
