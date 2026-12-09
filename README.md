# antiddos

Linux service that analyzes Nginx access logs, records traffic and detections in SQLite, and can temporarily block client IPs through nftables or iptables+ipset.

## Документация пользователя

Инструкции для установки и повседневной настройки вынесены в [руководство пользователя](docs/user/README.md). Начните с [Quick Start для v0.8.23](docs/user/quick-start.md), затем выберите нужную тему:

- [Настройка CAPTCHA и soft-block](docs/user/captcha.md) — настройка через панель или CLI и подключение Nginx.
- [Источники и правила](docs/user/rules.md) — настройка обнаружения и режим наблюдения.
- [Обслуживание и диагностика](docs/user/maintenance.md) — службы, журналы, обновление и восстановление.
- [Запуск с Docker](docs/user/docker.md) — LogBan на хосте или в Compose рядом с Nginx.

Другие разделы руководства и статус документации перечислены в `docs/user/README.md`.

## Поддерживаемые ОС

- **Ubuntu Server 24.04.5 LTS (x86_64)** — основная поддерживаемая ОС.
- **Debian 13.8 (Trixie, x86_64)**.
- **AlmaLinux OS 9.9 (x86_64)** — поддержка с первого релиза с обновлённым установщиком.
- **CentOS Stream 10 (x86_64)** — поддержка с первого релиза с обновлённым установщиком.

## Quick start: чистый Ubuntu-сервер, SSH и dry-run

Первый запуск состоит из трёх действий. Штатный сервис применяет изменения,
сохранённые в UI, с коротким автоматическим перезапуском LogBan.

1. На удалённом сервере по SSH установить daemon и UI одной командой:

```shell
curl -fsSL https://raw.githubusercontent.com/it-nsk/antiddos/dev/scripts/install.sh -o /tmp/antiddos-install.sh && sudo bash /tmp/antiddos-install.sh --web
```

Установщик создаст системные сервисы, попросит пароль первого администратора
и запустит безопасный режим `dry_run`. На современных
systemd-хостах `--web` также устанавливает checker и nftables. Новый конфиг
ограничивает firewall-блокировки TCP-портами 80 и 443.

После проверки запуска можно зарегистрировать установку. Для этого введите
email и подтвердите отправку.
Установщик добавит домен, если его удастся однозначно определить по настроенным
журналам Nginx. Сервер `logban.itnsk.org` также увидит IP подключения.

Пустой email пропускает регистрацию. При запуске без терминала или с
`--no-start` регистрация пропускается автоматически. Если API недоступен,
установка всё равно считается завершённой. В итоговой сводке выводятся
результат регистрации, статусы служб, адрес панели, путь к конфигурации,
источники журналов, включённые правила и режим защиты. Чтобы отключить цвет,
задайте `NO_COLOR=1`.

2. На своём рабочем компьютере, не на сервере, открыть SSH-туннель и перейти
   на `http://127.0.0.1:65001`:

```shell
ssh -N -L 65001:127.0.0.1:8080 <ssh-user>@<server-address>
```

UI не доступен напрямую из интернета: открывайте его через SSH-туннель.
Держите SSH-команду запущенной, пока работаете в UI. Порт `65001` на вашем
компьютере перенаправляется на порт панели `8080` на сервере.

Проверьте список в **Источники логов**. Для недостающего журнала нажмите
**Добавить источник** и укажите имя, абсолютный путь и формат.
Доступны Nginx access, Nginx error, OpenSSH auth.log и
UFW/kernel netfilter. При сохранении daemon сам проверяет существование файла и
право чтения. Для нового источника UI одновременно создаёт безопасное базовое
правило с действием `dry_run`:

| Формат | Автоматическое базовое правило |
| --- | --- |
| Nginx access | 10 запросов к `/` от IP за 5 секунд |
| Nginx error | 5 ошибок Basic Auth от IP за минуту |
| OpenSSH auth.log | 5 неуспешных входов от IP за минуту |
| UFW/kernel netfilter | 8 уникальных портов от IP за 30 секунд |

Дополнительные правила (`.env`, admin scan, SQLi, invalid SSH users, уникальные
URL) добавляются там же из готовых пресетов.

3. Сохранить настройки в UI и дождаться сообщения «Настройки применены».
   **Обзор трафика** показывает данные каждого источника, а **Срабатывания
   и блокировки** — совпавшие правила. По умолчанию новые правила работают
   в режиме наблюдения.


The log-to-rule mapping is:

| Source | Preset | Initial signal |
| --- | --- | --- |
| Nginx access | `web-home-burst` | 10 `GET /` from one IP in 5 seconds |
| Nginx access | `web-sensitive` | `.env`, `.git`, `.aws`, `/etc/passwd`, `/proc/self` once |
| Nginx access | `web-admin-probe` | 10 admin/login paths from one IP in 60 seconds |
| Nginx access | `web-sqli-query` | basic SQLi expression in query string once |
| Nginx error | `nginx-basic-auth` | 5 Basic Auth failures from one IP in 60 seconds |
| `auth.log` | `ssh-password` / `ssh-invalid-user` | failed passwords / invalid SSH users from one IP |
| UFW or kernel log | `port-scan` | 8 distinct TCP/UDP destination ports from one IP in 30 seconds |

These are observations mapped to MITRE ATT&CK techniques; the thresholds are
safe starting hypotheses, not universal constants. Run them in `dry_run` for
24--72 hours, investigate detections, whitelist known monitors/proxies, then
adjust windows and thresholds. CAPTCHA and nftables are a separate explicit
rollout and require no Nginx change during this monitoring phase.

### Автопоиск журналов Nginx и SSH при установке

При первой установке LogBan читает конфигурацию через `nginx -T` с учётом
`include` и наследования настроек. Установщик проверяет формат, чтение файла
и возможность следить за его каталогом от имени `antiddos`. Для штатных
журналов AlmaLinux в `/var/log/nginx` он настраивает ACL для `antiddos`,
включая чтение файлов, созданных при ротации. Если нужной утилиты нет,
установщик пытается добавить пакет через системный менеджер пакетов.

В `/etc/antiddos/config.json` каждый найденный и проверенный access- или
error-лог добавляется один раз. Для него включается базовое правило
наблюдения в `dry_run`. Источники и правила видны в панели.

Для SSH установщик проверяет `/var/log/auth.log` и `/var/log/secure`. Приоритет
получает файл с недавними записями OpenSSH, включая успешные входы. Если таких
записей в выборке нет, используется первый подходящий syslog-файл. Для него
включается правило `ssh-password-…`
на пять записей об отказе аутентификации с одного IP за минуту. Нестандартный
путь можно задать при первой установке через `--ssh-log-file /путь/к/auth.log`.
Пользователю `antiddos` нужен доступ на чтение файла и на чтение и проход по
его каталогу. При ротации daemon повторяет открытие нового файла в течение
короткого окна, поэтому права на чтение должны быть заданы и для новых
файлов. Если OpenSSH пишет только в journald, настройте запись в syslog-файл.

Строки `[OK] SSH` и `[RULE]` показывают выбранный журнал и включённое правило.
При `[SKIP] SSH` проверьте указанный путь и права. Если журнал пока пуст,
источник можно подключить, а срабатывания появятся после новых записей.

Повторная установка сохраняет существующий конфиг. Для ручного выбора одного
combined access-лога при первой установке используйте `--log-file /путь/к/access.log`
вместо автопоиска. Установщик ждёт подтверждения запуска daemon после открытия
журналов. При ошибке он выводит причину и подсказку. Для подготовки файлов
установки с последующей ручной настройкой используйте `--no-start`.

Проверить, какие файлы открыл daemon, можно по журналу службы.

```shell
sudo journalctl -u antiddos.service -n 50 --no-pager
```

Автопоиск доступен в релизах с поддержкой обнаружения и в рабочей копии после
сборки через `sudo bash scripts/install.sh --local --web`.

### LogBan на хосте, Nginx в Docker

В [примере Docker Compose](examples/docker-nginx-host/compose.yaml) Nginx
записывает журналы в файлы. LogBan запускается на Linux-хосте через systemd.

| Журнал | В контейнере Nginx | На хосте Linux |
|---|---|---|
| Access | `/var/log/nginx/access.log` | `/srv/logban/nginx-logs/access.log` |
| Error | `/var/log/nginx/error.log` | `/srv/logban/nginx-logs/error.log` |

На тестовом хосте с Docker Compose, из корня репозитория:

```shell
sudo install -d -m 0755 /srv/logban/nginx-logs
sudo docker compose -f examples/docker-nginx-host/compose.yaml up -d
curl -fsS --retry 5 --retry-all-errors --retry-delay 1 --max-time 3 http://127.0.0.1:18080/
```

На минимальной CentOS Stream 10 стандартной конфигурации Docker может
понадобиться пакет `iptables-nft`.

При первой установке автообнаружение использует `nginx -T` на хосте. Если
доступных журналов нет, установщик завершится с подсказкой. Для одного
access-журнала формата combined передайте `--log-file /srv/logban/nginx-logs/access.log`.
Для двух журналов укажите пути хоста в `log_sources` файла `/etc/antiddos/config.json`.

Для двух журналов на чистом тестовом хосте установите файлы и учётную запись
службы, затем подключите [пример конфигурации](examples/docker-nginx-host/logban.config.json).
На уже настроенном хосте добавьте источники и правила к действующему конфигу.

```shell
sudo bash scripts/install.sh --web --no-start
sudo install -o root -g antiddos -m 0640 examples/docker-nginx-host/logban.config.json /etc/antiddos/config.json
sudo setfacl -m u:antiddos:rx,d:u:antiddos:r-- /srv/logban/nginx-logs
sudo setfacl -m u:antiddos:r-- /srv/logban/nginx-logs/{access,error}.log
sudo bash scripts/install.sh --web
```

Для `setfacl` нужен пакет `acl`. При именованных источниках в
`/etc/default/antiddos` не должно быть активного `ANTIDDOS_LOG_FILE`.
Установщик добавляет справку о путях Docker в итог, если на хосте активна служба `docker.service`.
В примере включён режим `dry_run`. Для проверки отправьте 10 запросов к `/`
за 5 секунд и запрос к отсутствующему файлу. В `journalctl -u antiddos.service`
появятся срабатывания правил `docker-nginx-access-burst` и `docker-nginx-error-probe`.

### LogBan и Nginx в Docker

Профиль `container-logban` запускает LogBan в режиме `dry_run` на Linux amd64.
Nginx пишет в тот же каталог хоста, который LogBan подключает только для чтения.
При подключении существующих журналов дайте пользователю контейнера (UID `10001`)
право читать файлы и проходить по пути к ним. Новые файлы после ротации должны
сохранять доступ на чтение для этого пользователя.

| Журнал | В Nginx | На хосте | В LogBan |
|---|---|---|---|
| Access | `/var/log/nginx/access.log` | `/srv/logban/nginx-logs/access.log` | `/logs/nginx/access.log` |
| Error | `/var/log/nginx/error.log` | `/srv/logban/nginx-logs/error.log` | `/logs/nginx/error.log` |

Compose запускает `antiddos run` напрямую. Пути внутри контейнера задаются
в `log_sources` файла [logban.container.json](examples/docker-nginx-host/logban.container.json),
который подключается как `/etc/antiddos/config.json`. База
`/var/lib/antiddos/antiddos.sqlite` хранится в отдельном томе `logban-data`.

```shell
sudo install -d -m 0755 /srv/logban/nginx-logs
cd examples/docker-nginx-host
sudo docker compose --profile container-logban build --build-arg LOGBAN_VERSION=v0.8.23 logban
sudo docker compose --profile container-logban up -d --wait
```

В `Dockerfile.logban` по умолчанию задан более старый тег `v0.8.15`; для
установки именно v0.8.23 передайте build argument, как в команде выше. Подробные
шаги и второй вариант размещения описаны в [руководстве пользователя](docs/user/docker.md).

Для проверки отправьте 10 запросов к `/` за 5 секунд и запрос к отсутствующему
файлу. `sudo docker compose logs logban` покажет срабатывания по обоим журналам.

<a id="nginx-custom-log-format"></a>
### Как найти `log_format` для Nginx custom access

Сначала найдите `access_log` нужного сайта и имя формата после пути:

```shell
sudo nginx -T 2>/dev/null | grep -nE '^[[:space:]]*(server_name|access_log|log_format)[[:space:]]'
```

Например, запись `access_log /var/log/nginx/site.log main;` использует формат
`main`. В том же выводе найдите начинающуюся с `log_format main` директиву и
целиком вставьте её в поле **Формат Nginx**, включая имя и завершающую `;`:

```nginx
log_format main '$remote_addr [$time_local] "$request" $status $body_bytes_sent';
```

Это именно директива из конфигурации Nginx, а не строка из файла журнала. Формат
должен содержать `$remote_addr`, время, `$status` и `$request` (либо отдельно
метод и URI). Если у `access_log` после пути нет имени, выберите в UI
**Nginx combined access** — поле формата заполнять не нужно.

<a id="nftables-blocking-setup"></a>
### Как включить реальные блокировки через nftables

Переходите к блокировкам только после 24–72 часов проверки правил в `dry_run`:

1. Проверьте, что в access log записан настоящий IP посетителя. Если перед
   Nginx стоит CDN или reverse proxy, сначала настройте real IP, иначе можно
   заблокировать адрес прокси сразу для всего сервера.

2. Добавьте свои адреса, мониторинг и доверенные сети в глобальный или
   относящийся к правилу whitelist в UI.

3. В UI назначьте действие **nftables** только проверенному правилу,
   подтвердите включение и сохраните. Quick Start подготавливает backend
   и на новых установках ограничивает его TCP-портами 80 и 443. На существующей
   установке проверьте `block_tcp_ports` перед включением. Для настроенного
   вручную systemd-сервиса следуйте подсказке о применении в интерфейсе.
4. После появления тестового срабатывания проверьте запись в LogBan и
   `sudo nft list table inet antiddos`. AntiDDoS управляет своей таблицей
   `inet antiddos`. Установленная служба уже имеет необходимые права.

Для отключения верните правилу действие **Наблюдение** и сохраните. Один адрес
можно снять командой `sudo /usr/local/bin/antiddos unblock IP`.


<a id="iptables-ipset-blocking-setup"></a>
### Блокировки через iptables + ipset (CentOS 7)

Для CentOS 7 используйте backend `iptables`: он требует `iptables`, `ip6tables`
и `ipset` (пакеты обычно называются `iptables` и `ipset`). Сначала оставьте
правила в `dry_run` на 24–72 часа и обязательно задайте
`"block_tcp_ports": [80, 443]`, чтобы не заблокировать SSH или иной трафик
хоста. Установите зависимости командой `sudo yum install -y iptables ipset`,
затем установите `"block_mode": "iptables"` и перезапустите службу.

AntiDDoS создаёт только свои sets `antiddos_blocked_ipv4` и
`antiddos_blocked_ipv6`; адреса в них имеют TTL. В `INPUT` и `FORWARD` она
добавляет только правила с комментарием `antiddos-managed`, не очищая чужие
цепочки, правила или ipset. Перед включением всё равно проверьте реальный IP в
Nginx и собственный firewall (`sudo iptables -S`, `sudo ipset list`).

<a id="soft-block-captcha-setup"></a>
### Как подключить Soft-block CAPTCHA

При первой установке Quick Start готовит CAPTCHA автоматически для одного
однозначного HTTPS-vhost Nginx с точным hostname и `location = /` с
`proxy_pass`. Установщик сохраняет исходные файлы в
`/etc/nginx/antiddos-quickstart`, добавляет отдельный CAPTCHA access log только в защищённый маршрут, проверяет
`nginx -t` и перезапускает Nginx для доступа worker к сокету checker.
Если конфигурация подходит, в UI появится правило `captcha-homepage`
с действием «Наблюдение». После проверки IP и срабатываний выберите
«Проверка CAPTCHA» и сохраните правило.

Для отключения верните правилу «Наблюдение» и дождитесь применения в UI.
Чтобы снять интеграцию со всего сайта, восстановите файлы по
`/etc/nginx/antiddos-quickstart/backup-paths.txt` с учётом последующих правок,
выполните `nginx -t` и перезагрузите Nginx. Затем можно удалить тестовый источник
и сайт из конфигурации LogBan.

Quick Start оставляет бизнес-журнал без изменений и подключает CAPTCHA только к защищённому маршруту. Для существующих и более сложных vhost используется ручное подключение ниже.
Установка checker сама по себе сохраняет текущие журналы и конфигурацию Nginx.
Для основного домена с множеством поддоменов см. [CAPTCHA для сайта с поддоменами](docs/captcha-subdomains.md): там описаны выбор группы хостов, изоляция допуска и обновление snippets.

CAPTCHA требует checker и небольших include-файлов Nginx. Делайте это после
проверки правил в `dry_run`:

1. Установите checker той же командой установки, добавив `--soft-block`:

   ```shell
   sudo bash /tmp/antiddos-install.sh --web --soft-block
   ```

2. В `/etc/antiddos/config.json` добавьте `soft_block.sites`: задайте короткий
   ID сайта, его домены и источник отдельного access log. Пример конфигурации
   находится ниже в разделе **CAPTCHA: мягкий уровень для одного сайта**.

3. Создайте Nginx snippets для ID сайта (здесь он называется `site`):

   ```shell
   sudo /usr/local/bin/antiddos nginx-snippet \
     --config /etc/antiddos/config.json \
     --site site \
     --output /etc/nginx/snippets/antiddos-site \
     --write
   sudo less /etc/nginx/snippets/antiddos-site/README.txt
   ```

   Сгенерированный `README.txt` перечисляет точные `include` для `http`,
   `server` и существующего `proxy` либо `fastcgi` location. Не подключайте
   одновременно proxy и FastCGI snippet в один location.

4. Узнайте worker user Nginx и добавьте его в группу checker. На Ubuntu обычно
   это `www-data`:

   ```shell
   ps -eo user,group,comm,args | awk '$3 == "nginx" && /worker process/ {print $1, $2}'
   sudo usermod -a -G antiddos-check www-data
   ```

5. Проверьте конфигурацию, перезапустите Nginx для применения новой группы и
   запустите службы:

   ```shell
   sudo nginx -t
   sudo systemctl restart nginx antiddos antiddos-challenge
   sudo /usr/local/bin/antiddos soft-block doctor \
     --config /etc/antiddos/config.json --site site
   ```

После успешного `doctor` можно выбрать режим **Soft-block с CAPTCHA** или
назначить `soft_block` отдельному правилу в hybrid-режиме. Без этого подключения
оставьте режим `dry_run`.

Дополнительные инструкции по эксплуатации и изолированному тестированию CAPTCHA
см. в [руководстве администратора](docs/soft-block-operations.md) и
[руководстве разработчика](docs/soft-block-development.md).

### Как строка лога становится detection

AntiDDoS не обрабатывает только `GET /`. Каждый parser приводит строку своего
журнала к одному событию: `timestamp`, `source`, `IP`, нормализованный `path`,
а при наличии -- `method`, `query`, HTTP status и destination port. Правило
выбирает эти поля, а не исходный текст лога.

| Исходная строка | Нормализованное событие | Что означает правило |
| --- | --- | --- |
| `"GET /.env HTTP/1.1" 404 ...` в Nginx access | IP, `GET`, path `/.env` | `web-sensitive`: одно совпадение. Это типичный web wordlist/vulnerability scan (MITRE T1595). |
| `"GET /?id=1+union+select..."` | IP, path `/`, query `id=...` | `web-sqli-query`: сигнатура в query, одно совпадение. Это попытка атаки на public-facing application (T1190). |
| `user "admin": password mismatch, client: 203.0.113.7` в Nginx error | IP `203.0.113.7`, path `/auth/basic/failure` | `nginx-basic-auth`: 5 отказов за минуту -- подбор Basic Auth. |
| `Failed password for root from 203.0.113.7 ...` в `auth.log` | IP `203.0.113.7`, path `/ssh/failed` | `ssh-password`: 5 отказов за минуту -- SSH brute force (T1110). |
| `Failed password for invalid user admin from 203.0.113.7 ...` | IP `203.0.113.7`, path `/ssh/invalid-user` | `ssh-invalid-user`: 3 события за минуту -- разведка имён SSH-аккаунтов. |
| `SRC=203.0.113.7 PROTO=TCP DPT=3306` в UFW/kernel log | IP `203.0.113.7`, path `/port/tcp/3306`, port `3306` | `port-scan`: 8 **разных** портов за 30 секунд -- network service discovery (T1046). |

Базовый установочный `config.example.json` сразу содержит один именованный
источник Nginx access log и три web-пресета: `web-sensitive`, `web-home-burst` и
`web-sqli-query`. Все они выключены (`enabled: false`) и работают в безопасном
режиме `dry_run`. После установки администратор может указать фактический путь и
формат источника, включить нужные правила и изменить их параметры в UI.
Дополнительный `config.security.example.json` содержит расширенный набор
источников и правил для ручной настройки.

### Примеры режимов конфигурации

<details>
<summary><strong>1. Обычный dry-run: безопасный первый запуск</strong></summary>

Это единственный режим, который включается по умолчанию. Detection записывается
в SQLite, журнал и UI; клиент, Nginx и firewall не меняются.

```json
{
  "block_mode": "dry_run",
  "log_sources": {
    "web_access": {"path": "/var/log/nginx/site_access.log", "format": "nginx_combined"},
    "ssh_auth": {"path": "/var/log/auth.log", "format": "syslog_sshd"},
    "netfilter": {"path": "/var/log/ufw.log", "format": "netfilter_log"}
  },
  "engine": {"rules": [
    {"id":"home-burst","enabled":true,"type":"rate","action":"dry_run","log_source":"web_access","path_regex":"^/$","window":"5s","threshold":10,"group_by":"ip"},
    {"id":"ssh-password","enabled":false,"type":"rate","action":"dry_run","log_source":"ssh_auth","path_regex":"^/ssh/failed$","window":"60s","threshold":5,"group_by":"ip"},
    {"id":"port-scan","enabled":false,"type":"cardinality","unique_by":"destination_port","action":"dry_run","log_source":"netfilter","path_regex":"^/port/(?:tcp|udp)/[0-9]{1,5}$","window":"30s","threshold":8,"group_by":"ip"}
  ]}
}
```

Сначала включаются только те источники, чьи файлы реально есть и читаются
пользователем `antiddos`. После сохранения нужен только
`sudo systemctl restart antiddos`.
</details>

<details>
<summary><strong>2. Точечный nftables-ban для подтверждённого правила</strong></summary>

Не включать до dry-run калибровки. В `hybrid` можно сделать ровно одно правило
жёстким, а остальные оставить наблюдением. Ban действует на IP всего сервера на
настроенных портах, а не только на один virtual host.

```json
{
  "block_mode": "hybrid",
  "block_duration": "5m",
  "block_tcp_ports": [80, 443],
  "engine": {"rules": [
    {"id":"web-sensitive-audit","enabled":true,"type":"signature","action":"dry_run","log_source":"web_access","path_regex":"(?i)(?:^|/)(?:\\.env|\\.git|etc/passwd)","window":"1s","threshold":1,"group_by":"ip"},
    {"id":"confirmed-hard-burst","enabled":false,"type":"rate","action":"nftables","log_source":"web_access","path_regex":"^/$","window":"1s","threshold":50,"group_by":"ip"}
  ]}
}
```

Перед включением `confirmed-hard-burst` надо проверить whitelist мониторингов,
выполнить `sudo nft list ruleset`, а после -- `sudo systemctl restart antiddos`.
</details>

<details>
<summary><strong>3. CAPTCHA: мягкий уровень для одного сайта</strong></summary>

Это HTTP-only механизм. До смены JSON необходимо установить checker
`sudo bash /tmp/antiddos-install.sh --soft-block`, создать dedicated access log
сайта и подключить сгенерированные Nginx snippets. Для этого требуется ручная
проверка `nginx -t` и reload Nginx; на обычный dry-run это не влияет.

```json
{
  "block_mode": "hybrid",
  "soft_block": {
    "cookie_ttl": "30m",
    "sites": {
      "site": {"hosts": ["example.org"], "log_sources": ["site_access"]}
    }
  },
  "engine": {"rules": [
    {"id":"captcha-level","enabled":false,"type":"rate","action":"soft_block","log_source":"site_access","path_regex":"^/$","window":"10s","threshold":8,"group_by":"ip"}
  ]}
}
```

При пороге daemon создаёт решение для `site` и передаёт его checker через
приватный Unix socket. Nginx делает внутренний `auth_request` checker-у; тот
показывает ALTCHA и после успешного решения отдаёт подписанную cookie. Cookie
пропускает пользователя до `cookie_ttl`. Без рабочего checker/socket Nginx
работает fail-open, а не ломает сайт.
</details>

<details>
<summary><strong>4. Два уровня: CAPTCHA, затем nftables</strong></summary>

В одном `hybrid` конфиге два независимых правила смотрят на один access log:
медленная аномалия ведёт на CAPTCHA, резкий burst -- в firewall. При совпадении
обоих firewall имеет практический приоритет, пока не истечёт его TTL.

```json
{
  "block_mode": "hybrid",
  "engine": {"rules": [
    {"id":"soft-level","enabled":false,"type":"rate","action":"soft_block","log_source":"site_access","path_regex":"^/$","window":"10s","threshold":8,"group_by":"ip"},
    {"id":"hard-level","enabled":false,"type":"rate","action":"nftables","log_source":"site_access","path_regex":"^/$","window":"1s","threshold":50,"group_by":"ip"}
  ]}
}
```

Для этого примера нужны одновременно подготовленные `soft_block.sites`, checker,
Nginx snippets и `block_tcp_ports`. Начинать следует с обоих правил в
`action: dry_run` или `enabled: false`, затем включать по одному.
</details>

To change settings, edit `/etc/antiddos/config.json` and restart the service:

```shell
sudoedit /etc/antiddos/config.json
sudo systemctl restart antiddos
```

### Optional web interface

The Quick Start command above installs the GUI and creates its first administrator. To enable it after installing the daemon without `--web`, rerun the installer with `--web`. The GUI listens on `127.0.0.1:8080` by default; open it on the server or create an SSH tunnel from your computer:

```shell
sudo bash /tmp/antiddos-install.sh --web
# On your computer, in a separate terminal:
ssh -N -L 65001:127.0.0.1:8080 <ssh-user>@<server-address>
# Then open http://127.0.0.1:65001 in your computer's browser
```

Replace `<ssh-user>` and `<server-address>` with your server's SSH login and hostname or IP. Keep the SSH command running while using the GUI. The installer prints these steps after a successful web install.

On a fresh GUI install, the installer creates login `admin` and securely prompts for its password. There is no public registration or default password. User records and sessions are stored in `/var/lib/antiddos-web/users.sqlite`. The GUI shows traffic graphs, detections, active blocks, all configured log sources, and lets an `admin` edit each rule's `path_regex` and whitelist, the global whitelist, and the `dry_run`/`nftables` mode. Enabling real blocking requires explicit confirmation. A `viewer` can only view data. Edits are validated and saved to `/etc/antiddos/config.json`; restart `antiddos` to apply them. The GUI does not restart systemd services. The overview keeps the combined charts and, for multiple logs, provides collapsible per-source charts; per-source history starts after upgrading because older samples were stored only as a combined total. Detection rows show their source log. Manage additional accounts locally:

```shell
sudo -u antiddos-web /usr/local/bin/antiddos user add --role viewer operator
sudo -u antiddos-web /usr/local/bin/antiddos user list
sudo -u antiddos-web /usr/local/bin/antiddos user password operator
sudo -u antiddos-web /usr/local/bin/antiddos user delete operator
```

To test the GUI on a development checkout, build its embedded assets and run the browser tests:

```shell
cd /www/antiddos
npm --prefix web ci
npm --prefix web run test:e2e
go test ./cmd/... ./internal/...
go test -race ./cmd/... ./internal/...
go vet ./cmd/... ./internal/...
```

To open the GUI locally with isolated synthetic logs, statistics, and users (no `sudo` and no system service):

```shell
npm --prefix web run build
cd web
node tests/serve.mjs
```

Open `http://127.0.0.1:18082` and sign in as `admin` with the test-only password `test-only-long-password`. The fixture has two log sources and separate rule whitelists. Stop it with `Ctrl+C`. To view the browser-test report, from `web/` run `npx playwright show-report ../runtime/web-e2e/report`.

To install the current checkout on a Linux test server as real systemd services, first build the UI and binary, then run the installer locally. It preserves `/etc/antiddos/config.json`, installs both units, creates the web account, and prompts for the first admin password:

```shell
npm --prefix web run build && go build -o antiddos ./cmd/antiddos
sudo bash scripts/install.sh --local --web
```

The installer prints the GUI URL and SSH tunnel command. After changing rules or block mode in the GUI, restart only the daemon with `sudo systemctl restart antiddos`; the GUI service stays up.

For a manual server test, sign in as `admin`. Check **Overview** for traffic graphs and configured log sources; **Detections** for recent detections and active blocks; **Rules and filters** for each rule's path expression and whitelist. Change a rule expression to `^/login$`, add a documentation IP such as `192.0.2.10`, save, and confirm the page says a daemon restart is required. Restart with `sudo systemctl restart antiddos`, reload the page, and confirm the saved values remain. Add a `viewer` with the CLI and sign in as that user: the data remains visible, while rule editing and the Users page are unavailable. Changing a user's password with the CLI revokes that user's existing sessions.

For remote access, keep the GUI bound to loopback and use `ssh -L 65001:127.0.0.1:8080 user@server`. Open `http://127.0.0.1:65001` locally. A public deployment should use a dedicated HTTPS virtual host in the existing reverse proxy; set its exact URL as `ANTIDDOS_WEB_ORIGIN` in `/etc/default/antiddos-web`, then restart `antiddos-web`. The web service has no firewall capability and talks to the daemon through a restricted Unix socket that exposes statistics and validated rule/whitelist edits.

The default config watches one access log. For multiple logs, use `log_sources` and bind each rule to a source with `log_source` (example below).

For a safe multi-source security starting point, use
[`deploy/config.security.example.json`](deploy/config.security.example.json) and the
Russian [installation and first-run guide](docs/first-run-security-presets.md).
The installer also places this profile at
`/etc/antiddos/config.security.example.json` without replacing the active config.

<details>
<summary>Find the right Nginx access log and its format</summary>

```shell
sudo nginx -T 2>/dev/null | grep -nE '^[[:space:]]*(server_name|log_format|access_log|error_log)'
```

Match the `access_log` directive to the site's `server_name`. Supported inputs are
Nginx access logs (`nginx_combined`, `nginx_custom`), Nginx errors
(`nginx_error`), OpenSSH authentication logs (`syslog_sshd`), and kernel/UFW
netfilter records (`netfilter_log`). If an Nginx access directive does not name a
format, Nginx uses `combined`. For a custom format, copy its complete `log_format`
directive into the matching source's `log_format` setting. AntiDDoS does not read
or modify `nginx.conf`.

</details>

## Архитектура решения

```mermaid
flowchart TB
    Config["Config<br/>/etc/antiddos/config.json"]
    Reader["Log reader<br/>читает строки журналов"]
    Parser["Parser<br/>создаёт Event по строке лога"]
    Event["Event<br/>IP, URL, статус, время, источник"]
    Engine["Detection engine<br/>проверяет Event по правилам"]
    Detection["Detection<br/>зафиксированное нарушение"]
    Policy["Block policy<br/>whitelist, валидность IP, TTL"]
    Manager["Block manager<br/>применяет блок, сохраняет lease,<br/>восстанавливает после перезапуска"]
    Router["Action router<br/>выбирает backend для правила"]
    NFT["NFTables"]
    IPT["IPTables + IPSet"]
    Soft["Soft-block<br/>CAPTCHA"]

    Metrics["Metrics collector<br/>15-секундные срезы статистики"]
    Store["SQLite Store<br/>запись и миграции"]
    DB[("antiddos.sqlite")]
    DBReader["SQLite Reader<br/>чтение для UI и monitor"]
    Web["Web UI / monitor"]
    ConfigService["Config service<br/>читает и изменяет конфиг"]

    Config --> Reader
    Config --> Engine
    Reader --> Parser
    Parser --> Event
    Event --> Engine
    Engine --> Detection
    Detection --> Policy
    Policy --> Manager
    Manager --> Router
    Router --> NFT
    Router --> IPT
    Router --> Soft

    Event --> Metrics
    Metrics --> Store
    Engine --> Store
    Manager --> Store
    Store --> DB
    DB --> DBReader
    DBReader --> Web

    Web --> ConfigService
    ConfigService --> Config
```

## Configuration

The installed file is `/etc/antiddos/config.json`; the template is [`deploy/config.example.json`](deploy/config.example.json). A one-log configuration uses `log_file`. For several logs, use `log_sources` instead; do not combine the two forms.

Example with two access logs, two parsers, per-rule URL patterns, and rule-level whitelists:

```json
{
  "log_sources": {
    "main_site": {
      "path": "/var/log/nginx/site_access.log",
      "format": "nginx_custom",
      "log_format": "log_format antiddos '$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"';"
    },
    "admin_site": "/var/log/nginx/admin_access.log"
  },
  "database_path": "/var/lib/antiddos/antiddos.sqlite",
  "start_position": "end",
  "block_mode": "dry_run",
  "block_duration": "1m",
  "block_tcp_ports": [80, 443],
  "engine": {
    "ignore_ips": [],
    "rules": [
      {
        "id": "web-homepage",
        "log_source": "main_site",
        "path_regex": "^/$",
        "window": "5s",
        "threshold": 5,
        "group_by": "ip",
        "ignore_ips": ["192.0.2.10"]
      },
      {
        "id": "inside-login",
        "log_source": "admin_site",
        "path_regex": "^/login$",
        "window": "10s",
        "threshold": 5,
        "group_by": "ip",
        "ignore_ips": ["198.51.100.7"]
      }
    ]
  }
}
```

`192.0.2.10` and `198.51.100.7` are documentation-only addresses. Replace them with trusted client IPs visible in the Nginx log, or remove them. The global `engine.ignore_ips` applies to all rules; a rule's `ignore_ips` applies only to that rule. Whitelisted requests remain in traffic statistics but do not enter that rule's detection window.

The paths and URL patterns above are examples. Confirm the log paths and `log_format` in your Nginx config, and set each `path_regex` to a path that the corresponding site actually serves. The parser checks the URL path without query parameters. Multiple rules can use one source; each input line is read and parsed once, then evaluated against that source's rules.

<details>
<summary>Config fields and behavior</summary>

| Field | Meaning |
| --- | --- |
| `log_file` | One Nginx access log; uses `nginx_combined`. |
| `log_sources` | Named log files. A value can be a path string or an object with `path`, `format`, and, for custom logs, `log_format`. |
| `log_source` | Source name a rule evaluates. Required when `log_sources` has multiple entries. |
| `path_regex` | Regular expression matched against the URL path, without query parameters. |
| `window`, `threshold` | Detection occurs on every matching request when the count in the sliding window reaches the threshold. |
| `group_by` | One field: `ip`, `user_agent`, `method`, `path`, or `status`. Only `ip` rules can block. |
| `ignore_ips` | IPv4/IPv6 addresses or CIDR networks. Supports a global list and per-rule lists. |
| `start_position` | `end` processes new lines; `beginning` reads the existing log from the start. |

`nginx_custom` requires `$remote_addr`, a timestamp (`$time_local`, `$time_iso8601`, or `$msec`), `$status`, and either `$request` or `$request_method` with `$uri`/`$request_uri`. The directive is compiled once at startup. The service account must be able to read every configured log. `monitor` shows all source names and paths.

After switching to `log_sources`, remove any active `ANTIDDOS_LOG_FILE` override from `/etc/default/antiddos`. Restart the daemon after config changes.

</details>

## Observe or block

`dry_run` is the default: detections are recorded and logged, but the firewall is unchanged. To enable real blocking, install `nftables` and set `block_mode` to `nftables`, or install `iptables`/`ipset` and set it to `iptables` (the CentOS 7-compatible backend), then restart `antiddos`. `block_duration` accepts whole minutes from `1m` to `60m`. Repeated detections do not extend an active block.

`hybrid` gives every rule an independent `action`: `dry_run`, `soft_block`, `nftables`, `iptables`, or `custom`. A site can therefore use two enforcement levels, another log source can be observation-only, and a third can use only firewall blocking in the same daemon. Every hybrid rule must set `action`; hybrid does not require all action types to be present. `soft_block`, `nftables`, and `iptables` require `group_by: "ip"`, while `dry_run` remains analytical and may use the other supported groupings. If soft and firewall rules both match, the firewall block takes practical precedence until it expires; their leases remain independent.

Firewall rules may override the global duration with `block_duration`, including a Go duration such as `90s`, `15m`, or `2h30m`. A rule can also enable progressive blocking with `repeat_block_multiplier` from 2 through 16 and `repeat_block_max_duration`. For example, a base duration of `2m`, multiplier `2`, and maximum `30m` gives `2m → 4m → 8m → 16m → 30m`; the series is reset after seven days without a block. A detection while the same IP is still actively blocked does not increase the series. `iptables`+`ipset` accepts at most `2147483s` (596ч 31м 23с); for a longer or permanent block select `nftables`. The `custom` action starts an absolute binary without a shell; only `{ip}` and `{duration}` placeholders are allowed and execution is limited to 15 seconds.

Outside `hybrid`, the global mode overrides the stored rule actions without deleting them: `dry_run` observes every rule, `soft_block` challenges every IP-grouped rule, and `nftables` or `iptables` firewall-block every IP-grouped rule. Returning to `hybrid` restores the per-rule choices.

`block_tcp_ports` limits blocking to TCP destination ports, for example `[80, 443]`. If omitted or empty, the address is blocked on all protocols and ports. For Docker traffic, the `forward` rule sees the container-side port after destination NAT. Blocking is server-wide, not limited to one Nginx site. Behind a proxy, make sure Nginx records the real client IP before enabling enforcement.

The systemd unit grants `CAP_NET_ADMIN` (Linux permission to manage host networking) to the launcher. `iptables` additionally needs `CAP_NET_RAW` because its ipset matcher resolves a set through a raw IPv4 socket. `launch` retains only the capabilities required by the effective backend and drops both for observe/soft-block mode. On systemd before v229 (including stock CentOS 7), the installer selects a hardened legacy unit running as root because those releases cannot pass ambient capabilities to the unprivileged daemon; it keeps group `antiddos` so the web-control socket remains available to the local web service. AntiDDoS creates its own `inet antiddos` table and does not flush other nftables tables; the iptables backend uses only its named ipsets and tagged rules. A firewall action selected by one site's log blocks the client IP on the configured server ports, not only on that virtual host.

<details>
<summary>Monitor, unblock, and service commands</summary>

```shell
# Live monitor; defaults to 20 rows per section
sudo -u antiddos /usr/local/bin/antiddos monitor

# Show up to 100 rows per section; refresh remains every two seconds
sudo -u antiddos /usr/local/bin/antiddos monitor --limit 100

# One snapshot
sudo -u antiddos /usr/local/bin/antiddos monitor --once --limit 5

# Remove one active firewall block
sudo -u antiddos /usr/local/bin/antiddos unblock 203.0.113.10

# Control the background service
sudo systemctl stop antiddos
sudo systemctl start antiddos
sudo systemctl restart antiddos
```

`unblock` accepts one IPv4 or IPv6 address. The CLI asks the running daemon over `/run/antiddos/control.sock` to change the configured firewall backend; the CLI itself has no firewall capability.

</details>

## Historical log analysis

### Короткий сценарий после настройки

После того как источник и правила уже настроены, исторический анализ не требует
изменения конфига и не требует остановки сервисов. Нужны только три известных
значения: имя источника из AntiDDoS, каталог с архивами и шаблон имён файлов.

Сначала посмотрите имя источника. В выводе будет строка вида
`web_access: /var/log/nginx/site_access.log`; в команду ниже подставляется
часть до двоеточия:

```shell
sudo -u antiddos /usr/local/bin/antiddos monitor --once
```

Перед большим запуском безопасно проверьте, что regex выбирает именно нужные
файлы. Эта команда только читает файлы: не открывает основную БД, не создаёт
срабатывания и ничего не блокирует. Для обычного Nginx access log замените
каталог и regex на свои:

```shell
sudo /usr/local/bin/antiddos history preview \
  --directory /srv/antiddos-history/nginx \
  --name-regex '^site_access\.log(?:\.[0-9]+(?:\.gz)?)?$'
```

Например, для `access.log`, `access.log.1` и `access.log.2.gz` нужен шаблон
`^access\.log(?:\.[0-9]+(?:\.gz)?)?$`. Для датированных файлов шаблон должен
описывать полное имя, например
`^site-access-[0-9]{4}-[0-9]{2}-[0-9]{2}\.log\.gz$`.

Если в `preview` перечислены только ожидаемые файлы, запускайте анализ. Меняются
только три выделенных значения: `--source`, `--directory` и `--name-regex`.
Остальную команду копируйте как есть:

```shell
sudo install -d -o root -g root -m 0700 /var/lib/antiddos-history/work
sudo /usr/local/bin/antiddos history run \
  --config /etc/antiddos/config.json \
  --source web_access \
  --directory /srv/antiddos-history/nginx \
  --name-regex '^site_access\.log(?:\.[0-9]+(?:\.gz)?)?$' \
  --work-directory /var/lib/antiddos-history/work \
  --allow-malformed 10
```

Regex проверяется только по имени файла и охватывает активный лог и числовые
ротации в plain text или gzip. `--source` можно опустить при единственном
источнике. Команда сама находит диапазон событий, сортирует архивы, применяет все
включённые правила, записывает traffic и detections в настроенную SQLite и
публикует их в dashboard. По умолчанию история работает как `dry_run`:
блокировки, CAPTCHA и уведомления не создаются. Для реальных firewall-блокировок
нужны оба явных флага `--apply-blocks --confirm-archive-blocks`; архивный детект
блокируется только пока не истёк его исходный срок, и только на оставшееся время.

Чтобы добавить текущий дописываемый лог к архивам, укажите
`--snapshot-current` и исключите активное имя из `--name-regex`. Команда откроет
активный `path` выбранного источника и потоково прочитает только байты, которые
существовали в момент запуска; дописанные позже строки не войдут. Отдельная копия
лога не создаётся. Если regex одновременно выберет этот же файл, запуск будет
отклонён, чтобы избежать двойной обработки.

Для обычной установки достаточно одной команды ниже: она берёт текущий
`/etc/antiddos/config.json`, последовательно обрабатывает все настроенные
источники, их активные логи и числовые ротации (`.1`, `.2.gz` и т. п.), а также
все включённые для каждого источника правила. По умолчанию это безопасный
исторический анализ: срабатывания и графики будут добавлены в dashboard, но
firewall, CAPTCHA и уведомления не затрагиваются.

```shell
sudo /usr/local/bin/antiddos history run \
  --snapshot-current
```

Для реальных блокировок по историческим событиям нужны оба явных флага
`--apply-blocks --confirm-archive-blocks`; добавляйте их только после проверки
результата в dashboard. Просроченный архивный детект не создаёт новую блокировку;
для неистёкшего используется оставшаяся часть срока, рассчитанная от времени события.

Не останавливайте `antiddos` или `antiddos-web` для этой команды. Чтение и
сортировка выполняются в изолированной SQLite в `--work-directory`; в основную
БД попадает только короткая финальная публикация. Если daemon в этот момент
пишет в SQLite, публикация ждёт до минуты. При ошибке изолированный результат
остаётся на диске и его можно опубликовать отдельной командой, не перечитывая
архивы. В этом случае CLI напечатает точные путь и `import`. Скопируйте их в
команду повтора:

```shell
sudo /usr/local/bin/antiddos history publish \
  --config /etc/antiddos/config.json \
  --database /путь/из/сообщения/result.sqlite \
  --confirm-import ID_из_сообщения
```

На загруженном production-сервере можно понизить приоритет анализа (он будет
работать медленнее): замените начало основной команды
`sudo /usr/local/bin/antiddos history run` на
`sudo nice -n 10 /usr/local/bin/antiddos history run`. Строки
`Read/sorted files` и `Analyzed` — это нормальный прогресс большого архива;
после последней строки `Analyzed` идёт финальная атомарная публикация.

Перед первым большим запуском убедитесь, что `/var/lib/antiddos-history/work`
существует на постоянном диске и в нём есть место для сортировки. Импорт сам
проверит свободное место до чтения логов и откажется, если его недостаточно.

Успешное завершение печатает `Historical analysis recorded` и точный период.
В UI выберите этот период в календаре — появятся графики traffic и
срабатывания. Без UI можно убедиться, что база читается и увидеть последние
интервалы/срабатывания:

```shell
sudo -u antiddos /usr/local/bin/antiddos monitor --once --limit 100
```

`history report` и `history detections` предназначены только для отдельного
файла, сохранённого через `history run --result /абсолютный/путь/result.sqlite`;
не передавайте им рабочую `/var/lib/antiddos/antiddos.sqlite`.

Повторная публикация того же результата не дублирует строки. Исправленный
результат с пересекающимся историческим периодом заменяет только прежний
исторический вклад, сохраняя live-данные.

<details>
<summary>Расширенные команды: нестандартный формат, раздельный импорт и каталог истории</summary>

`history preview` performs a read-only inventory of plain-text and gzip logs.
It does not open SQLite, run rules, publish detections, or invoke any blocking
action. The filename expression uses Go RE2 and is matched only against the
base filename; matching is not implicitly anchored.

```shell
# Numeric rotations are ordered oldest first: .10.gz, .2.gz, .1, current.
antiddos history preview \
  --directory /var/log/nginx \
  --name-regex '^site_access\.log(?:\.[0-9]+(?:\.gz)?)?$' \
  --format nginx_combined

# Legacy syslog records have no year or UTC offset, so both are mandatory.
antiddos history preview \
  --directory /var/log \
  --name-regex '^auth\.log(?:\.[0-9]+(?:\.gz)?)?$' \
  --format syslog_sshd \
  --timezone Asia/Novosibirsk \
  --syslog-year 2026
```

The command rejects symlinks and ZIP/other archive formats, streams gzip
instead of loading it into memory, and reports parsed, intentionally ignored,
and malformed lines,
per-file event ranges, out-of-order timestamps, adjacent overlaps, and read
errors. Resource limits are available through `--max-files`,
`--max-input-bytes`, `--max-expanded-bytes`, and `--max-line-bytes`.
Use `--order natural`, `lexical`, or `first-event`; the latter reads the
matched files and orders the preview by each file's first recognized event.
For dated names, use `--order filename-time` with `--filename-time-regex`
(exactly one capture group) and `--filename-time-layout`, for example
`^access-([0-9]{4}-[0-9]{2}-[0-9]{2})\\.log$` and `2006-01-02`.

Preview itself does not import or evaluate rules; use `history run` for the
complete configured-rule workflow.

`history import` is the next isolated CLI layer. It snapshots one configured
source and its enabled rules, globally sorts overlapping/out-of-order events
with bounded-memory disk chunks, and publishes a brand-new SQLite database:

```shell
antiddos history import \
  --config /etc/antiddos/config.json \
  --source web_access \
  --directory /srv/antiddos-history/nginx \
  --name-regex '^site_access\.log(?:\.[0-9]+(?:\.gz)?)?$' \
  --output /srv/antiddos-history/web.sqlite \
  --allow-malformed 4
```

Use `--from` and `--to` with RFC3339 timestamps to publish only the half-open
period `[from,to)`. Both flags are required together. The importer reads up to
the maximum selected rule window before `from` to warm engine state, but does
not publish warm-up traffic or detections. The result reports whether the
selected files reach the required warm-up boundary.

The output and temporary sort directory must have enough space for the SQLite
result and external-sort chunks. `--sort-memory-bytes` bounds a chunk in memory;
`--max-sort-bytes` and `--max-expanded-bytes` stop unexpectedly large input.
Malformed lines are fatal unless their exact reviewed maximum is supplied with
`--allow-malformed`. The output must not exist and cannot be the configured live
database. Import uses no action router, block manager, live checkpoint, firewall,
or soft-block component. It records a manifest and file SHA-256 fingerprints in
`history_imports`; cancellation or failure leaves no published database.

Inspect a completed isolated result without opening or modifying the configured
live database:

```shell
antiddos history report --database /srv/antiddos-history/web.sqlite
```

Before any future shared-history publication, compare two or more period-bound
results. This is read-only and refuses overlapping periods, incomplete warm-up,
different source IDs, or different analysis identities:

```shell
antiddos history preflight --database /srv/antiddos-history/part-a.sqlite \
  --database /srv/antiddos-history/part-b.sqlite
```

After preflight, register an eligible result in an explicitly separate catalog.
The catalog stores SHA-256 and ownership metadata only; it does not copy traffic
or detections into the live database and refuses period overlap atomically:

```shell
antiddos history catalog --catalog /srv/antiddos-history/catalog.sqlite \
  --database /srv/antiddos-history/part-a.sqlite
```

Read catalog ownership separately from the live dashboard. This reports only
registered historical periods for one logical source, including explicit gaps:

```shell
antiddos history catalog coverage --catalog /srv/antiddos-history/catalog.sqlite \
  --source web_access --from 2026-10-13T08:00:00+07:00 \
  --to 2026-10-13T09:00:00+07:00
```

Traffic and detection inspection remain read-only catalog commands; they verify
the registered isolated-result hash before reading it:

```shell
antiddos history catalog traffic --catalog /srv/antiddos-history/catalog.sqlite \
  --from 2026-10-13T08:00:00+07:00 --to 2026-10-13T09:00:00+07:00
antiddos history catalog detections --catalog /srv/antiddos-history/catalog.sqlite \
  --from 2026-10-13T08:00:00+07:00 --to 2026-10-13T09:00:00+07:00
```

To append a reviewed isolated result to the configured dashboard database, use
an explicit import-ID confirmation. Publication is atomic and idempotent; an
overlapping historical contribution is replaced by the new result, while live
rows without historical provenance are preserved. It copies historical traffic
and dry-run detections only—never block,
soft-block, notification, or action records:

```shell
antiddos history publish --config /etc/antiddos/config.json \
  --database /srv/antiddos-history/web.sqlite \
  --confirm-import IMPORT_ID_FROM_HISTORY_REPORT
```

Replacing catalog ownership is explicit and keeps the old isolated result on
disk for audit. The new period must overlap the named entry and retain the same
source and analysis identity:

```shell
antiddos history catalog --catalog /srv/antiddos-history/catalog.sqlite \
  --database /srv/antiddos-history/recomputed.sqlite \
  --replace-import OLD_IMPORT_ID
```

The lower-level `import`, `report`, `detections`, `preflight`, `catalog`, and
`publish` commands remain available for staged review and multi-part imports.

</details>

## Data and runtime

The daemon runs as the `antiddos` system user. Its main paths are:

| Item | Path |
| --- | --- |
| Config | `/etc/antiddos/config.json` |
| Binary | `/usr/local/bin/antiddos` |
| SQLite database | `/var/lib/antiddos/antiddos.sqlite` |
| systemd unit | `antiddos.service` |
| Web users and sessions | `/var/lib/antiddos-web/users.sqlite` |
| Optional web unit | `antiddos-web.service` |

SQLite contains `traffic_samples`, `detections`, and `active_blocks`. Traffic is aggregated into 15-second buckets and flushed every 15 seconds. Detection rows are written when thresholds are reached. For firewall modes, the managed AntiDDoS set/ipset is reconciled with SQLite at startup and in the background once a minute; firewall state is authoritative. The admin UI button or `sudo antiddos blocks reconcile` also restores detected SQLite-only bans into the managed firewall. Saving a whitelist in the UI immediately removes matching active bans from both places; other configuration changes still require a daemon restart.

To run the isolated real-firewall verification locally:

```sh
sudo bash tests/integration/firewall-reconcile/run.sh --output "$(mktemp -d /tmp/antiddos-firewall-reconcile.XXXXXX)"
```

## Development

### Soft-block CAPTCHA demo

Для демонстрации страницы ALTCHA локально откройте видимый Chrome:

```shell
bash tests/integration/softblock/demo.sh local
```

Страница работает только на loopback, использует временный самоподписанный сертификат и не делает внешних HTTP(S)-запросов. Дождитесь `Verified`, нажмите `Continue`, а после показа результата завершите демонстрацию через `Ctrl+C`. Для smoke-запуска без окна браузера используйте `SOFTBLOCK_DEMO_HEADLESS=1`.

Для демонстрации полного сценария на Debian VM (реальный Nginx → checker через Unix-сокет) используйте отдельный пустой каталог отчёта:

```shell
bash tests/integration/softblock/demo.sh vm --output runtime/softblock/demo-vm-$(date +%Y%m%d-%H%M%S)
```

Итоги будут в `progress.md` и `results.json` указанного каталога.

```shell
go test ./...
go test -race ./...
go vet ./...
go build ./cmd/antiddos
```

## Release

The GitHub Actions release workflow builds Linux amd64 archives for tags beginning with `v`. To install a specific release, pass `--version` to the installer, for example:

```shell
sudo bash /tmp/antiddos-install.sh --version v0.3.0
```

### Обновление работающей установки

Для обновления до нового тега достаточно запустить installer с номером тега:

```shell
curl -fsSL https://raw.githubusercontent.com/it-nsk/antiddos/vX.Y.Z/scripts/install.sh \
  -o /tmp/antiddos-install.sh
sudo bash /tmp/antiddos-install.sh --version vX.Y.Z
```

Installer заменяет `/usr/local/bin/antiddos` и systemd unit-файлы, затем
перезапускает `antiddos` и, если UI уже установлен, `antiddos-web`.
Содержимое следующих путей сохраняется:

- `/etc/antiddos/config.json` — источники, правила, whitelist и режим работы;
- `/var/lib/antiddos/antiddos.sqlite` — traffic, detections, блокировки и
  опубликованная история;
- `/var/lib/antiddos-web/users.sqlite` — пользователи и сессии UI;
- `/etc/antiddos-challenge/keys.json` — ключи CAPTCHA, если soft-block включён;
- каталог архивов и рабочая директория истории, например
  `/var/lib/antiddos-history`.

Перед обновлением не нужно удалять БД, конфиг или результаты истории. После
обновления проверьте сервисы:

```shell
sudo systemctl is-active antiddos antiddos-web
sudo -u antiddos /usr/local/bin/antiddos monitor --once
```
