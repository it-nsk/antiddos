# AntiDDoS и Docker

В v0.8.23 поддерживаются два варианта размещения. В обоих случаях Nginx
пишет access/error log в каталог на хосте. Выберите один вариант для LogBan:

1. **LogBan на хосте, Nginx в Docker.** Daemon работает как systemd-служба и
   читает смонтированные на хост журналы контейнера.
2. **Nginx и LogBan в Docker Compose.** Профиль `container-logban` запускает
   LogBan в контейнере с `dry_run`; этот пример рассчитан на Linux amd64.

Готовый стенд находится в [examples/docker-nginx-host](../../examples/docker-nginx-host).
В нём Nginx слушает `127.0.0.1:18080`, а журналы хранятся на хосте в
`/srv/logban/nginx-logs`.

Перед выполнением команд получите исходники актуального релиза. Все команды
ниже выполняются из корня этого checkout; на сервере должны быть Docker Engine
и Docker Compose plugin:

```sh
git clone --depth 1 --branch v0.8.23 \
  https://github.com/it-nsk/antiddos.git antiddos-v0.8.23
cd antiddos-v0.8.23
```

## Вариант 1: LogBan на хосте

Создайте каталог журналов и запустите примерный Nginx:

```sh
sudo install -d -m 0755 /srv/logban/nginx-logs
sudo docker compose -f examples/docker-nginx-host/compose.yaml up -d
curl -fsS http://127.0.0.1:18080/
```

На минимальном CentOS Stream 10 для публикации портов Docker может потребоваться
пакет `iptables-nft`:

```sh
sudo dnf install -y iptables-nft
```

Установите AntiDDoS на хосте (если он ещё не установлен) и подключите готовый
пример конфигурации:

```sh
sudo bash scripts/install.sh --web --no-start
sudo install -o root -g antiddos -m 0640 \
  examples/docker-nginx-host/logban.config.json /etc/antiddos/config.json
sudo setfacl -m u:antiddos:rx,d:u:antiddos:r-- /srv/logban/nginx-logs
sudo setfacl -m u:antiddos:r-- /srv/logban/nginx-logs/{access,error}.log
sudo bash scripts/install.sh --web
```

Пакет `acl` нужен для `setfacl`. В конфигурации пути должны быть путями хоста,
например `/srv/logban/nginx-logs/access.log` и `error.log`. Убедитесь, что
служба `antiddos` может читать каталог и файлы после ротации. Пример работает в
`dry_run`; после 10 запросов к `/` за 5 секунд и запроса к отсутствующему файлу
проверьте срабатывания:

```sh
for i in 1 2 3 4 5 6 7 8 9 10; do curl -fsS http://127.0.0.1:18080/ >/dev/null; done
curl -sS -o /dev/null http://127.0.0.1:18080/nginx/error
sudo journalctl -u antiddos.service -n 50 --no-pager
```

Ожидаются правила `docker-nginx-access-burst` и `docker-nginx-error-probe`.

## Вариант 2: LogBan в Compose

Этот профиль запускает daemon непосредственно в контейнере. Он монтирует журналы
только для чтения, не получает сетевой доступ (`network_mode: none`), работает
без Linux capabilities и хранит SQLite в volume `logban-data`.
Процесс LogBan работает с UID `10001`. Если подключаете собственные журналы,
дайте этому UID право читать файлы и проходить по каталогам. Новые файлы после
ротации также должны сохранять доступ на чтение.

```sh
cd examples/docker-nginx-host
sudo install -d -m 0755 /srv/logban/nginx-logs
sudo docker compose --profile container-logban build \
  --build-arg LOGBAN_VERSION=v0.8.23 logban
sudo docker compose --profile container-logban up -d --wait
```

Отправьте запросы, чтобы оба тестовых правила сработали, затем проверьте
состояние и логи:

```sh
for i in 1 2 3 4 5 6 7 8 9 10; do curl -fsS http://127.0.0.1:18080/ >/dev/null; done
curl -sS -o /dev/null http://127.0.0.1:18080/nginx/error
sudo docker compose ps
sudo docker compose logs --tail=100 logban
```

Остановить стенд можно так:

```sh
sudo docker compose --profile container-logban down
```

В Dockerfile по умолчанию указан более старый примерный тег. Команда `build`
выше явно фиксирует образ на v0.8.23; повторяйте её после изменения тега.
Конфигурация контейнера —
[`logban.container.json`](../../examples/docker-nginx-host/logban.container.json).
Пути в ней являются путями **внутри** контейнера (`/logs/nginx/...`), а не
путями хоста. Образ собирается для `linux/amd64`; на другой архитектуре этот
пример не обещает готовый запуск.

## Ограничения и безопасность

- Пример по умолчанию использует `dry_run`; он не блокирует адреса.
- Для host-варианта проверьте права на каталог и файлы, создаваемые после
  ротации журналов.
- Не включайте firewall-блокировки, пока Nginx не записывает настоящий IP
  клиента (с учётом CDN или reverse proxy).
- Вариант с LogBan в Docker предназначен для анализа журналов. Для firewall,
  systemd и soft-block используйте отдельную, явно проверенную схему установки;
  этот Compose-профиль сам по себе их не настраивает.

См. также [Quick Start](quick-start.md) и [конфигурацию Docker в README](../../README.md#logban-на-хосте-nginx-в-docker).
