# Подключение CAPTCHA администратором

В текущей ветке `dev`, после production-релиза v0.8.22, включён временный manual-only режим: UI подготавливает `soft_block.sites`, источник access log и правило, но не изменяет конфигурацию Nginx. Автоматический Python helper и код его применения сохранены для будущего включения, однако dev-коммиты намеренно скрывают команду запуска helper и отключают вызовы автоподключения установщика. Сам installer v0.8.22 ещё может выполнять автоподключение при обновлении без `--skip-nginx-setup`; для production v0.8.22 используйте этот флаг и ручной workflow ниже.

## Подготовка в UI

Выберите журнал сайта, действие «Проверка CAPTCHA», точный HTTPS-домен и при необходимости поддомены. Нажмите «Подготовить конфигурацию» и сохраните правило. Это записывает параметры сайта и источника в конфигурацию AntiDDoS; worker Nginx и активный Nginx-конфиг на этом шаге не меняются.

Перед включением soft-block оставьте правило в `dry_run` и проверьте, что источник действительно является HTTP access log. После подготовки обновите компоненты с установщиком, если это требуется, но используйте `--skip-nginx-setup`, чтобы явно запретить автоматическое редактирование Nginx:

```sh
sudo bash /tmp/antiddos-install.sh --version v0.8.22 --web --soft-block --skip-nginx-setup
```

Если компоненты уже установлены, повторно запускать установщик только ради подключения сайта не нужно.

## Генерация snippets

Сгенерируйте только preview-пакет для нужного site ID:

```sh
sudo /usr/local/bin/antiddos nginx-snippet \
  --config /etc/antiddos/config.json \
  --site SITE_ID \
  --output /etc/nginx/snippets/antiddos-SITE_ID \
  --write
sudo less /etc/nginx/snippets/antiddos-SITE_ID/README.txt
```

`nginx-snippet --write` создаёт `http-shared.conf`, `http-site.conf`, `server-context.conf`, `proxy-location.conf`, `fastcgi-location.conf`, `http-location.conf` и `README.txt`. Эта команда не редактирует активные файлы Nginx, не выполняет `nginx -t` и не перезапускает сервисы.

## Ручное подключение

Перед изменениями сохраните отдельные копии каждого файла Nginx, который собираетесь редактировать (например, `sudo cp -a /etc/nginx/nginx.conf /etc/nginx/nginx.conf.captcha-before` и аналогично для vhost-файла). Генерация snippets резервных копий активных Nginx-файлов не делает. Затем следуйте README из сгенерированного каталога:

1. Внутри общего `http { ... }` подключите `http-shared.conf` один раз и `http-site.conf` для сайта.
2. В нужном HTTPS `server { ... }` с правильным `server_name` подключите `server-context.conf`. Не подключайте его в HTTP `listen 80` блок.
3. В каждом выбранном динамическом application location добавьте один подходящий fragment: `proxy-location.conf` для `proxy_pass` или `fastcgi-location.conf` для `fastcgi_pass`. Не защищайте статику, health-check, служебные URL и публичные маршруты. Не подключайте proxy и FastCGI fragment одновременно.
4. Не добавляйте отдельный CAPTCHA access log: защищённый маршрут использует существующий backend access log.
5. Если в выбранном контексте уже есть `auth_request`, `error_page`, `satisfy`, `allow`, `deny`, `add_header` или непрозрачный `include`, остановитесь и проверьте совместимость вручную.

Добавьте всех фактических Nginx worker в группу checker. На сервере можно выполнить:

```sh
ps -eo user:64=,comm=,args= | awk '$2=="nginx" && /nginx: worker process/ {print $1}' | sort -u | while IFS= read -r NGINX_WORKER; do
  [ -n "$NGINX_WORKER" ] && sudo usermod -a -G antiddos-check "$NGINX_WORKER"
done
```

## Проверка и применение

После ручных вставок выполните проверку, затем перезапустите Nginx, чтобы workers получили новую supplementary group, и перезапустите компоненты:

```sh
sudo nginx -t
sudo systemctl restart nginx antiddos antiddos-challenge
sudo /usr/local/bin/antiddos soft-block doctor \
  --config /etc/antiddos/config.json --site SITE_ID
```

После успешного `doctor` включите действие `soft_block` для проверенного правила. Для теста используйте отдельное правило с уникальным `query_regex`, порогом 1 и окном 5s; после challenge исходный URL должен открыться с сохранёнными query-параметрами.

## Сроки и поведение

- `block_duration` задаёт срок мягкой блокировки; обычно используется 5m.
- `soft_block.cookie_ttl` задаёт срок допуска после успешной CAPTCHA; допустимы значения от 1m до 24h.
- Допуск привязан к домену прохождения. Пока cookie действительна, новые soft-block detections не требуют повторной CAPTCHA.
- После истечения cookie CAPTCHA снова нужна, пока действует soft-block lease. После истечения lease обычный доступ восстанавливается.
- Checker получает решения daemon через приватный Unix socket. При недоступности checker сгенерированная интеграция работает fail-open, чтобы отказ CAPTCHA не отключил сайт.

## Отключение и откат

Для прекращения challenge сначала выключите правило или верните ему действие «Наблюдение» в UI. Для полного отсоединения восстановите сохранённые до подключения файлы Nginx либо вручную удалите добавленные include, если после подключения были другие намеренные правки. Перед восстановлением сверяйте различия, чтобы не затереть последующие изменения. Затем выполните:

```sh
sudo nginx -t
sudo systemctl reload nginx
sudo systemctl restart antiddos
```

Checker отключайте только после отсоединения всех Nginx-сайтов, которые его используют. Не удаляйте каталог snippets и резервные копии до завершения проверки отката. Полный демонтаж checker выполняйте штатным установщиком с подтверждением, что Nginx include удалены и Nginx перезагружен.

Нестандартные include, nested locations, конфликтующая авторизация и несколько совпадающих HTTPS server требуют ручной проверки. В текущем режиме автоматическая команда подключения не является частью пользовательского workflow.
