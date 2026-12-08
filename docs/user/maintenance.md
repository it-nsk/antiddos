# Обслуживание и диагностика

## Состояние службы и конфигурации

Если вы изменили `/etc/antiddos/config.json` вручную в терминале, примените
изменения перезапуском daemon:

```sh
sudo systemctl restart antiddos
sudo systemctl status antiddos --no-pager
sudo journalctl -u antiddos.service -n 100 --no-pager
```

При изменении через UI ориентируйтесь на верхнее уведомление панели. В v0.8.23
она проверяет, нужен ли restart и доступно ли автоматическое применение:

- **Настройки применены** — служба подтвердила изменение, дополнительная
  команда не нужна.
- Панель показывает `sudo systemctl restart antiddos` — выполните её на сервере.
- Панель сообщает, что служба пока не подтвердила применение, — проверьте
  `systemctl status` и `journalctl`, прежде чем считать изменение применённым.

Не перезапускайте службу вручную только из-за факта сохранения настроек в UI.

Для текущего снимка источников, правил, трафика и блокировок используйте:

```sh
sudo -u antiddos /usr/local/bin/antiddos monitor --once --limit 50
```

Если источник не читается, проверьте абсолютный путь, права пользователя
`antiddos`, доступ к каталогу и ротацию файла. Для Docker-путей используйте
[отдельную инструкцию](docker.md).

## Обновление до v0.8.23

Сохраните конфигурацию и запускайте установщик с тегом релиза. Повторный запуск
не должен заменять существующий `/etc/antiddos/config.json`:

```sh
sudo cp -a /etc/antiddos/config.json /etc/antiddos/config.json.before-v0.8.23
curl -fsSL https://raw.githubusercontent.com/it-nsk/antiddos/v0.8.23/scripts/install.sh \
  -o /tmp/antiddos-install.sh
sudo bash /tmp/antiddos-install.sh --web --skip-nginx-setup
```

`--skip-nginx-setup` оставляет активный Nginx без автоматических изменений.
Обычный установщик сам перезапускает `antiddos` и проверяет его монитором;
отдельный restart после этой команды не нужен. Если установка запускалась с
`--no-start`, примените конфигурацию позже командой:

```sh
sudo systemctl restart antiddos
```

Подключение CAPTCHA описано в [руководстве настройки](captcha.md).

## Управление пользователями панели

Команды выполняются от имени системного пользователя веб-панели:

```sh
sudo -u antiddos-web /usr/local/bin/antiddos user list
sudo -u antiddos-web /usr/local/bin/antiddos user add --role viewer operator
sudo -u antiddos-web /usr/local/bin/antiddos user password operator
sudo -u antiddos-web /usr/local/bin/antiddos user delete operator
```

Роль `viewer` предназначена для просмотра; изменения правил требуют admin.

## Диагностический порядок

1. `systemctl status` — служба запущена ли.
2. `journalctl` — ошибка конфигурации, формата или доступа к журналу.
3. `monitor --once` — видит ли daemon источники, события и lease.
4. Проверьте права на log и соответствие `log_format`.
5. После исправления JSON перезапустите `antiddos`; после изменения через UI
   перезапускайте только если это требует статус UI. Затем повторите снимок.

Не публикуйте полный вывод `nginx -T`: он может содержать чувствительные
настройки. Для обращения за помощью передавайте только строки вокруг времени
ошибки без секретов, cookie и приватных ключей.
