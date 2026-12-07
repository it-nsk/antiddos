# Проверка CAPTCHA с поддоменами

## Повторный прогон 2026-12-04, 17:31–17:34 +07

Worktree /tmp/logban-quickstart-captcha, feature/quickstart-captcha,
база bbe18c509aaccbd20e8ac053fce86d2d6e0380b7 с незакоммиченными изменениями.
Бинарник /tmp/antiddos-wildcard. Изолированный Nginx использовал HTTPS-порт
46091 и временный каталог /tmp/antiddos-wildcard-eqh3l5f1.
Harness удалил временный стенд после завершения. Таблица фиксирует
наблюдавшийся вывод, полного архива стенда этот harness не сохраняет.

| Сценарий | Шаг | Ожидание и наблюдение |
| --- | --- | --- |
| Обычный посетитель | GET /protected до trigger | 200, приложение |
| Правило | GET /trigger?captcha-test=isolated, затем /protected | создана мягкая блокировка, 429 с CAPTCHA |
| Возврат | решить CAPTCHA на /protected?a=1%2B2 | verify 303, исходные URL, query и тело приложения |
| Допуск | reload того же URL | 200 |
| Белый список | источник 127.0.0.2, trigger и затем /protected?whitelist=1 | 200 с телом приложения |
| Допуск истёк | ждать 62 секунды после проверки при блокировке 2m | 429 с CAPTCHA |
| Блокировка истекла | ждать ещё 65 секунд | 200, исходное тело приложения |
| Лимит заданий | заполнить три задания и запросить новый URL | proxy и FastCGI вернули 200, сохранив URL и query |

cookie_ttl равнялся 1m, block_duration 2m. Порог 1 за 5s, path_regex
^/trigger$, query_regex ^captcha-test=isolated$. Использованы обычные
запросы. Favicon в браузерном TTL-сценарии перехвачен, чтобы фоновые
запросы не занимали лимит заданий. Лимит и fail-open проверены отдельно.

Дополнительные проверки этой рабочей версии:

- go test ./... и go vet ./... прошли;
- UI Playwright 11/11 прошёл;
- реальный nginx -t прошёл для proxy, FastCGI, uWSGI, SCGI, memcached и
  статической конфигурации;
- повторный план подключения не добавляет дубликатов;
- при ошибочном nginx -t восстановлены два исходных конфига и старый
  фрагмент, новый фрагмент удалён;
- непривязанный sites-enabled не выбран вместо активного conf.d.

Системная установка на локальном хосте этой версии не подтверждена.
sudo -n возвращает interactive authentication is required.
Фактические запросы к uWSGI/SCGI/memcached backend, произвольные вложенные
include и автоматическое применение через API UI не проверены.
Для нового сайта UI выдаёт готовую системную команду.
Production и выпуск тега не выполнялись.

Инструкции — [администратору](captcha-admin.md) и
[разработчику](captcha-developer.md).

## Более ранний прогон

Проверено 2026-12-04 на локальной машине, в ветке `feature/quickstart-captcha`
с незакоммиченными изменениями (база `bbe18c5`). Использованы тестовый сертификат,
localhost-порт 54059, временные конфигурация, SQLite и Unix-сокеты. Стенд удалил
свои временные файлы после прогона; записи ниже — сводка наблюдавшегося вывода,
а не сохранённые полные логи. Production не изменялся.

Команды сборки и запуска из корня worktree:

```bash
go build -o /tmp/logban-quickstart-cli ./cmd/antiddos
python3 tests/integration/softblock/wildcard_nginx.py /tmp/logban-quickstart-cli
```

Правило `trigger` было настроено на `^/trigger$`, query
`^captcha-test=isolated$`, порог 1 за 5 секунд и действие soft-block. Сайт
`web_access-captcha` включал `example.test` и `*.example.test`. Другие host
использовали тот же тестовый Nginx `server`.

| Шаг | Ожидалось | Получено |
| --- | --- | --- |
| Обычный GET на `city.example.test/protected` до правила | 200 | 200 |
| GET на `city.example.test/trigger?captcha-test=isolated` | 200, затем срабатывание правила | 200, решение появилось в checker |
| GET после срабатывания на `example.test`, `city.example.test`, `deep.city.example.test` | 429 со страницей CAPTCHA | 429 со страницей CAPTCHA для каждого |
| GET на `evil-example.test`, `other.test` в том же server | 200 и отсутствие записи в защищённом backend-журнале | 200, записи с тестовыми маркерами отсутствуют |
| FastCGI: `/php/page?before=1` до правила и `/php/page?after=1` после | 200 до правила, 429 после | 200 до, 429 после; `other.test` — 200 |
| Браузер: пройти CAPTCHA на `city.example.test/protected?a=1%2B2` | возврат на исходный URL с query | проверка 303, исходный URL и содержимое приложения восстановлены |
| Перезагрузить тот же URL в пределах допуска | 200 без CAPTCHA | 200 |
| В том же браузере открыть `other.example.test` | отдельная CAPTCHA | 429 со страницей CAPTCHA |

Также автоматические тесты проверяют валидацию и пересечения wildcard-шаблонов,
сохранение и расширение существующего сайта, отклонение устаревшей версии
конфига и привязку cookie к хосту. Этот конкретный прогон не проверял whitelist
и истечение сроков для wildcard-сайта, не является проверкой production и не
подтверждает отсутствие конфликтов в произвольной конфигурации Nginx.
