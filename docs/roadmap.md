# SOCANA — Roadmap развития

_Составлен: 2026-02-04_

---

## Sprint 0 — Продуктовый Telegram-алерт

- [x] Отделить статус обработки от репутации объекта
- [x] Добавить статусы `BLOCKED / REMOVED / ACTIVE / UNKNOWN`
- [x] Добавить уверенность `CONFIRMED / LIKELY / SUSPICIOUS / UNKNOWN`
- [x] Добавить операционный приоритет `P1–P4`
- [x] Классифицировать события: Malware, PUA/AdWare, Web Block, Protection Disabled, Misconfiguration, Device Health
- [x] Реализовать детерминированную матрицу действий
- [x] Добавить специализированные действия для каждой категории
- [x] Добавить read-only CLI `preview-alerts` для проверки истории без Telegram
- [x] Добавить decision logging: category/status/confidence/priority/risk
- [x] Связать `Обнаружено → Запрещено/Удалено` единым incident fingerprint
- [x] Подавлять промежуточный Detected, если финал пришёл в том же IMAP poll
- [x] Отправлять значимые lifecycle-переходы между разными poll
- [x] Убрать служебный заголовок модели и нефильтрованный список источников
- [x] Исключить неподтверждённый MITRE из первичного алерта
- [x] Реализовать компактный Telegram HTML renderer
- [x] Добавить unit-тесты для Blocked/Removed/Active/Unknown
- [x] Провести backtest на 95 исторических событиях

**Definition of Done:**
Первичный алерт формируется из проверяемых данных. `Обнаружено` не считается активной
угрозой, репутация OpenTIP не трактуется как доказательство запуска, а сообщение содержит
не более трёх действий. LLM-слой удалён: статус и приоритет задают только правила.

---

## Sprint 1 — Обогащение данных: OpenTIP + Shodan (неделя 1-2)

**Цель:** При обработке события автоматически проверять SHA256 через Kaspersky
OpenTIP и IP/домены через Shodan, передавать результаты в decision engine.

### Этап 1.1 — Kaspersky OpenTIP (замена VirusTotal)

VirusTotal Public API запрещал коммерческое использование; провайдер заменён
на Kaspersky OpenTIP (free-план, 2000 lookup/день).

- [x] Добавить `OPENTIP_API_KEY` в `config.py` (Settings) и `env.example`
- [x] Реализовать метод `opentip_hash_lookup(sha256)` в `tools.py`
  - [x] GET-запрос к `https://opentip.kaspersky.com/api/v1/search/hash?request=<sha256>` с заголовком `x-api-key`
  - [x] Парсинг ответа: `Zone` (Red/Yellow/Green/Grey), `DetectionsInfo[].DetectionName`, `FileGeneralInfo.FirstSeen` (заглушка `1970-01-01` = нет данных)
  - [x] Таймаут 15сек, graceful fallback при ошибке (возврат пустого результата, не ломаем pipeline)
- [x] Интегрировать OpenTIP как независимый evidence-источник для decision engine
  (Red → `CONFIRMED`, Yellow → `LIKELY`)
- [x] Форматирование результата: `"Kaspersky OpenTIP: вредоносный объект (Trojan.Win32.Agent)"`
- [x] Добавить универсальный SQLite cache по provider + indicator
- [x] Добавить положительный/отрицательный TTL; HTTP 404 = not found, HTTP 403 = дневная квота исчерпана → часовой backoff
- [x] Добавить observability: cache hit, API latency, error/quota status
- [x] Обновить `env.example` и `README.md` (секция конфигурации)

**Definition of Done:**
При обработке события с SHA256 decision engine получает данные OpenTIP в контексте.
При отсутствии ключа или ошибке API — система работает как раньше, без сбоев.

---

### Этап 1.2 — Shodan

- [ ] Добавить `SHODAN_API_KEY` в `config.py` (Settings) и `env.example`
- [ ] Реализовать утилиту извлечения IP/домена из `object_path` (regex в `tools.py`)
- [ ] Реализовать метод `shodan_host_lookup(ip)` в `tools.py`
  - [ ] GET-запрос к `https://api.shodan.io/shodan/host/{ip}`
  - [ ] Парсинг ответа: открытые порты, организация (org), ISP, теги (proxy, vpn, tor), vulns (если есть)
  - [ ] Таймаут 15сек, graceful fallback
- [ ] Для доменов: предварительный DNS-резолв (или Shodan DNS API) → затем lookup по IP
- [ ] Интегрировать вызов в `app.py`: если из `object_path` извлечён IP/домен — вызвать lookup и передать результат в decision engine как evidence
- [ ] Форматирование: `"Shodan: IP 1.2.3.4 | ports: 80,443,8080 | org: BulletproofHosting Ltd | tags: proxy"`
- [ ] Обновить `env.example` и `README.md`

**Definition of Done:**
При наличии IP/URL в `object_path` decision engine получает данные Shodan как evidence.
Без ключа — пропуск без ошибок.

---

## Sprint 2 — Telegram-аналитика: команда `/report` (неделя 3)

**Цель:** Команда `/report` в Telegram генерирует текстовую сводку за указанный период.

- [ ] Реализовать SQL-агрегацию в `database.py`:
  - [ ] `report_summary(since_utc)` — общее количество событий, breakdown по `risk_level`
  - [ ] `report_top_devices(since_utc, limit)` — топ-N хостов по числу событий
  - [ ] `report_top_detections(since_utc, limit)` — топ-N detection_name по частоте
  - [ ] `report_trend(since_utc)` — событий за текущий период vs предыдущий (рост/падение в %)
- [ ] Реализовать форматирование сводки (текстовый Telegram-блок с Markdown)
- [ ] Добавить хендлер `/report` в `bot.py`
  - [ ] Парсинг аргумента периода: `/report 7d`, `/report 24h`, `/report 30d` (по умолчанию `7d`)
  - [ ] Доступ только для админов (`_is_admin`)
- [ ] Обработка пустого результата: "За указанный период событий не зафиксировано"

**Definition of Done:**
Админ пишет `/report 7d` в Telegram — получает читаемую сводку: всего событий,
по уровням риска, топ-5 хостов, топ-5 угроз, тренд. Работает на текущей схеме БД
без миграций.

---

## Sprint 3 — AbuseIPDB + Remediation Advisor (неделя 4)

**Цель:** Добавить проверку репутации IP через AbuseIPDB и детерминированный
блок конкретных шагов устранения.

### Этап 3.1 — AbuseIPDB

- [ ] Добавить `ABUSEIPDB_API_KEY` в `config.py` и `env.example`
- [ ] Реализовать `abuseipdb_check(ip)` в `tools.py`
  - [ ] GET-запрос к `https://api.abuseipdb.com/api/v2/check`
  - [ ] Парсинг: `abuseConfidenceScore`, `totalReports`, `countryCode`, `usageType`, `domain`
  - [ ] Таймаут, fallback
- [ ] Интегрировать в `app.py`: вызывать параллельно с Shodan для тех же IP
- [ ] Форматирование: `"AbuseIPDB: IP 1.2.3.4 | confidence: 87% | reports: 142 | country: RU | usage: Data Center"`
- [ ] Обновить `env.example`, `README.md`

**Definition of Done:**
При наличии IP в событии decision engine получает и Shodan, и AbuseIPDB данные.
Оба источника дополняют друг друга (Shodan = что на хосте, AbuseIPDB = репутация).

---

### Этап 3.2 — Remediation Advisor (расширение правил)

LLM-слой удалён, поэтому шаги устранения расширяются в decision engine, а не промптами.

- [ ] Расширить таблицу рекомендаций в `tasks.py`: категория + тип актива → конкретные шаги
- [ ] Учитывать evidence Shodan/AbuseIPDB при выборе шагов (например, публичный IP → проверить доступность сервиса)
- [ ] Добавить unit-тесты: HIGH/CRITICAL получают 3-5 шагов, LOW/MEDIUM — без блока
- [ ] Обновить `docs/product-alert-architecture.md` (формат блока "🛠 Действия")

**Definition of Done:**
В Telegram-отчёте HIGH/CRITICAL появляется блок "🛠 Действия" с 3-5 конкретными шагами:
какие файлы/реестры проверить, какие сервисы остановить, нужна ли переустановка.
Для LOW/MEDIUM блок отсутствует.

---

## Sprint 4+ (бэклог)

### Attack Chain Detection

- [ ] Маппинг `event_type` → тактика MITRE (словарь в коде или YAML)
- [ ] SQL-запрос: все события на хосте за последние 24ч
- [ ] Логика определения цепочки: ≥2 разных тактик на одном хосте = потенциальный kill chain
- [ ] Автоматическое повышение risk_level до CRITICAL при обнаружении цепочки
- [ ] Специальный формат "Chain Alert" в Telegram

**Definition of Done:**
Если на одном хосте за 24ч зафиксированы события из 2+ разных тактик MITRE —
система генерирует CRITICAL chain alert с таймлайном.

---

### Correlation Analyst (правила по серии событий)

- [ ] SQL-запрос `recent_events_for_device(org, device, hours)` в `database.py`
- [ ] Формирование таймлайна событий хоста в рамках одной организации
- [ ] Правило связности: "это изолированный инцидент или часть кампании?"

**Definition of Done:**
При наличии ≥3 событий на одном хосте за 2 часа система строит таймлайн
и даёт вердикт о связности событий.

---

## Исключено из плана (с обоснованием)

| Идея | Причина исключения |
|------|--------------------|
| Kaspersky Security Center API | Не планируется на горизонте 2-3 лет |
| Поддержка английских писем | Все организации на русской локали |
| PDF-отчёт об инциденте | Низкий приоритет для оперативного реагирования |
| Web-дашборд | Требует централизованной БД, архитектурный сдвиг |
| Inline-кнопки действий | Не приоритетно |

---

## Ключевые файлы проекта (справочно)

| Файл | Роль в проекте |
|------|---------------|
| `soc_core/tools.py` | Внешняя репутация (Kaspersky OpenTIP → + Shodan, AbuseIPDB) |
| `soc_core/config.py` | Глобальные настройки из `.env` (`Settings`) + настройки организаций из `orgs.yaml` (`OrgSettings`) |
| `soc_core/app.py` | Один процесс: IMAP polling всех организаций → enrichment → decision engine → Telegram-боты организаций |
| `soc_core/tasks.py` | Rules-first enrichment + детерминированный decision engine + форматирование алерта |
| `soc_core/database.py` | Одна SQLite: emails, events, dedup, assets, telegram_messages, asset_recipients (изоляция по `org`) |
| `soc_core/bot.py` | Telegram-бот каждой организации: команды, callbacks, отправка в рамках своей org |
| `soc_core/parser.py` | Парсинг HTML-писем Kaspersky (BeautifulSoup + regex) |
| `env.example` | Шаблон глобальных настроек сервиса; шаблон организаций — `orgs.example.yaml` |
