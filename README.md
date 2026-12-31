# 🛡️ Nginx Access Log Parser

**Lightweight, offline Nginx log analysis for defensive security and infrastructure operations.**

Python 3.10+ · Standard library · CLI · Markdown / JSON / CSV / JSONL

[🇬🇧 English](#english) | [🇷🇺 Русский](#russian)

<a id="english"></a>

## 🇬🇧 English

### Overview

Nginx Access Log Parser turns existing access logs into structured statistics and reports. It helps administrators and security analysts review traffic, troubleshoot HTTP errors, and identify events that deserve further investigation. It reads local files; it does not scan hosts or send network requests.

### ✨ Features

- Parse Common and Combined access-log formats, including plain text and gzip archives.
- Count requests, parsing failures, HTTP methods and status codes.
- Summarize frequent IP addresses, request paths, User-Agent values and sources of HTTP 403/404 responses.
- Flag suspicious path and User-Agent patterns for human review.
- Export reports in Markdown, JSON and CSV.
- Follow a plain-text log in real time, with optional JSONL event logging.

### 🚀 Quick start

Requirements: Python 3.10 or later. No third-party dependencies.

```bash
git clone https://github.com/BUSH-xanta/nginx-access-log-parser.git
cd nginx-access-log-parser
python src/main.py analyze --log examples/access.log
```

The repository contains a demonstration log. Use it to become familiar with the report structure before working on authorized infrastructure records.

Analyze an authorized local gzip archive, if available:

```bash
python src/main.py analyze --log ./my-access.log.gz
```

Write reports to separate files:

```bash
python src/main.py analyze --log examples/access.log --top 5 --markdown reports/demo.md --json reports/demo.json --csv reports/demo.csv
```

### 📡 Monitor mode

Follow the bundled demonstration file from its beginning, then wait for new lines. Press Ctrl+C to stop.

```bash
python src/main.py monitor --log examples/access.log --from-start --jsonl reports/demo-events.jsonl
```

By default, monitoring starts at the end of a plain-text file. Only matched events are printed; a gzip archive is not supported in this mode. The file reader can reopen a rotated or truncated log.

### 🧰 CLI reference

`python src/main.py analyze --help` and `python src/main.py monitor --help` display available options.

| Mode | Option | Purpose / default |
| --- | --- | --- |
| Both | `--log` | Required local log file path |
| Analyze | `--top` | Number of top items in report summaries (10) |
| Analyze | `--markdown`, `--json`, `--csv` | Custom output paths |
| Analyze | `--no-markdown`, `--no-json`, `--no-csv` | Disable individual output formats |
| Monitor | `--interval` | Polling interval in seconds (1.0) |
| Monitor | `--from-start` | Start at the beginning instead of the end |
| Monitor | `--jsonl` | Optional path for appended event records |

### 📊 Reports

| Default file | Contents |
| --- | --- |
| `reports/nginx-access-report.md` | Human-readable statistics and the first 30 flagged events |
| `reports/nginx-access-report.json` | Structured analysis result |
| `reports/suspicious-events.csv` | Flagged events; one row per matched reason |
| JSONL path supplied to monitor | Appended live events; one object per line |

CSV fields: `ip`, `time`, `method`, `path`, `status`, `reason`, `user_agent`, `raw_line`.

Analysis overwrites the enabled output files. Monitoring appends JSONL records if an output path is supplied.

### 🗂️ Project layout

- [examples/](examples/) — demonstration log.
- [src/main.py](src/main.py) — CLI entry point.
- [src/nginx_access_log_parser/](src/nginx_access_log_parser/) — parsing, reading, detection, analysis, monitoring and reporting.
- [reports/](reports/) — output directory.

### 🔎 Interpretation, limitations and status

- A flagged event is an indicator for investigation, not proof of an attack. One request may match multiple indicators.
- HTTP 403/404 counts are ranked statistics, not automatic incident classifications.
- The parser supports Common and Combined formats, not arbitrary/custom JSON access-log formats.
- There is no GUI, SIEM integration, firewall/WAF correlation or external alert delivery.
- A bundled demonstration file supports local smoke checks; a dedicated automated test suite is not included on the main branch.

Keep reports private: original log lines may contain sensitive URLs, identifiers or other information. Analyze only logs you own or are authorized to review. No standalone license file is included in this repository.

---

<a id="russian"></a>

## 🇷🇺 Русский

### О проекте

Nginx Access Log Parser преобразует существующие журналы доступа Nginx в структурированную статистику и отчёты. Он помогает системным администраторам и специалистам по информационной безопасности анализировать трафик, разбирать HTTP-ошибки и выделять события для дальнейшей проверки. Утилита читает локальные файлы и не отправляет сетевые запросы.

### ✨ Возможности

- Разбор форматов Common и Combined, в том числе обычных файлов и gzip-архивов.
- Подсчёт запросов, ошибок разбора, HTTP-методов и кодов ответа.
- Сводки по IP-адресам, запрошенным путям, User-Agent и источникам ответов HTTP 403/404.
- Выделение подозрительных совпадений по путям и User-Agent для ручной проверки.
- Экспорт отчётов в Markdown, JSON и CSV.
- Наблюдение за текстовым журналом в реальном времени с опциональной записью событий в JSONL.

### 🚀 Быстрый старт

Требуется Python 3.10 или новее. Сторонние библиотеки не нужны.

```bash
git clone https://github.com/BUSH-xanta/nginx-access-log-parser.git
cd nginx-access-log-parser
python src/main.py analyze --log examples/access.log
```

В репозитории есть демонстрационный журнал. На нём удобно изучить структуру отчёта, прежде чем анализировать разрешённые журналы инфраструктуры.

Если у вас есть собственный локальный gzip-архив:

```bash
python src/main.py analyze --log ./my-access.log.gz
```

Пример сохранения отчётов в отдельные файлы:

```bash
python src/main.py analyze --log examples/access.log --top 5 --markdown reports/demo.md --json reports/demo.json --csv reports/demo.csv
```

### 📡 Режим мониторинга

Прочитайте демонстрационный файл с начала и дождитесь появления новых строк. Остановка: Ctrl+C.

```bash
python src/main.py monitor --log examples/access.log --from-start --jsonl reports/demo-events.jsonl
```

По умолчанию мониторинг начинается с конца обычного текстового файла. В консоль выводятся только совпадения с правилами. Gzip-архивы в этом режиме не поддерживаются. Чтение возобновляется при ротации или усечении журнала.

### 🧰 Параметры командной строки

Справка: `python src/main.py analyze --help` и `python src/main.py monitor --help`.

| Режим | Параметр | Назначение / значение по умолчанию |
| --- | --- | --- |
| Оба | `--log` | Обязательный путь к локальному журналу |
| Анализ | `--top` | Количество элементов в рейтингах (10) |
| Анализ | `--markdown`, `--json`, `--csv` | Пути к выходным файлам |
| Анализ | `--no-markdown`, `--no-json`, `--no-csv` | Отключение отдельных форматов |
| Мониторинг | `--interval` | Интервал проверки в секундах (1.0) |
| Мониторинг | `--from-start` | Чтение с начала файла вместо конца |
| Мониторинг | `--jsonl` | Необязательный файл для записи событий |

### 📊 Отчёты

| Файл по умолчанию | Содержимое |
| --- | --- |
| `reports/nginx-access-report.md` | Читаемая статистика и первые 30 выделенных событий |
| `reports/nginx-access-report.json` | Структурированный результат анализа |
| `reports/suspicious-events.csv` | Выделенные события, по строке на каждое совпадение |
| Путь JSONL, переданный в мониторинг | События мониторинга, по объекту на строку |

Поля CSV: `ip`, `time`, `method`, `path`, `status`, `reason`, `user_agent`, `raw_line`.

При анализе включённые отчёты перезаписываются. При мониторинге записи дополняют указанный файл JSONL.

### 🗂️ Структура проекта

- [examples/](examples/) — демонстрационный журнал.
- [src/main.py](src/main.py) — точка входа CLI.
- [src/nginx_access_log_parser/](src/nginx_access_log_parser/) — разбор, чтение, правила, анализ, мониторинг и отчёты.
- [reports/](reports/) — каталог результатов.

### 🔎 Интерпретация, ограничения и статус

- Выделенное событие является поводом для проверки, а не доказательством атаки. Один запрос может соответствовать нескольким правилам.
- Счётчики HTTP 403/404 отражают статистику, а не автоматически установленные инциденты.
- Поддерживаются форматы Common и Combined, но не произвольные или пользовательские JSON-форматы журналов.
- Нет графического интерфейса, интеграции с SIEM, корреляции с firewall/WAF или внешних уведомлений.
- Для локальной проверки предусмотрен демонстрационный файл; отдельного набора автоматических тестов в основной ветке нет.

Не публикуйте отчёты без проверки: исходные строки могут содержать конфиденциальные URL, идентификаторы и другие сведения. Работайте только с собственными журналами или при наличии разрешения. Отдельного файла лицензии в репозитории пока нет.
