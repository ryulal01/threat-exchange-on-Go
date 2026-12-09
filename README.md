# Threat Exchange Service (Go)

REST-сервис для обмена индикаторами угроз по MD5. Реализован на Go `net/http`, данные хранятся в SQLite.

## Модель угрозы

Помимо `md5` и `name`, запись содержит:
- `description` — описание;
- `threatType` — категория (trojan, ransomware, phishing и т. п.);
- `severity` — уровень `unknown`, `low`, `medium`, `high`, `critical`;
- `source` — источник сведений;
- `firstSeen`, `lastSeen` — временные метки RFC3339;
- `tags` — метки;
- `createdAt`, `updatedAt` — время создания и изменения записи.

MD5 хранится в нижнем регистре и уникален. Это идентификатор файла, а не криптографически надёжное доказательство безопасности.

## Запуск локально

Требуется Go 1.22+.

```bash
go mod tidy
go test ./...
go run .
```

Сервис слушает `http://localhost:8080`; SQLite-файл `threats.db` создаётся автоматически.

Переменные окружения:
- `ADDR` — адрес HTTP-сервера, по умолчанию `:8080`;
- `DB_PATH` — путь к SQLite, по умолчанию `./threats.db`;
- `API_KEY` — если задан, все запросы кроме `/healthz` должны содержать `X-API-Key: <значение>`.

## Запуск через Docker

```bash
docker compose up --build -d
docker compose logs -f
```

Для включения API-ключа:

```bash
export API_KEY='replace-with-a-long-random-secret'
docker compose up --build -d
```

Данные сохраняются в Docker volume `threat-data`.

## REST API

### Создать запись

```bash
curl -i -X POST http://localhost:8080/info \
  -H 'Content-Type: application/json' \
  -d '{
    "md5":"d41d8cd98f00b204e9800998ecf8427e",
    "name":"Trojan.Win32.Generic",
    "description":"Generic Trojan malware",
    "threatType":"trojan",
    "severity":"high",
    "source":"internal-feed",
    "firstSeen":"2026-01-10T10:00:00Z",
    "tags":["trojan","windows"]
  }'
```

Успешный ответ — `201 Created`, заголовок `Location: /info/<md5>`.

### Получить запись

```bash
curl http://localhost:8080/info/d41d8cd98f00b204e9800998ecf8427e
```

### Обновить запись

PUT полностью заменяет редактируемые поля: поля, не переданные в запросе, сбрасываются к значениям по умолчанию.

```bash
curl -X PUT http://localhost:8080/info/d41d8cd98f00b204e9800998ecf8427e \
  -H 'Content-Type: application/json' \
  -d '{"name":"Trojan.Win32.Generic v2","severity":"critical","tags":["trojan"]}'
```

### Проверить здоровье

```bash
curl http://localhost:8080/healthz
```

## Коды ответа

- `200` — чтение/обновление успешно;
- `201` — запись создана;
- `400` — ошибка формата или валидации;
- `401` — отсутствует или неверен API-ключ (если включён);
- `404` — запись не найдена;
- `409` — MD5 уже существует;
- `429` — превышен лимит запросов;
- `500` — внутренняя ошибка.

## Безопасность и ограничения

- Ограничение тела запроса — 1 MiB.
- Строгий JSON-декодер отклоняет неизвестные поля.
- Заголовки безопасности, таймауты HTTP и in-memory rate limit (60 запросов в минуту на IP).
- API key опционален; для внешнего размещения задайте его и используйте TLS через reverse proxy.
- Rate limit хранится в памяти одного процесса; за прокси настройте доверенную обработку клиентского IP отдельно.
- MD5 не предназначен для защиты целостности от коллизий; здесь он используется только как заданный идентификатор.

## Тесты (реализованы юнит и интеграционные тесты)

```bash
go test -v ./...
```
