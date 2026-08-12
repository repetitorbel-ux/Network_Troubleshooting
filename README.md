# Network Troubleshooting Workbench (NTW)

Реализация по ТЗ **NTW v1.1** и плану реализации **v1.0**. Текущий объём: **этапы 0–5**
(инфраструктурный скелет → ядро домена → curl baseline → DNS/IPv4-IPv6 → TCP/TLS → Proxy),
плюс скелет WPF-UI из этапа 9 с выбором типа теста.

## Структура

```
NTW.sln                     кроссплатформенное решение (собирается и тестируется где угодно)
NTW.Windows.sln             то же + WPF-приложение (собирается только под Windows)
src/NTW.Core/               этапы 0–1: модель, правила, редакция, storage
  Model/NormalizedResult.cs   NormalizedResult, TestType, ErrorClass, Confidence (§7, §5.10)
  Model/Parsed.cs             HttpParsed / TlsParsed / DnsParsed / ProxyParsed
  Rules/Rule.cs               формат правила + RunContext (§5.9, JSON-ready под Phase 2)
  Rules/DecisionEngine.cs     применение правил по приоритету, факты ≠ гипотезы (AC-18)
  Rules/BuiltInRules.cs       встроенный набор правил MVP (TLS/DNS/TCP/Proxy/HTTP)
  Redaction/RedactionPolicy.cs allowlist / default-deny + маскирование секретов (§5.16, AC-07)
  Storage/AppPaths.cs         config/profiles/incidents/reports/logs/temp, portable/LOCALAPPDATA (§12)
src/NTW.Curl/               этап 2
  Execution/SafeProcessRunner.cs  argv-запуск без shell + SHA-256 integrity (AC-15, AC-21)
  CapabilityDetector.cs       парсинг `curl --version`, фича-гейты (§5.11, AC-11)
  CurlCommandBuilder.cs       структурная модель запроса → аргументы curl (§5.12)
  Parsing/CurlOutputParser.cs --write-out тайминг + verbose TLS/HTTP, exit code → ErrorClass
  HttpDiagnosticAdapter.cs    адаптер, пишущий в NormalizedResult
  DiagnosticOrchestrator.cs   UI → Orchestrator → Adapter → Parser → DecisionEngine (§7)
  Dns/DnsResolvers.cs         этап 3: System.Net.Dns → Resolve-DnsName (JSON) → nslookup (§5.1, §7, §8)
  Dns/DnsDiagnosticAdapter.cs этап 3: выбор резолвера, кросс-чек ответов, фиксация fallback
  Ip/IpFamilyProbe.cs         этап 3: IPv6 локально отсутствует vs IPv6 сломан (§5.2)
  Tcp/TcpDiagnosticAdapter.cs этап 4: TcpClient + числовые SocketError → ErrorClass (§5.3, §7)
  Tls/TlsDiagnosticAdapter.cs этап 4: разбор рукопожатия, опциональный --insecure кросс-чек (§5.5)
  Proxy/ProxyDiagnosticAdapter.cs  этап 5: CONNECT, SSPI SSO, NO_PROXY, direct-vs-proxy (§5.6)
  Proxy/SystemProxyDetector.cs     этап 5: WinHTTP/PAC baseline за фича-флагом (§5.6, §23)
src/NTW.Cli/                консольный сквозной прогон (удобно для Horizon smoke-тестов)
src/NTW.App.Wpf/            скелет UI: Quick-режим, RU/EN runtime-switch (AC-22)
tests/NTW.Tests/            86 тестов: парсеры, правила, редакция, integrity, storage, security
```

## Сборка и запуск

```bash
dotnet test NTW.sln                                       # 86 тестов
dotnet run --project src/NTW.Cli -- https://host/         # HTTP (как в этапе 2)
dotnet run --project src/NTW.Cli -- dns app.corp.local --server 10.0.0.1
dotnet run --project src/NTW.Cli -- tcp app.corp.local:443
dotnet run --project src/NTW.Cli -- tls https://app.corp.local/ --try-insecure
dotnet run --project src/NTW.Cli -- proxy https://host/ --proxy http://proxy:8080 --sspi
dotnet run --project src/NTW.Cli -- ip https://host/      # форсированный IPv4 vs IPv6
dotnet run --project src/NTW.Cli -- sysproxy             # WinHTTP/PAC baseline (за флагом)
```

Под Windows: `dotnet build NTW.Windows.sln` — соберётся и WPF-приложение.

## Что уже закрыто из AC

| AC | Где |
|---|---|
| AC-01, AC-02, AC-09, AC-10, AC-16, AC-17, AC-20 | `Storage/AppPaths.cs`, отсутствие служб/Docker/сети в рантайме |
| AC-03 | `HttpDiagnosticAdapter` + `DiagnosticOrchestrator` |
| AC-11 | `CapabilitySnapshot` гейты + `SkippedForCapability` в `CurlCommandBuilder` |
| AC-15 | `SafeProcessRunner` (ArgumentList, `UseShellExecute=false`) + тесты на инъекции |
| AC-18 | `DecisionEngine` + приоритеты правил; «нормальные» наблюдения не перебивают объяснение сбоя |
| AC-19 | `CurlOutputParser.ParseTiming` — пофазный тайминг из `--write-out` |
| AC-21 | `BinaryIntegrity` + блокирующая проверка до первого запуска curl |
| AC-22 | `Localization` (RU/EN без перезапуска) |
| AC-23 | `ProxyAuthMode.CurrentWindowsUser` → `--proxy-negotiate --proxy-user :` |
| AC-05 | `Dns/*` + `Ip/IpFamilyProbe` (DNS, форсированные семейства, IPv6-исходы разделены) |
| AC-06 | `Tcp/TcpDiagnosticAdapter` + `Tls/TlsDiagnosticAdapter` + правила TLS/TCP |
| AC-04 (частично) | direct-vs-proxy в `Proxy/ProxyDiagnosticAdapter`; полный Compare — этап 7 |
| AC-07 (частично) | `RedactionPolicy.RedactText` для raw-вывода; полный evidence-пайплайн — этап 8 |

## Решения этапов 3–5

- **DNS: три механизма, приоритет по структурности.** Без указания сервера — `System.Net.Dns`
  (нативный API, ничего не парсится). С указанием сервера — `Resolve-DnsName ... | ConvertTo-Json`.
  Только если PowerShell недоступен — `nslookup`, из вывода которого читаются исключительно
  IP-подобные токены: статусные строки локализованы и не интерпретируются. Использованный механизм
  и причина fallback всегда попадают в evidence.
- **Кросс-чек DNS.** Ответ конкретного сервера сравнивается с ответом резолверов клиента; расхождение
  — самостоятельная находка (split-horizon / устаревшая запись / клиент смотрит не туда).
- **IPv6: два разных исхода.** `IPv6_UNAVAILABLE_LOCAL` (адреса нет или только link-local — норма для
  IPv4-only LAN) и `IPv6_ERROR` (адрес есть, путь не работает — реальная неисправность). Локальное
  состояние определяется через `NetworkInformation`, а не парсингом `ipconfig`.
- **TCP на сокетах.** `TcpClient` + числовой `SocketError` → ErrorClass. Быстрее процесса и, главное,
  не зависит от языка вывода `Test-NetConnection`.
- **TLS-инспекция: три уровня уверенности.** Совпадение с известной инспекционной CA (из конфига) —
  `Confirmed`; неожиданный issuer на внешнем хосте — `Likely`; внутренняя CA на внутреннем хосте —
  норма. Оба списка CA пустые/дефолтные до калибровки, поэтому сильное правило молчит, пока среда не
  описана — вместо ложной уверенности.
- **`--insecure` только как кросс-чек.** Никогда не влияет на статус: если рукопожатие проходит без
  проверки, в evidence пишется «дело в доверии, а не в связности» — это снимает лишнюю эскалацию.
- **SSO не объявляется, если сборка его не умеет.** `UsedCurrentWindowsUser` выставляется только когда
  curl реально мог применить SSPI, иначе в evidence уходит явная запись, что SSO не пробовали.
- **SOCKS не требует отдельного кода** — это схема прокси-URL для curl; нужен только capability-гейт,
  и при его срабатывании тест помечается `Skipped`, а процесс не запускается.
- **Auto-detect системного прокси за фича-флагом** (`EnableSystemProxyAutoDetect`, по умолчанию off) —
  как решено в плане, чтобы §23 «какие типы прокси/auth реально используются» не блокировал этап.
  Реализован через `IWebProxy`, а не через локализованный вывод `netsh winhttp show proxy`; учти, что
  это пользовательская (WinINET) конфигурация, которая может отличаться от машинной WinHTTP.

## Принятые технические решения

- **`--write-out` вместо парсинга текста.** Тайминг, http_code, remote_ip, ssl_verify_result берутся
  из машинного блока `--write-out`, а не из локализуемого текста — прямое следствие принципа §7.
- **Exit code → ErrorClass.** Классификация по числовому коду возврата curl; текст stderr используется
  только чтобы отличить «refused» от «unreachable» внутри кода 7.
- **Секреты не попадают в отображаемую команду, но остаются в argv.** Реальный `--proxy-user` уходит
  процессу, в UI и в evidence показывается `[REDACTED]`.
- **Информационные правила имеют низкий приоритет.** Правило «внутренний PKI на внутреннем хосте —
  норма» не должно перебивать правило, объясняющее сбой (например HTTP 5xx). Это выяснилось на тесте.
- **Список публичных CA — конфигурируемые данные** (`RunContext.ExpectedPublicCaKeywords`), потому что
  эвристику TLS-инспекции придётся калибровать на реальном окружении без пересборки (§23).
- **`MTU_ERROR` и `TestType.Mtu` не заведены** — по ТЗ вводятся только в Phase 2 вместе с §5.18.

## Перед развёртыванием в корпоративной среде

1. Положить валидированную сборку curl (8.21.0 / LibreSSL 4.3.2) в `tools/curl/` рядом с exe.
2. Прописать её SHA-256 в `CurlExpectedSha256` в `ntw.config.json` — иначе integrity-check
   (AC-21) не блокирует подмену бинарника, а только записывает фактический хеш.
3. Заполнить `InternalDomainSuffixes` внутренними зонами — от этого зависит эвристика TLS-инспекции.

## Дальше по плану

Этапы 3–5 (DNS/IPv4-IPv6, TCP/TLS-адаптеры, Proxy) можно вести параллельно: модель данных и
слой безопасного запуска зафиксированы. Затем 6 (repeated/intermittent + rate limiting),
7 (Compare), 8 (Evidence/Incident/Reports), 9 (полный UI), 10–13.
