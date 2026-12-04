# honeypot-lab

![ci](https://github.com/aidarshakirovr/honeypot-lab/actions/workflows/ci.yml/badge.svg)

SOC-лаборатория: настоящий SSH-хонипот **Cowrie** (v3.1.10, из PyPI, в Python venv, без Docker), скрипт атак с localhost, **реальные JSON-логи** Cowrie, 8 Sigma-правил с маппингом на MITRE ATT&CK и `detect.py`, который прогоняет правила по логам и печатает отчёт с алертами.

> Все логи получены на моей машине: Cowrie слушал только `127.0.0.1:2222`, атаки шли только с `127.0.0.1`. Внешних IP и секретов в репозитории нет. Пароли в `userdb.txt` лабораторные.

## Как это устроено

```
attacks/simulate_attacks.py  -> брутфорс, вход, разведка, wget/curl, crontab, authorized_keys (paramiko)
Cowrie (127.0.0.1:2222)      -> var/log/cowrie/cowrie.json
docs/logs/cowrie.json        -> реальный образец логов (342 события)
sigma/*.yml                  -> 8 правил + MITRE ATT&CK теги
detect.py                    -> прогон правил, отчёт
tests/test_detect.py         -> 12 тестов на реальных логах
docs/proof/                  -> вывод detect.py, pytest, конфиг Cowrie
```

## Запуск

Только детектирование (нужен PyYAML):
```bash
pip install -r requirements.txt
python detect.py                      # отчёт
python detect.py --json               # алерты в JSON
python -m pytest -q                   # тесты
```

Воспроизвести сбор логов:
```bash
python3 -m venv venv && . venv/bin/activate
pip install -r requirements-lab.txt
mkdir -p run/etc run/var/lib/cowrie/downloads && cd run
cp ../docs/proof/cowrie.cfg etc/ && cp ../docs/proof/userdb.txt etc/
cowrie start                          # 127.0.0.1:2222
python ../attacks/simulate_attacks.py
cowrie stop                           # логи: var/log/cowrie/cowrie.json
```

## Результаты (реальный прогон)

| Показатель | Значение |
|---|---|
| Событий в логах Cowrie | **342** |
| SSH-сессий | **60** |
| Неудачных входов / успешных | 56 / 4 |
| Введено команд | 28 |
| Событий `file_download` | 2 |
| Правил Sigma | **8** |
| Алертов всего | **30** |
| Тестов | **12, все проходят** |

Алерты по правилам (`docs/proof/detect-output.txt`):

| Правило | Алертов | Уровень | MITRE ATT&CK |
|---|---|---|---|
| SSH brute force (10+ неудач за 5 мин с IP) | 1 | high | T1110.001 Password Guessing |
| Успешный вход после серии неудач (5+ за 10 мин) | 4 | critical | T1078 Valid Accounts, T1110 Brute Force |
| Загрузка файла (wget/curl/file_download) | 4 | high | T1105 Ingress Tool Transfer |
| Закрепление через cron | 1 | high | T1053.003 Cron |
| Закрепление через authorized_keys | 1 | critical | T1098.004 SSH Authorized Keys |
| Разведка (uname, id, passwd, cpuinfo, ps...) | 17 | medium | T1082, T1087.001, T1057 |
| chmod +x на файл в /tmp | 1 | medium | T1222.002 File Permissions Modification |
| Чтение authorized_keys | 1 | medium | T1552.004 Unsecured Credentials: Private Keys |

## Формат правил

Правила в стиле Sigma (YAML: `logsource`, `detection`, `condition`, `tags: attack.tXXXX`). Поля `selection` поддерживают `|contains`, `|startswith`, `|endswith`, `|re`. Пороговые правила описаны блоком `correlation` (`event_count`, `success_after_failures`) — это упрощённое собственное расширение, его не понимает `sigmac`/`pySigma` напрямую, `detect.py` — минимальный собственный интерпретатор.

## Честные ограничения

- Атакующий здесь я сам, с localhost: это учебный набор данных, а не интернет-трафик. Все `src_ip` = `127.0.0.1`, поэтому корреляция «по IP» по сути работает на одном источнике.
- Cowrie не залогировал `file_download` для самих `wget`/`curl` (загрузки с локального http-сервера в этой версии не дали события). Правило загрузки срабатывает по командной строке; два события `file_download` — это захват Cowrie содержимого, записанного через `echo >> /etc/crontab` и `>> authorized_keys`, поэтому они же дают срабатывания.
- Правила на регулярках по командной строке легко обойти обфускацией; это основа для обучения, а не продакшн-детект.
- Hostname сенсора переименован в `honeypot-lab`; в логах нет внешних адресов.
