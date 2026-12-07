# Лабораторная работа №2. Настройка ролевой модели безопасности OpenSearch и автоматическое тестирование с Molecule

## Вступление

Вторая лабораторная работа продолжает развитие моей Ansible-роли `opensearch` из первой лабораторной работы. На этот раз задача заключалась в том, чтобы включить в кластере подсистему безопасности, настроить ролевую модель доступа через Security REST API, защитить учётные данные пользователей с помощью Ansible Vault, создать шаблон индекса для потока данных `logs` и покрыть всю роль автоматическими тестами в **Molecule**.

По условию работы нельзя было хранить пароли в открытом виде и использовать сторонние роли. Всю логику инициализации TLS/Security, создания ролей, пользователей, привязок (`role mapping`) и автотестов я реализовал самостоятельно внутри роли `opensearch`.

Стенд остался прежним: управляющий узел на macOS (Apple Silicon `arm64`, `ansible 15.0.0` / `ansible-core 2.22.0`) и виртуальная машина Ubuntu `24.04.3 LTS` (`aarch64`) в гипервизоре UTM с IP-адресом `192.168.64.2`, где развёрнуты OpenSearch и OpenSearch Dashboards версии `3.8.0`.

## 1. Подготовка инструментов и защита секретов

### 1.1. Установка Molecule

Для автоматического тестирования роли на управляющую машину я установил фреймворк **Molecule** через Homebrew и проверил совместимость с установленной версией Ansible:

```bash
brew install molecule
molecule --version
```

В результате получилась связка `molecule 26.12.0` на базе `ansible 2.22.0` с поддержкой встроенного драйвера `default` (`delegated`), который позволяет прогонять сценарии напрямую против существующей виртуальной машины по SSH без запуска вложенных контейнеров внутри ARM-гостя.

![Установка и проверка версии Molecule](assets/molecule_installation.png)

### 1.2. Шифрование паролей через Ansible Vault

Чтобы ни один пароль не попал в Git-репозиторий в открытом виде, я вынес учётные данные администратора OpenSearch и трёх новых пользователей в файл `group_vars/all/vault.yml` и зашифровал его с помощью `ansible-vault`:

```bash
ansible-vault encrypt lab2/group_vars/all/vault.yml --vault-password-file lab2/.vault_pass
head -n 5 lab2/group_vars/all/vault.yml
```

Файл с паролем расшифровки `.vault_pass` был добавлен в `.gitignore` и подключён в `ansible.cfg` через параметр `vault_password_file`, чтобы плейбук и тесты Molecule могли автоматически расшифровывать переменные при запуске без утечки секретов в репозиторий.

![Шифрование файла секретов с помощью Ansible Vault](assets/encrypt.png)

## 2. Расширение Ansible-роли `opensearch`

### 2.1. Архитектура проекта `lab2`

Я сохранил модульную структуру проекта из первой лабораторной работы, дополнив роль задачами настройки безопасности (`tasks/security.yml`), сценарием тестирования (`molecule/default/`) и хранилищем секретов `group_vars/all/vault.yml`:

```text
lab2/
├── ansible.cfg
├── inventory.ini
├── playbook.yml
├── group_vars/
│   └── all/
│       └── vault.yml
├── roles/
│   └── opensearch/
│       ├── defaults/
│       │   └── main.yml
│       ├── vars/
│       │   └── main.yml
│       ├── tasks/
│       │   ├── main.yml
│       │   ├── install.yml
│       │   ├── configure.yml
│       │   ├── verify.yml
│       │   └── security.yml
│       ├── templates/
│       │   ├── opensearch.yml.j2
│       │   ├── opensearch_dashboards.yml.j2
│       │   └── jvm.options.j2
│       ├── handlers/
│       │   └── main.yml
│       ├── files/
│       │   └── opensearch-limits.conf
│       ├── meta/
│       │   └── main.yml
│       └── molecule/
│           └── default/
│               ├── molecule.yml
│               ├── converge.yml
│               └── verify.yml
└── assets/
    └── ...
```

Разберём ключевые изменения в файлах роли:

- **`defaults/main.yml`** — параметр `opensearch_security_enabled` переведён в `true`, схема подключения переключена на `https`, а также добавлены словари пользователей (`logs_writer_user`, `logs_reader_user`, `cluster_admin_user`) и параметры data stream `logs`, ссылающиеся на переменные из `vault.yml`.
- **`templates/opensearch.yml.j2` и `opensearch_dashboards.yml.j2`** — при включённом `opensearch_security_enabled` в конфигурацию OpenSearch подставляются пути к TLS-сертификатам транспортного и HTTP-уровней (`esnode.pem`, `esnode-key.pem`, `root-ca.pem`) и DN администраторского сертификата `kirk`, а Dashboards переводится на работу по HTTPS с учётом самоподписанного сертификата.
- **`tasks/configure.yml`** — добавлена однократная инициализация демо-сертификатов через `install_demo_configuration.sh` (с передачей `OPENSEARCH_PATH_CONF=/etc/opensearch`), установка прав доступа `0640` на `.pem`-файлы и генерация bcrypt-хэша пароля администратора через `hash.sh` с указанием `JAVA_HOME=/usr/share/opensearch/jdk`.
- **`tasks/security.yml`** — новый файл задач, который декларативно настраивает шаблон индекса, data stream, три роли, трёх пользователей и `role mapping` через REST API OpenSearch.
- **`molecule/default/`** — конфигурация окружения Molecule (`molecule.yml`), плейбук применения роли (`converge.yml`) и набор автотестов (`verify.yml`).

### 2.2. Новые параметры роли

| Параметр | Значение по умолчанию | Обоснование выбора |
| :--- | :--- | :--- |
| `opensearch_security_enabled` | `true` | Активирует TLS и Security plugin для работы со Security REST API и разграничения прав. |
| `opensearch_api_scheme` | `"https"` | Автоматически переключает все REST-запросы роли и Dashboards на защищённый протокол при включённом Security plugin. |
| `opensearch_admin_user` | `"admin"` | Учётная запись встроенного суперадминистратора, от имени которого выполняются запросы к Security API. |
| `opensearch_admin_password` | `{{ vault_opensearch_admin_password }}` | Пароль администратора подтягивается из зашифрованного `vault.yml` без хранения в открытом виде. |
| `opensearch_security_users` | `writer`, `reader`, `cluster_admin` | Централизованно описывает трёх тестовых пользователей, их роли и ссылки на пароли из Vault. |
| `opensearch_logs_data_stream` | `"logs"` | Задаёт имя целевого потока данных (data stream) для записи и чтения логов. |
| `opensearch_logs_template_name` | `"logs_template"` | Имя composable-шаблона индекса, необходимого для автоматического создания backing-индексов data stream `logs`. |

### 2.3. Реализация ролевой модели и шаблона индекса

В `tasks/security.yml` я настроил все сущности через идемпотентные запросы `PUT` к REST API OpenSearch (`ansible.builtin.uri`):

1. **Шаблон индекса и поток данных `logs`:**
   - Через `PUT /_index_template/logs_template` создан шаблон с паттернами `["logs", "logs-*"]`, блоком `data_stream: {}`, настройками шардирования (`1` шард, `0` реплик для `single-node`) и маппингом полей `@timestamp` (`date`), `level` (`keyword`), `service` (`keyword`) и `message` (`text`).
   - Через `PUT /_data_stream/logs` инициализирован сам data stream.

2. **Ролевая модель (`/_plugins/_security/api/roles/`):**
   - **Роль записи (`logs_writer`):** разрешает только запись в поток данных `logs` (`indices:data/write/bulk*`, `indices:data/write/index*`, `indices:admin/auto_create` для паттернов `logs`, `logs-*` и внутренних backing-индексов `.ds-logs-*`, а также разрешение `indices:data/write/bulk`, необходимое при маршрутизации `POST /logs/_doc` в data stream). Права на чтение и управление кластером полностью отсутствуют.
   - **Роль чтения (`logs_reader`):** разрешает только поиск и чтение индексов `logs*` (`indices:data/read/*`, `indices:admin/get`, `indices:admin/mappings/get`, `indices:monitor/*` для паттернов `logs`, `logs*`, `.ds-logs-*`). Запись, удаление индексов и доступ к другим индексам запрещены.
   - **Роль администратора кластера (`cluster_admin_custom`):** разрешает просмотр состояния и настройку параметров кластера (`cluster:monitor/*`, `cluster:admin/settings/*`), при этом список `index_permissions` оставлен пустым (`[]`) — доступ к данным любых индексов отсутствует.

3. **Пользователи и привязка ролей (`internalusers` и `rolesmapping`):**
   - Созданы пользователи `logs_writer_user`, `logs_reader_user` и `cluster_admin_user` (с параметром `no_log: true` для исключения утечки секретов в вывод Ansible) и сопоставлены со своими ролями через `/_plugins/_security/api/rolesmapping/<role>`.

## 3. Применение роли и проверка идемпотентности

После обновления конфигурации я запустил плейбук из каталога `lab2`:

```bash
ansible-playbook playbook.yml
```

При первом запуске Ansible сгенерировал TLS-сертификаты, перезапустил OpenSearch в защищённом режиме, синхронизировал `internal_users.yml` через `securityadmin.sh`, создал шаблон `logs_template`, data stream `logs`, три роли и трёх пользователей.

![Первое применение обновлённой роли с настройкой Security REST API](assets/ansible_security.png)

Далее я выполнил повторный прогон плейбука, чтобы убедиться в отсутствии лишних изменений:

```bash
ansible-playbook playbook.yml
```

Все 48 задач завершились со статусом `ok` (`changed=0`, `failed=0`), что подтвердило полную идемпотентность новой логики.

![Проверка идемпотентности плейбука после настройки безопасности](assets/security_run.png)

## 4. Автоматическое тестирование в Molecule

### 4.1. Конфигурация сценария `default`

В директории `roles/opensearch/molecule/default/` я описал сценарий тестирования с использованием драйвера `default` (`delegated`, `managed: false`) и последовательностью шагов `syntax -> converge -> idempotence -> verify`.

В `molecule.yml` указаны параметры подключения к виртуальной машине `192.168.64.2`, путь к ролям и путь к `.vault_pass`, чтобы Molecule могла автоматически расшифровывать `vault.yml` как на этапе `converge`, так и при запуске проверок `verify.yml`.

### 4.2. Реализация тестовых сценариев в `verify.yml`

В плейбуке `molecule/default/verify.yml` я реализовал все четыре проверочных сценария с валидацией кодов ответа и содержимого JSON через модуль `ansible.builtin.assert`:

1. **Тестовый сценарий 0 (базовая проверка после установки):**
   - проверка через `service_facts`, что службы `opensearch.service` и `opensearch-dashboards.service` находятся в состоянии `running` и добавлены в автозапуск (`enabled`);
   - проверка состояния кластера через `GET /_cluster/health` (статус `green` или `yellow`, `number_of_nodes == 1`, `unassigned_shards == 0`);
   - проверка версии OpenSearch (`GET /` -> `3.8.0`) и статуса плагина безопасности (`GET /_plugins/_security/health` -> `UP`);
   - проверка наличия шаблона `logs_template` и потока данных `logs`.

2. **Тестовый сценарий 1 (пользователь с ролью записи `logs_writer_user`):**
   - отправка тестового документа `POST /logs/_doc?refresh=wait_for` — операция завершается успешно (`HTTP 201 Created`, `result: "created"`);
   - попытка выполнить поисковый запрос `GET /logs/_search` под этой же учётной записью — операция отклоняется со статусом `HTTP 403 Forbidden`.

![Выполнение Сценария 0 и Сценария 1 в Molecule](assets/molecule_verify_1.png)

3. **Тестовый сценарий 2 (пользователь с ролью чтения `logs_reader_user`):**
   - поисковый запрос `POST /logs*/_search` успешно находит документ, записанный в Сценарии 1 (`HTTP 200 OK`, `hits.total.value >= 1`);
   - попытки записать новый документ (`POST /logs/_doc`) и удалить поток данных (`DELETE /logs`) отклоняются со статусом `HTTP 403 Forbidden`;
   - для проверки изоляции по шаблону `logs*` от имени `admin` создаётся контрольный индекс `other_audit_index`, после чего попытка прочитать его от имени `logs_reader_user` (`GET /other_audit_index/_search`) закономерно завершается отказом `HTTP 403 Forbidden` (после проверки временный индекс удаляется).

![Выполнение Сценария 2 в Molecule](assets/molecule_verify_2.png)

4. **Тестовый сценарий 3 (администратор кластера `cluster_admin_user`):**
   - запросы на получение настроек кластера (`GET /_cluster/settings?include_defaults=true`), состояния кластера (`GET /_cluster/health`) и версии OpenSearch (`GET /` -> `3.8.0`) выполняются успешно (`HTTP 200 OK`);
   - попытки прочитать (`GET /logs*/_search`) или записать (`POST /logs/_doc`) данные в индексы `logs*` отклоняются со статусом `HTTP 403 Forbidden`.

![Выполнение Сценария 3 и итоговый отчёт Molecule](assets/molecule_verify_3.png)

Запуск `molecule test` подтвердил успешное прохождение всех этапов проверки (`syntax`, `converge`, `idempotence`, `verify`) без единой ошибки (`actions=4 successful=4 failed=0`).

## Выводы

В ходе выполнения второй лабораторной работы я расширил собственную Ansible-роль `opensearch` поддержкой Security plugin, настроил ролевую модель разграничения прав доступа через Security REST API, обеспечил безопасное хранение паролей с помощью Ansible Vault и покрыл роль автоматическими интеграционными тестами в **Molecule**.

На практике разобрался с особенностями маршрутизации записи в data stream в OpenSearch (необходимостью разрешения `indices:data/write/bulk` и доступа к внутренним backing-индексам `.ds-logs-*`), механизмом синхронизации конфигурации через `securityadmin.sh`, а также проверкой идемпотентности и ролевых ограничений через `molecule test`.

![](assets/meme.jpeg)