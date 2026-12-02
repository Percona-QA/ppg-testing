# percona-pgadmin4 image tests

Starts the `percona-pgadmin4` image next to a Percona PostgreSQL server
(`files/docker-compose.yml`) and tests them together through pgAdmin's web
API, the way a user works in the browser (`files/test_docker.py`):

| Test | What it checks |
|---|---|
| `test_image_labels` | Red Hat ecosystem labels (name, vendor, maintainer, version, ...) |
| `test_pgadmin_version` | pgAdmin's version is `COMPONENT_VERSION` |
| `test_runs_as_the_pgadmin_user_not_root` | runs as UID 5050 |
| `test_bundled_client_tools[14..18]` | `pg_dump`, `pg_restore`, `pg_dumpall`, `psql` of every bundled major |
| `test_client_tools_for_this_server_major` | the image ships the server's major's tools and points pgAdmin at them |
| `test_ui_bundle_is_a_production_build` | the web UI's JavaScript has no development-mode React (`jsxDEV`: blank page after login) |
| `test_ping` | pgAdmin answers `/misc/ping` |
| `test_wrong_password_is_refused` | login with a wrong password fails |
| `test_servers_json_is_imported_at_the_first_start` | `/pgadmin4/servers.json` is imported |
| `test_connect_to_the_server` | register + connect to the server; its major is `SERVER_VERSION`'s |
| `test_query_tool` | a query in the Query Tool returns the server's version |
| `test_create_database_from_the_dialog` | Create > Database... with the dialog's defaults gives a UTF8 database |
| `test_import_export` | Import/Export Data: a table to CSV and back into another database, same rows |
| `test_erd_tool` | the ERD Tool draws the tables of a database |
| `test_schema_diff` | Schema Diff finds a source-only, a target-only and a changed table, nothing else |
| `test_psql_tool` | the PSQL Tool starts the image's psql in a terminal and runs a query |
| `test_backup_and_restore` | Backup (custom format) of a database and Restore into a new one, data checked |
| `test_ui_loads_in_a_browser` | headless Chromium: login form, then the Object Explorer, no JavaScript errors |
| `test_settings_survive_a_restart` | the registered server is still there after a container restart |
| `test_password_from_a_file` | `PGADMIN_DEFAULT_PASSWORD_FILE` (a secret) sets the first user's password |
| `test_tls` | `PGADMIN_ENABLE_TLS` with a certificate in `/certs`: HTTPS with that certificate, login works |
| `test_runs_under_a_random_uid` | starts and answers under a random UID in group 0 (OpenShift) |

`files/pgadmin_api.py` is the small pgAdmin API client the tests use (login
with CSRF, servers, databases, Query Tool, Backup/Restore and Import/Export
jobs, and over socket.io the ERD Tool, Schema Diff and the PSQL Tool).

The PSQL Tool is off by default in pgAdmin; docker-compose.yml turns it on
with `PGADMIN_CONFIG_ENABLE_PSQL=True`, as users must. The password-file and
TLS tests start one more pgAdmin container each, on a free host port.

The API cannot see a page the browser fails to draw, so
`test_ui_loads_in_a_browser` runs `files/ui_check.py` in a Playwright container
(`PLAYWRIGHT_IMAGE`, default `mcr.microsoft.com/playwright/python:v1.63.0-noble`,
amd64 and arm64) on pgAdmin's docker network. The test hosts must be able to
pull it.

The PostgreSQL server is created with `--encoding=UTF8 --locale=C.UTF-8`: our
PostgreSQL images create SQL_ASCII clusters by default (no locale set), and
pgAdmin's Create Database dialog then fails. That is a PostgreSQL image issue,
not pgAdmin's.

## Jenkins

`docker-component-parallel` with `COMPONENT=pgadmin4`. Parameters:

| Parameter | Example |
|---|---|
| `REPOSITORY` | `obs.pg.labs.percona.com/isv/percona/ppg/staging/common/tools/containers/ubi9` |
| `DOCKER_COMPONENT_TAG` / `COMPONENT_VERSION` | `9.17` |
| `SERVER_REPOSITORY` | `obs.pg.labs.percona.com/isv/percona/ppg/staging/18/containers/ubi9` |
| `DOCKER_SERVER_TAG` / `SERVER_VERSION` | `18` / `18.7` |

Nightly QA runs it for every PG major from the `ubi9-pgadmin4-pg<major>`
entries of `ppg:staging:common:tools:containers` (obs-packaging).

## Running locally

```bash
cd docker/pgadmin4/playbooks
ansible-galaxy collection install -r requirements.yml
REPOSITORY=obs.pg.labs.percona.com/isv/percona/ppg/staging/common/tools/containers/ubi9 \
SERVER_REPOSITORY=obs.pg.labs.percona.com/isv/percona/ppg/staging/18/containers/ubi9 \
DOCKER_COMPONENT_TAG=9.17 COMPONENT_VERSION=9.17 DOCKER_SERVER_TAG=18 SERVER_VERSION=18.7 \
ansible-playbook -i localhost, -c local playbook.yml
```

Or only the tests, with the two containers already running (see
`files/docker-compose.yml` for the variables it needs):

```bash
cd docker/pgadmin4/files
PGADMIN_IMAGE=... PG_IMAGE=... PGADMIN_DEFAULT_EMAIL=qa@percona.com \
PGADMIN_DEFAULT_PASSWORD=QaPgAdmin-2026 docker compose up -d
pip install pytest docker requests "python-socketio[client]"   # test_ui_loads_in_a_browser also pulls PLAYWRIGHT_IMAGE
PGADMIN_DEFAULT_EMAIL=qa@percona.com PGADMIN_DEFAULT_PASSWORD=QaPgAdmin-2026 \
SERVER_VERSION=18.7 COMPONENT_VERSION=9.17 pytest -v test_docker.py
```
