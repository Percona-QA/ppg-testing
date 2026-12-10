# percona-pgbouncer image tests

Starts the `percona-pgbouncer` image next to a Percona PostgreSQL server image
and a client container (`files/docker-compose-std.yml`, or
`files/docker-compose-tde.yml` with pg_tde), and tests them together with
pytest (`files/test_docker.py`). The pytest run happens on the test machine;
it uses `docker exec` into the client container to connect through pgBouncer.

## What it checks

| Area | Tests |
|---|---|
| Image metadata | Red Hat labels, licenses in `/licenses`, genuine RHEL base, manifest media types, for the PostgreSQL and the pgBouncer image |
| Binary | `pgbouncer` is present and reports `COMPONENT_VERSION`; `tar` is present |
| Pooling | client connection through pgBouncer, admin console (`SHOW STATS`, pool health), `PAUSE`/`RESUME`, `RELOAD`, an unprivileged user, several sessions at once, transaction pooling mode |
| pg_tde (`WITH_TDE=1`, PG 17 and later) | an encrypted table through pgBouncer, the `tde_heap` access method, encryption at rest |

`files/test_docker.py` is the full list.

## Running it

**From Jenkins:** the `docker-component-parallel` job in
[jenkins-pipelines](https://github.com/Percona-Lab/jenkins-pipelines), with
`COMPONENT=pgbouncer`. It runs this group on every OS in its `scenario.yml`.

**Locally:** it is an ordinary Molecule group, so the
[root README quick start](../../README.md#quick-start) applies. The settings
are environment variables (the group declares no parameters), so export them
before the run:

```bash
REPOSITORY=perconalab SERVER_VERSION=<pg version> DOCKER_SERVER_TAG=<pg image tag> \
COMPONENT_VERSION=<pgbouncer version> DOCKER_COMPONENT_TAG=<pgbouncer image tag> \
task run GROUP=docker/pgbouncer OS=rocky-9
```

Use the same values as the Jenkins job you want to reproduce. Unset
variables take the defaults below.

## Settings

Read by `playbooks/playbook.yml` and passed on to pytest:

| Variable | Default | Meaning |
|---|---|---|
| `REPOSITORY` | `percona` | Image prefix: `percona`, `perconalab`, or an OBS registry path |
| `SERVER_REPOSITORY` | `REPOSITORY` | Prefix of the PostgreSQL image, when it differs (OBS puts them in different projects) |
| `SERVER_VERSION` | `18.3` | PostgreSQL version |
| `DOCKER_SERVER_TAG` | `18` | PostgreSQL image tag |
| `COMPONENT_VERSION` | `1.25.1` | pgBouncer version the binary must report |
| `DOCKER_COMPONENT_TAG` | `latest` | pgBouncer image tag |
| `WITH_TDE` | `0` | `1` runs the pg_tde stack and tests (PG 17 and later only) |
| `POSTGRES_USER`, `POSTGRES_PASSWORD` | `postgres`, `mysecretpassword` | PostgreSQL superuser |
| `PGBOUNCER_ADMIN_USER`, `PGBOUNCER_ADMIN_PASS` | `pgbouncer_admin`, `adminpass` | pgBouncer admin console user |
| `PGBOUNCER_PORT` | `6432` | pgBouncer listen port |
| `MAX_CONNECTIONS` | `100` | PostgreSQL `max_connections` |
| `PG_DB` | `postgres` | Database the tests connect to |

How the playbook is put together (tasks, tags, generated files):
[playbooks/ROLE_STRUCTURE.md](playbooks/ROLE_STRUCTURE.md).
