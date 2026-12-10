# percona-pgbackrest image tests

Starts the `percona-pgbackrest` image as a backup repository next to a Percona
PostgreSQL server image (`files/docker-compose-std.yml`, or
`files/docker-compose-tde.yml` with pg_tde), and tests backups with pytest
(`files/test_docker.py`). The pytest run happens on the test machine and
drives the containers with `docker exec`. The first database, the stanza and
the first backup are created in the pytest session setup.

## What it checks

| Area | Tests |
|---|---|
| Image metadata | Red Hat labels, licenses in `/licenses`, genuine RHEL base, manifest media types, for the PostgreSQL and the pgBackRest image |
| Binary | `pgbackrest` is present and reports `COMPONENT_VERSION`; `tar` is present |
| Backups | stanza creation, full and incremental backups, a backup with a recorded timestamp for point-in-time recovery, repository consistency, `pgbackrest info`, `pgbackrest verify` |
| Retention | backup retention and archive retention are enforced |

`files/test_docker.py` is the full list. The restore and point-in-time
recovery tests in it are commented out for now.

## Running it

**From Jenkins:** the `docker-component-parallel` job in
[jenkins-pipelines](https://github.com/Percona-Lab/jenkins-pipelines), with
`COMPONENT=pgbackrest`. It runs this group on every OS in its `scenario.yml`.

**Locally:** it is an ordinary Molecule group, so the
[root README quick start](../../README.md#quick-start) applies. The settings
are environment variables (the group declares no parameters), so export them
before the run:

```bash
REPOSITORY=perconalab SERVER_VERSION=<pg version> DOCKER_SERVER_TAG=<pg image tag> \
COMPONENT_VERSION=<pgbackrest version> DOCKER_COMPONENT_TAG=<pgbackrest image tag> \
task run GROUP=docker/pgbackrest OS=rocky-9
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
| `COMPONENT_VERSION` | `2.58.0` | pgBackRest version the binary must report |
| `DOCKER_COMPONENT_TAG` | `latest` | pgBackRest image tag |
| `WITH_TDE` | `0` | `1` runs the pg_tde stack (PG 17 and later only) |

## When a run fails

Run it again with `--keep` (see the
[root README](../../README.md#quick-start)) and log in to the machine. The
compose files and tests are in `/tmp/docker_test`:

```bash
sudo docker ps
sudo docker logs <container>          # the PostgreSQL or the pgBackRest container
cd /tmp/docker_test && sudo docker compose ps
```

How the playbook is put together (tasks, tags):
[playbooks/ROLE_STRUCTURE.md](playbooks/ROLE_STRUCTURE.md).
