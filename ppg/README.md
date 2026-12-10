# PPG server tests

The groups in `ppg/` test the Percona Distribution for PostgreSQL (PPG)
packages, and Percona Server for PostgreSQL 16 (PSP), on every supported
operating system:

* **server**: the server and every tool and extension of a major;
* **meta-server**, **meta-ha**: the `percona-ppg-server` and
  `percona-ppg-server-ha` meta packages;
* **minor-upgrade**, **major-upgrade**: an upgrade from an older release.

Three Jenkins jobs run them: `ppg-multiOS-parallel`, `ppg-upgrade-parallel`
and `ppg`. The OBS QA in obs-packaging starts the first two for every PPG
build.

The tarball tests in `ppg/pg-tarballs` are a separate group with their own jobs.

## Contents

* [The groups](#the-groups)
* [What each group tests](#what-each-group-tests)
* [Jenkins jobs](#jenkins-jobs)
* [Parameters](#parameters)
* [Operating systems](#operating-systems)
* [Running locally](#running-locally)
* [Updating to a new minor release](#updating-to-a-new-minor-release)
* [Adding a new PostgreSQL major](#adding-a-new-postgresql-major)

## The groups

The groups are not in git. `tools/gen_groups.py` generates them from
[`versions.yml`](versions.yml) and the templates in
[`templates/groups/`](../templates/groups/), one directory per major and
group type. `tools/render.py` generates them on the fly, so you never run
`gen_groups.py` yourself, except to read the files:

```bash
python3 tools/gen_groups.py --list     # the group names
python3 tools/gen_groups.py --write    # write them into ppg/ to read them
python3 tools/gen_groups.py --clean    # and remove them again
```

| Group type | Groups | Template |
|---|---|---|
| server | `pg-14` … `pg-19`, `psp-16` | [`server/`](../templates/groups/server/) |
| meta-server | `pg-14-meta-server` … `pg-18-meta-server`, `psp-16-meta-server` | [`meta-server/`](../templates/groups/meta-server/) |
| meta-ha | `pg-14-meta-ha` … `pg-18-meta-ha`, `psp-16-meta-ha` | [`meta-ha/`](../templates/groups/meta-ha/) |
| minor-upgrade | `pg-14-minor-upgrade` … `pg-19-minor-upgrade`, `psp-16-minor-upgrade` | [`minor-upgrade/`](../templates/groups/minor-upgrade/) |
| major-upgrade | `pg-14-major-upgrade` … `pg-19-major-upgrade`, `psp-16-major-upgrade` | [`major-upgrade/`](../templates/groups/major-upgrade/) |

PG 19 has no meta-server or meta-ha group yet: its entry in `versions.yml`
lists only the `types` it has.

What else is in `ppg/`:

| Path | What it is |
|---|---|
| [`versions.yml`](versions.yml) | Per major: the default versions, the OS gates and the small differences between majors that the templates branch on. Its header comment explains every key. |
| [`tests/`](tests/) | The testinfra tests that `verify` runs, and the expected versions they check. |
| `tests/versions/*.py`, `tests/settings.py` | The expected package versions, one entry per release (`ppg-18.7`). |
| [`common/files/`](common/files/) | Files the playbooks copy to the machine. |
| [`pg-tarballs/`](pg-tarballs/) | The tarball group (separate jobs). |

## What each group tests

Every group first sets up the package repository: repo.percona.com with
`percona-release`, or an OBS project when `USE_OBS_REPO` is set.

**server** (`pg-NN`, `psp-16`):
* `converge` installs the server, contrib, the PL languages and every tool
  and extension of that major. That covers pgBackRest, Patroni, pgpool,
  PostGIS, pgvector, pg_repack, pgaudit, set_user, pg_stat_monitor, pg_tde,
  credcheck, etcd and HAProxy; older minors install fewer, as `versions.yml`
  gates them. It then starts the server and checks telemetry. On PG 18 and
  later it sets `io_method`.
* `verify` runs [`tests/tests_ppg/`](tests/tests_ppg/) (`tests/tests_psp/`
  for PSP):
  * the basic tests (`test_bvt.py`): packages and versions, binaries, the
    service, start, stop and restart, creating and dropping every extension,
    package provides, and build flags;
  * the client libraries (`test_components.py`): building against libpq, and
    the Perl, Tcl and Python languages;
  * every tool (`test_tools.py`): its version and a functional check.
* `cleanup` removes the packages.

**meta-server**, **meta-ha**:
* `converge` installs the meta package.
* `verify` checks that it pulled in the right packages
  ([`tests/tests_meta_server/`](tests/tests_meta_server/),
  [`tests/tests_meta_ha/`](tests/tests_meta_ha/)), and for meta-ha that
  Patroni uses Python 3.12.

**minor-upgrade**:
* `converge` installs `FROM_VERSION` with its tools, starts the server and
  writes test data. It then switches the repository to `VERSION` (the OBS
  project with `USE_OBS_REPO`), upgrades the packages and restarts the server.
* `verify` runs the tests marked `upgrade`: the data is still there and
  intact, and the tools and extensions still work.

**major-upgrade**:
* `converge` installs the previous major at `FROM_VERSION` with its tools,
  writes test data, and creates every extension that major offers. It then
  installs the new major at `VERSION`, runs `pg_upgrade` and updates the
  extensions.
* `verify` runs the tests marked `upgrade`, including
  `test_upgrade_extensions.py`: every extension came across, has its files on
  the new server, and was updated to its new version.
* `cleanup` removes the packages.

In `versions.yml`, a major-upgrade entry can say which extensions are not
expected to come across:
* `removed_extensions`: the new major no longer ships them.
* `known_issue_extensions`: an open bug keeps them from upgrading. They are
  reported, and the rest of the upgrade is still tested.

The OS gates in `versions.yml` (`gates:`) stop the run early on an OS where
that version was never released, for example Ubuntu 26.04 before 18.4. A gate
with `action: end_host` or `end_play` ends the run as passed; one with
`action: fail` fails it with its message (PG 17.5 and older on RHEL 10).

## Jenkins jobs

The jobs are defined in
[jenkins-pipelines `ppg/`](https://github.com/Percona-Lab/jenkins-pipelines/tree/master/ppg).
Each job clones ppg-testing at `TESTING_BRANCH`, runs
`tools/render.py --group ppg/<SCENARIO>` and then Molecule on EC2. They all
run on the `min-ol-9-x64` agent, and Jenkins retries a build twice if the
agent is lost.

| Job | What it runs | Started by |
|---|---|---|
| `ppg-multiOS-parallel` | One server, meta-server or meta-ha group on all operating systems (or the `PLATFORMS` list) in parallel, the whole `test` sequence on each. | OBS QA (the `server`, `meta-server` and `meta-ha` lanes of each `ppg/releases/NN` project), or by hand |
| `ppg-upgrade-parallel` | One minor-upgrade or major-upgrade group on all 28 operating systems in parallel. | OBS QA (the `upgrade` lane), or by hand |
| `ppg` | One server, meta-server or meta-ha group on one operating system, step by step (`create`, `converge`, `verify`, `cleanup`, `destroy`). Uncheck `DESTROY_ENV` to keep the machine for debugging. | By hand only |

The two parallel jobs post failures to the `#postgresql-test` Slack channel.

`ppg-upgrade-parallel` skips a scenario, starting no machines, in two cases.
The build description says why:
* its `versions.yml` entry has a `skip_reason`, as `pg-14-major-upgrade` does
  (PG 13 is end-of-life);
* for a minor upgrade, `FROM_VERSION` is not on repo.percona.com yet. For
  example, `pg-19-minor-upgrade` is skipped until 19.0 is released.

For how OBS starts these jobs and gets the results back, see
`docs/PERCONA_OBS_TOOL.md` in
[obs-packaging](https://github.com/percona/obs-packaging), section
"Triggering Jenkins QA pipelines". The jobs to run are set in the `qa:` block
of each `root/ppg/releases/NN/project.yaml` there.

## Parameters

The **Jobs** column says which jobs have the parameter. Defaults are the
Jenkins ones. For a choice, the default is the first choice.

### `ppg-multiOS-parallel` and `ppg`

| Parameter | Default | Jobs | What it does |
|---|---|---|---|
| `SCENARIO` | `pg-14` | both | The group to run, without `ppg/`. The choices are `pg-14` … `pg-19`, `pg-14-meta-ha` … `pg-18-meta-ha`, `pg-14-meta-server` … `pg-18-meta-server`, `psp-16`, `psp-16-meta-ha` and `psp-16-meta-server`. |
| `VERSION` | `ppg-18.4` | both | The release to install, for example `ppg-18.7` or `psp-16.15`. **Always set it**: the Jenkins default is hard-coded and does not follow `versions.yml`. |
| `REPO` | `testing` | both | The repo.percona.com channel: `testing`, `experimental` or `release`. With `USE_OBS_REPO` it picks the OBS channel instead: `testing` is `staging`, `release` is `releases`, `experimental` is `devel`. |
| `IO_METHOD` | `worker` | both | The server's `io_method`: `worker`, `sync` or `io_uring`. PG 18 and later only, other majors ignore it. On RHEL, Rocky and Oracle Linux 8, `io_uring` falls back to `worker`. |
| `MAJOR_REPO` | off | both | Set up the repository for the whole major (`ppg-18`) instead of the minor (`ppg-18.7`). |
| `TESTING_BRANCH` | `main` | both | The ppg-testing branch to run. Use it to test a pull request before merging. |
| `PLATFORM` | `debian-12` | `ppg` | The operating system to run on. |
| `DESTROY_ENV` | on | `ppg` | Delete the machine at the end. Uncheck it to log in and debug; then delete the EC2 instance yourself. |
| `PLATFORMS` | empty (all) | `ppg-multiOS-parallel` | Space-separated operating systems, for example `rocky-9 debian-13`. Empty runs all 28. An unknown name fails the build. |
| `USE_OBS_REPO` | off | `ppg-multiOS-parallel` | Install from OBS instead of repo.percona.com. |
| `OBS_PROJECT` | empty | `ppg-multiOS-parallel` | The full OBS project to install from, for example `isv:percona:PR:pr-42:ppg:staging:18`. Empty: built from `REPO` and the major in `VERSION`. |
| `OBS_HOST` | empty | `ppg-multiOS-parallel` | The OBS download host. Empty: download.opensuse.org. |
| `EXPECTED_VERSIONS` | empty | `ppg-multiOS-parallel` | The expected package versions, one `package=version` per line, for example `percona-pgbackrest=2.59.2`. They replace the ones in `tests/versions/*.py` for this run. OBS QA fills it in. |
| `RUN_LABELS` | `Manual` | `ppg-multiOS-parallel` | Labels for the run, such as `Manual`, `Nightly` or `Release`, used to sort the results. |

### `ppg-upgrade-parallel`

| Parameter | Default | What it does |
|---|---|---|
| `SCENARIO` | `pg-14-minor-upgrade` | The group to run: `pg-14-minor-upgrade` … `pg-19-minor-upgrade`, `pg-14-major-upgrade` … `pg-19-major-upgrade`, `psp-16-minor-upgrade` or `psp-16-major-upgrade`. |
| `FROM_VERSION` | empty | The release to upgrade from. Empty: the scenario's `default_from_version` in `versions.yml`, which is the previous minor (minor upgrade) or the previous major's latest release (major upgrade). |
| `VERSION` | `ppg-18.4` | The release to upgrade to. **Always set it**, as for the other jobs. |
| `FROM_REPO` | `testing` | The repo.percona.com channel to install `FROM_VERSION` from. |
| `TO_REPO` | `testing` | The channel to install `VERSION` from; with `USE_OBS_REPO`, the OBS channel as for `REPO` above. |
| `USE_OBS_REPO` | off | Install `VERSION` from OBS. For a minor upgrade, `FROM_VERSION` still comes from repo.percona.com, since OBS only has the latest minor. For a major upgrade, it comes from OBS too; see `FROM_OBS_PROJECT`. |
| `OBS_PROJECT` | empty | The OBS project for `VERSION`, as for `ppg-multiOS-parallel`. |
| `FROM_OBS_PROJECT` | empty | Major upgrades with `USE_OBS_REPO` only: the OBS project to install `FROM_VERSION` from. Empty: `OBS_PROJECT` with the previous major, so `...:staging:18` becomes `...:staging:17`. |
| `OBS_HOST` | empty | The OBS download host. |
| `EXPECTED_VERSIONS` | empty | Expected versions for the release upgraded to; see above. |
| `TESTING_BRANCH` | `main` | The ppg-testing branch to run. |
| `RUN_LABELS` | `Manual` | Labels for the run. |

## Operating systems

All the groups run on the same 28 operating systems, x86_64 and ARM (`-arm`)
for each:

| Family | Versions |
|---|---|
| Debian | 12, 13 |
| Ubuntu | 22.04 (`jammy`), 24.04 (`noble`), 26.04 (`resolute`) |
| Oracle Linux | 8, 9, 10 |
| RHEL | 8, 9, 10 |
| Rocky Linux | 8, 9, 10 |

The scenario names are `debian-13`, `debian-13-arm`, `ubuntu-noble`,
`ol-9`, `rhel-10-arm` and so on. The list is in
[`catalog/os-lists.yml`](../catalog/os-lists.yml) (`all`). The Jenkins jobs
have their own copy in `ppgOperatingSystemsALL()` in jenkins-pipelines, so a
new OS goes into both.

The OS gates in `versions.yml` skip an OS for releases that never supported
it.

## Running locally

Set up your machine as in the [quick start](../README.md#quick-start). Then
run a group with `task ppg`, giving the scenario and one operating system:

```bash
task list GROUP=ppg/pg-18                    # its OSes and parameters with their defaults

task ppg SCENARIO=pg-18 OS=debian-13 -- --param VERSION=ppg-18.7
task ppg SCENARIO=pg-18 OS=rocky-9 -- --param VERSION=ppg-18.7 --param IO_METHOD=io_uring
task ppg SCENARIO=pg-18-meta-ha OS=ubuntu-noble -- --param VERSION=ppg-18.7
task ppg SCENARIO=pg-18-minor-upgrade OS=debian-13 -- --param FROM_VERSION=ppg-18.6 --param VERSION=ppg-18.7
task ppg SCENARIO=pg-19-major-upgrade OS=rocky-9 -- --param FROM_VERSION=ppg-18.7 --param VERSION=ppg-19.0
```

Locally, the `VERSION` and `FROM_VERSION` defaults come from `versions.yml`,
so you can leave them out to test the current release. The Jenkins job
defaults are different.

To test packages from OBS, export the OBS settings. They are not group
parameters, so they pass through the environment:

```bash
USE_OBS_REPO=true task ppg SCENARIO=pg-18 OS=debian-13
USE_OBS_REPO=true OBS_PROJECT=isv:percona:PR:pr-42:ppg:staging:18 task ppg SCENARIO=pg-18 OS=debian-13
```

The same works for `OBS_HOST`, `FROM_OBS_PROJECT` and `EXPECTED_VERSIONS`.

The Jenkins-only parameters map to `task` options as follows:
* `PLATFORM` and `PLATFORMS`: `OS=`, one at a time.
* `SCENARIO`: `SCENARIO=`.
* `DESTROY_ENV`: add `-- --keep` to keep the machine.
* `TESTING_BRANCH`: your checkout.

RHEL and the ARM operating systems don't run locally; see
[local/README.md](../local/README.md).

## Updating to a new minor release

When a new minor is released (for example 18.8), the tests need its expected
versions:

1. In [`versions.yml`](versions.yml), bump the major's `default_version`, and
   the `default_from_version` of its minor-upgrade (to the minor before).
   Bump the next major's major-upgrade `default_from_version` too: it repeats
   this major's `default_version`.
2. Add a `ppg-18.8` entry to `tests/versions/ppg.py` and to every component
   file in `tests/versions/` (`pgbackrest.py`, `patroni.py` and so on).
3. Add it to `tests/settings.py`.
4. Run `python3 -m pytest -q tools/tests`. It fails if a major-upgrade
   `default_from_version` doesn't match the previous major's
   `default_version`. It doesn't check that `tests/versions/` has an entry
   for the new default, so check that yourself: a missing entry only shows in
   the run.

`EXPECTED_VERSIONS` lets OBS QA test a build before these tables are updated.

## Adding a new PostgreSQL major

Adding PG 19 (`c0bc2338`, #222) is the example to follow; its diff shows
every file. The steps, for a new major NN:

**In ppg-testing:**

1. **`ppg/versions.yml`.** Add an instance `pg-NN`:
   * `major`, `flavor: ppg` and `default_version: ppg-NN.0`;
   * one section per group type. Start from the previous major and keep only
     what still applies. List the types in `types:` if some are missing, as
     pg-19 does (no meta packages yet);
   * the minor-upgrade `default_from_version` is `ppg-NN.0` until there is a
     second minor;
   * the major-upgrade `default_from_version` is the previous major's
     `default_version`. List under `removed_extensions` any extension the
     previous major has and NN no longer ships.
2. **Expected versions.** Add a `ppg-NN.0` entry to `tests/versions/ppg.py`,
   to every component file in `tests/versions/`, and to `tests/settings.py`.
3. **Templates.** Where the new major packages things differently, branch on
   `major`:
   * in `templates/tasks/install_ppg.yml.j2` (PG 19 added a `-static`
     package);
   * in `templates/tasks/install_ppg_tools.yml.j2` and the cleanup playbooks
     (new or renamed tool packages, for example PostGIS 3.7 on PG 19).

   Per-major knobs go in the instance's `install_tools` section of
   `versions.yml`.
4. **Tests.** In `tests/tests_ppg/`, gate the checks that differ by major on
   `MAJOR_VER`. Add the new groups to `tools/tests/test_gen_groups.py`.
5. **Check:**
   ```bash
   python3 -m pytest -q tools/tests
   python3 tools/migrate_check.py --snapshot
   python3 tools/run.py --list | grep pg-NN
   task ppg SCENARIO=pg-NN OS=debian-13
   ```

**In jenkins-pipelines** (`906eada6`, #4563, did it for PG 19):

6. Add the new scenarios to `vars/ppgScenarios.groovy` (server, meta) and
   `vars/ppgUpgradeScenarios.groovy` (minor and major upgrade). Without that,
   the jobs can't select them.

**In obs-packaging:**

7. Add the QA lanes to `root/ppg/releases/NN/project.yaml` (the `qa:` block):
   * `ppg-multiOS-parallel` with `SCENARIO: pg-NN`;
   * `ppg-upgrade-parallel` with the two upgrade scenarios and
     `FROM_OBS_PROJECT` pointing to the previous major.

   Copy the previous major's entries and change the versions.

The order matters: ppg-testing first (the jobs fail if the group doesn't
exist), then jenkins-pipelines, then obs-packaging.
