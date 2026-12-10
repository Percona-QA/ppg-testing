# ppg-testing

Package and integration tests for Percona's PostgreSQL products: the PPG
distribution (server, extensions and tools), pg_tde, pg_stat_monitor, PSP,
the container images and the binary tarballs.

Every test is a [Molecule](https://ansible.readthedocs.io/projects/molecule/)
scenario: Molecule starts a clean machine for one OS, installs the packages
the way a user does, and runs the checks. The same scenarios run in two
places:

* **CI**: Jenkins jobs in [jenkins-pipelines](https://github.com/Percona-Lab/jenkins-pipelines)
  start the machines on AWS EC2, one per OS, in parallel. Most runs are
  started by the OBS Nightly QA in [obs-packaging](https://github.com/percona/obs-packaging)
  or by hand from Jenkins.
* **Your machine**: the same scenarios on a KVM/libvirt host, for writing and
  debugging tests (see [Quick start](#quick-start)).

## Contents

* [How it works](#how-it-works)
* [Quick start](#quick-start)
* [Repository layout](#repository-layout)
* [Common tasks](#common-tasks)
* [Documentation](#documentation)
* [CI checks on this repository](#ci-checks-on-this-repository)

## How it works

A few words used everywhere in this repository:

| Term | Meaning |
|---|---|
| **group** | One test suite, one directory with a `scenario.yml`, for example `pg_tde/tde` or `ppg/pg-17-major-upgrade`. `task list` lists them all. |
| **`scenario.yml`** | The group's descriptor: the OS list, the Molecule sequences, the parameters with their defaults (the same ones the Jenkins job shows) and the Jenkins job settings. It is the only Molecule file in git. |
| **scenario** | One OS of a group, for example `debian-13`. Molecule runs each scenario on its own machine. |
| **sequence** | A named list of steps that Molecule runs one after another, defined in the group's `scenario.yml`. Most runs use the `test` sequence, explained under [What happens in a run](#what-happens-in-a-run). The `destroy` sequence only deletes machines left over from an earlier run. |
| **backend** | Where the machines come from: `ec2` (AWS, on Jenkins) or `delegated` (libvirt, locally). The environment variable `driver` selects it; `local/env.sh` sets it for local runs. |

### What happens in a run

1. `tools/render.py` turns the group's `scenario.yml` into one
   `molecule/<os>/molecule.yml` per OS. These files are generated, not in git.
2. The versioned PPG groups (`ppg/pg-14` … `ppg/pg-19`, their upgrade and meta
   variants, `ppg/psp-16*`) are generated as a whole by `tools/gen_groups.py`
   from `ppg/versions.yml` and `templates/groups/`. They are not in git either.
   `tools/render.py` generates them when it needs them, so `tools/run.py`
   and the Jenkins jobs (which call `render.py`) never see them missing.
3. Molecule runs the `test` sequence, one step after another:

   | Step | What it does |
   |---|---|
   | `destroy` | Deletes any machine left over from an earlier run of the same scenario, so the run starts clean. |
   | `create` | Starts a fresh machine: an EC2 instance on Jenkins, a libvirt VM locally (`playbooks/create.yml`). |
   | `prepare` | Gets the OS ready for testing: enables EPEL on RHEL-family systems and installs the base packages the tests need (`playbooks/prepare.yml`). |
   | `converge` | Runs the group's own playbook: installs the Percona packages, configures them and, in most groups, also runs the checks, as Ansible tasks or a pytest run. |
   | `verify` | Only in groups with [testinfra](https://testinfra.readthedocs.io/) tests (the PPG groups): runs them, for example `ppg/tests/tests_ppg/`. |
   | `cleanup` | In the PPG groups except the minor-upgrade ones: removes the installed packages. |
   | `destroy` | Deletes the machine. |

   So a typical group runs `destroy → create → prepare → converge → destroy`,
   and a PPG group adds `verify` (and usually `cleanup`) before the last `destroy`.
4. The expected package versions come from `ppg/tests/versions/*.py` and
   `ppg/tests/settings.py`. The OBS Nightly QA overrides them with
   `EXPECTED_VERSIONS` when it tests a build that is not released yet.

## Quick start

Run one group on your own machine. This takes about five minutes to set up,
plus the run itself. Debian, Ubuntu, Rocky Linux and Oracle Linux run locally;
RHEL (no subscription) and ARM do not. [local/README.md](local/README.md)
explains the local setup in full, including a remote hypervisor.

**1. Install the host tools** (Ubuntu shown; the machine needs KVM):

```bash
sudo apt install -y qemu-kvm libvirt-daemon-system libvirt-clients genisoimage python3-venv
sudo usermod -aG libvirt "$USER"        # then log out and back in
sudo snap install task --classic        # go-task, or see https://taskfile.dev/installation/
```

libvirt needs an active `default` network (installed with libvirt) and a
`default` storage pool. If `virsh pool-list --all` shows no `default` pool:

```bash
virsh -c qemu:///system pool-define-as default dir --target /var/lib/libvirt/images
virsh -c qemu:///system pool-start default
virsh -c qemu:///system pool-autostart default
```

**2. Set up the repository:**

```bash
git clone https://github.com/Percona-QA/ppg-testing.git
cd ppg-testing
task venv       # Python venv with Molecule 3.3.0 and Ansible, in .venv
task check      # checks Molecule, virsh, the ISO tool, and the libvirt network and pool
```

**3. Find a group and its parameters:**

```bash
task list                       # every group
task list GROUP=pg_tde/tde      # its OSes, sequences and parameters with defaults
```

**4. Run it:**

```bash
task tde OS=debian-13 -- --param TDE_BRANCH=release-2.2
```

`task run` works for any group: `task run GROUP=<group> OS="<os> [<os> ...]"`,
with `-- --param NAME=VALUE` to override a parameter. A parameter you export
in the shell is ignored when the group declares it; use `--param`.

**5. Read the results.** Each run writes to `local/runs/<UTC time>-<group>/`:

| File | Content |
|---|---|
| `summary.json` | Passed or failed, per OS, and how long it took |
| `<os>/molecule.log` | The full Molecule and Ansible output |
| `<os>/report.xml` | The test report (JUnit XML), for groups with testinfra tests |

**Keeping the machine.** After the run, the machine is removed. Add `--keep`
to leave it running, for example to log in and look around after a failure:

```bash
task tde OS=debian-13 -- --param TDE_BRANCH=release-2.2 --keep
virsh -c qemu:///system list                     # find the machine
task destroy GROUP=pg_tde/tde OS=debian-13       # remove it when you are done
```

`--keep` skips only the final clean-up; the `test` sequence still starts by
removing a machine left over from a previous run of the same group and OS.

## Repository layout

| Path | What is there |
|---|---|
| `ppg/` | The PPG distribution groups. `ppg/versions.yml` holds the per-major data; the groups themselves are generated (see [How it works](#how-it-works)). `ppg/pg-tarballs` is the one hand-written group. `ppg/tests/` holds their testinfra tests and expected versions. See [ppg/README.md](ppg/README.md). |
| `pg_tde/` | pg_tde: `tde`, `core`, `auxiliary` and `upgrade` groups, and the pg_tde pytest suite (`pg_tde/core/files/pytest/`). |
| `pg_stat_monitor/`, `psp/` | pg_stat_monitor (Percona and PGDG builds) and PSP server tests. |
| `docker/` | Container image tests: `ppg-docker`, `ppg-docker-custom`, `pgadmin4`, `pgbackrest`, `pgbouncer`. |
| `credcheck/`, `patroni/`, `pg_audit/`, `pg_repack/`, `pgaudit13_set_user/`, `pgbackrest/`, `pgbadger/`, `pgbouncer/`, `pgpool/`, `pgvector/`, `postgis/`, `wal2json/` | One group per component (`<component>/setup`). |
| `catalog/` | Shared settings: OS definitions (`os.yml`), OS lists (`os-lists.yml`) and AWS instance sizes and subnets (`aws.yml`). |
| `playbooks/` | Shared Molecule playbooks: create, prepare, destroy, for AWS (`aws/`) and libvirt (`libvirt/`, with the local image list in `images.yml`). |
| `tasks/`, `files/` | Ansible tasks and files shared by the groups (repository setup, package installs, upgrade seeding). |
| `templates/` | Jinja templates: `molecule.yml.j2`, the generated PPG groups (`groups/`), shared install tasks (`tasks/`) and Jenkins jobs (`jenkins/`). |
| `tools/` | The repository's own tools (see below), with their unit tests in `tools/tests/`. |
| `local/` | Local runs: `env.sh` for the libvirt backend, results in `local/runs/` (not in git), and a local Buildbot web UI (`buildbot/`). |
| `misc_tasks/` | Small helper tasks used by some groups. |
| `Taskfile.yml` | The `task` shortcuts: `task --list` shows them. |

The tools:

| Tool | Use |
|---|---|
| `tools/run.py` | Runs a group locally: resolves the parameters, renders, runs Molecule, removes the machine, collects the results. `task run` calls it. |
| `tools/render.py` | Renders `scenario.yml` into the `molecule.yml` files. |
| `tools/gen_groups.py` | Generates the versioned PPG groups (`--write`, `--clean`, `--list`). |
| `tools/gen_jenkins.py` | Generates the Jenkins job files in jenkins-pipelines from the `jenkins:` section of each `scenario.yml`. |
| `tools/migrate_check.py` | Renders every group and compares the result with `tools/tests/snapshot/`. |
| `tools/catalog.py` | Reads `catalog/` for the other tools. |
| `tools/extract_descriptors.py` | One-off migration helper that wrote the first `scenario.yml` files from hand-written `molecule.yml` files. |

## Common tasks

**Run a PPG group.** The PPG groups are named `ppg/pg-<major>[-<type>]`, for
example `ppg/pg-17`, `ppg/pg-18-minor-upgrade` or `ppg/pg-19-major-upgrade`:

```bash
task ppg SCENARIO=pg-19-major-upgrade OS=rocky-9 -- --param FROM_VERSION=ppg-18.7 --param VERSION=ppg-19.0
```

**Test packages from OBS** instead of repo.percona.com. Groups that declare
`USE_OBS_REPO` (see `task list GROUP=...`) take `--param USE_OBS_REPO=true`;
the PPG groups read it from the environment instead:

```bash
USE_OBS_REPO=true task ppg SCENARIO=pg-19 OS=debian-13
```

**Change a test or a playbook.** Edit the group's playbook, tasks or tests,
then run the group locally on one or two OSes before you open a pull request.

**Change a `scenario.yml`, `catalog/`, `templates/` or `ppg/versions.yml`.**
Run the checks the CI runs:

```bash
python3 -m pytest tools/tests/            # unit tests
python3 tools/migrate_check.py --snapshot # rendered molecule.yml files vs. the snapshot
```

If `migrate_check.py` shows a difference you intended,
`python3 tools/migrate_check.py --show <group> <os>` shows it in full; update
the matching file under `tools/tests/snapshot/` in the same commit.

**Prepare for a new minor release.** Bump `default_version` (and the
`default_from_version` of the next major's upgrade groups) in
`ppg/versions.yml`, and the expected package versions in
`ppg/tests/versions/*.py`. The steps are in
[ppg/README.md](ppg/README.md#updating-to-a-new-minor-release).

## Documentation

Everything else, one click away.

**Running tests**

* [local/README.md](local/README.md): local runs on KVM/libvirt, the hypervisor setup, every environment variable.
* [local/buildbot/README.md](local/buildbot/README.md): a web UI over local runs, with release sweeps.
* [ppg/versions.yml](ppg/versions.yml): the header explains the generated PPG groups and their per-major settings.

**Test groups and their Jenkins jobs**

* [ppg/README.md](ppg/README.md): the PPG server, meta-package and upgrade groups; the `ppg`, `ppg-multiOS-parallel` and `ppg-upgrade-parallel` jobs and their parameters; adding a new PostgreSQL major.

**Container image tests**

* [docker/pgadmin4/README.md](docker/pgadmin4/README.md): pgAdmin 4 image tests.
* [docker/pgbackrest/README.md](docker/pgbackrest/README.md) and [its role structure](docker/pgbackrest/playbooks/ROLE_STRUCTURE.md): pgBackRest image tests.
* [docker/pgbouncer/README.md](docker/pgbouncer/README.md) and [its role structure](docker/pgbouncer/playbooks/ROLE_STRUCTURE.md): pgBouncer image tests.

**pg_tde pytest suite** (in `pg_tde/core/files/pytest/`)

* Start here: [understanding the suite](pg_tde/core/files/pytest/docs/understanding_pytest_suite.md), [QA workflow](pg_tde/core/files/pytest/docs/qa_workflow.md), [running it in Docker](pg_tde/core/files/pytest/docker/README.md), [test sections](pg_tde/core/files/pytest/docs/test_sections.md).
* Coverage: [modules by area](pg_tde/core/files/pytest/docs/qa_test_modules.md), [coverage summary](pg_tde/core/files/pytest/docs/qa_test_coverage_executive_summary.md), [workflow summary](pg_tde/core/files/pytest/docs/qa_workflow_executive_summary.md), [dated coverage reports and test catalogs](pg_tde/core/files/pytest/coverage_reports/).
* Upgrades: [upgrade matrix](pg_tde/core/files/pytest/docs/upgrade_matrix.md), [major upgrade](pg_tde/core/files/pytest/docs/major_upgrade.md), [minor upgrade](pg_tde/core/files/pytest/docs/minor_upgrade.md), [CI upgrade scenarios](pg_tde/core/files/pytest/docs/ci_upgrade_scenarios.md), [PostgreSQL 16](pg_tde/core/files/pytest/docs/pg16.md).
* Key providers: [key provider matrix](pg_tde/core/files/pytest/docs/key_provider_matrix.md), [Vault and OpenBao](pg_tde/core/files/pytest/docs/vault.md), [io_uring setup](pg_tde/core/files/pytest/docs/io_uring_system_setup.md).
* KMIP: [start here](pg_tde/core/files/pytest/docs/kmip/README.md), [quick start](pg_tde/core/files/pytest/docs/kmip/quickstart.md), [test catalog](pg_tde/core/files/pytest/docs/kmip/test-catalog.md), [advanced scenarios](pg_tde/core/files/pytest/docs/kmip/advanced-scenarios.md), [CI strategy](pg_tde/core/files/pytest/docs/kmip/ci-strategy.md), [Vault KMIP engine](pg_tde/core/files/pytest/docs/kmip/vault-kmip-engine.md), [vendor sign-off](pg_tde/core/files/pytest/docs/kmip/vendor-signoff.md), [Fortanix lab](pg_tde/core/files/pytest/docs/kmip/vendor-lab-fortanix.md), [Jira verification template](pg_tde/core/files/pytest/docs/kmip/jira-kmip-vault-verification.md).

**CI**

* [.github/workflows/qa-tools.yml](.github/workflows/qa-tools.yml): the checks that run on this repository (below).
* [jenkins-pipelines](https://github.com/Percona-Lab/jenkins-pipelines): the Jenkins jobs that run these groups (`ppg/`).
* [obs-packaging](https://github.com/percona/obs-packaging): the OBS Nightly QA that starts most runs.

## CI checks on this repository

The [qa-tools workflow](.github/workflows/qa-tools.yml) runs on every push and
pull request that changes `catalog/`, `templates/`, `tools/`,
`ppg/versions.yml`, a `scenario.yml` or `local/buildbot/`:

1. `pytest tools/tests/`: the tools' unit tests.
2. `tools/migrate_check.py --snapshot`: the rendered `molecule.yml` files still
   match the snapshot.
3. `tools/gen_jenkins.py --check`: whether the Jenkins jobs in jenkins-pipelines
   still match the `scenario.yml` files. Advisory only: this repository changes
   first, and the Jenkins jobs are regenerated afterwards.
4. On `main` only: asks jenkins-pipelines to regenerate its PPG jobs. That
   opens a pull request there when the jobs changed.

Changes to playbooks, tasks or tests are not run by this workflow. Run the
group yourself, locally or from Jenkins, before you merge.
