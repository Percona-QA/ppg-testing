"""Extensions across a major upgrade.

Before the upgrade, tasks/seed_upgrade_extensions.yml creates every extension
the FROM server offers in the database ppg_upgrade_ext (plus PostGIS test
data); after pg_upgrade, the major-upgrade groups install the new major's
extension packages and tasks/update_upgraded_extensions.yml updates the
extensions as a user does. These tests check the result: every extension is
still there, the new server has its files, it is at the new server's version,
the update reported no errors, and the PostGIS results did not change. Two
more checks keep the seeding honest: the FROM release offered every extension
it supports (versions/extensions.py), and nothing was left uncreated without a
known reason.

Only the major-upgrade groups seed ppg_upgrade_ext; everywhere else the tests
skip.
"""
import json
import os
import re
import shlex

import pytest
import testinfra.utils.ansible_runner

from ..versions.extensions import UPGRADE_NOT_CREATED_ALLOWED, expected_upgrade_extensions

testinfra_hosts = testinfra.utils.ansible_runner.AnsibleRunner(
    os.environ['MOLECULE_INVENTORY_FILE']).get_hosts('all')

DB = "ppg_upgrade_ext"
UPDATE_LOG = "/tmp/ppg_upgrade_ext_update.log"


def _psql(host, sql, db=DB):
    with host.sudo("postgres"):
        result = host.run("psql -X -At -v ON_ERROR_STOP=1 -d %s -c %s" % (db, shlex.quote(sql)))
    assert result.rc == 0, "psql failed: %s\n%s" % (sql, result.stderr)
    return result.stdout.strip()


def _rows(host, sql):
    """The rows of a query as a list of dicts."""
    out = _psql(host, "SELECT coalesce(json_agg(t), '[]') FROM (%s) t" % sql)
    return json.loads(out)


@pytest.fixture()
def ext_baseline(host):
    """{extension: version} recorded before the upgrade."""
    with host.sudo("postgres"):
        seeded = host.run("psql -X -At -c \"SELECT 1 FROM pg_database WHERE datname = '%s'\"" % DB)
    if seeded.stdout.strip() != "1":
        pytest.skip("no extensions were seeded before an upgrade (only the major-upgrade groups seed them)")
    rows = _rows(host, "SELECT extname, extversion FROM ppg_upgrade_ext_baseline ORDER BY 1")
    return {r["extname"]: r["extversion"] for r in rows}


def _not_created(host):
    rows = _rows(host, "SELECT extname, reason FROM ppg_upgrade_ext_skipped ORDER BY 1")
    return "\n".join("  %s: %s" % (r["extname"], r["reason"]) for r in rows)


# reasons seed.sql records for extensions left out on purpose
_BY_DESIGN = ("removed from PostgreSQL ", "has its own upgrade tests", "known issue: ")


@pytest.mark.upgrade
def test_from_release_offered_every_supported_extension(ext_baseline, host):
    """Every extension the FROM release supports was there to be created
    (created, or left out with a reason): a package missing from the tools
    install would otherwise just leave its extension untested."""
    from_version = re.sub(r"^(?:ppg|psp)-", "", os.getenv("FROM_VERSION", ""))
    if not from_version:
        pytest.skip("FROM_VERSION is not set")
    expected = expected_upgrade_extensions(from_version, os.environ["MOLECULE_SCENARIO_NAME"])
    offered = set(ext_baseline) | {r["extname"] for r in _rows(host, "SELECT extname FROM ppg_upgrade_ext_skipped")}
    missing = sorted(expected - offered)
    assert not missing, (
        "PG %s did not offer these supported extensions before the upgrade (their packages "
        "are not installed, or ppg/tests/versions/extensions.py is out of date): %s"
        % (from_version, missing))


@pytest.mark.upgrade
def test_extensions_not_created_only_where_expected(ext_baseline, host):
    """Extensions that could not be created before the upgrade are not
    upgrade-tested; each needs a known reason (versions/extensions.py
    UPGRADE_NOT_CREATED_ALLOWED, or left out on purpose)."""
    rows = _rows(host, "SELECT extname, reason FROM ppg_upgrade_ext_skipped ORDER BY 1")
    unexpected = [
        r for r in rows
        if not r["reason"].startswith(_BY_DESIGN)
        and not any(re.fullmatch(p, r["extname"]) for p in UPGRADE_NOT_CREATED_ALLOWED)
    ]
    assert not unexpected, "\n".join(
        ["these extensions could not be created before the upgrade, so they were not tested "
         "(fix it, or add them with the reason to UPGRADE_NOT_CREATED_ALLOWED):"]
        + ["  %s: %s" % (r["extname"], r["reason"]) for r in unexpected])


@pytest.mark.upgrade
def test_extensions_were_seeded_before_the_upgrade(ext_baseline, host):
    # plpgsql alone would mean the seeding created nothing
    assert len(ext_baseline) > 5, (
        "only %s were created before the upgrade; not created:\n%s"
        % (sorted(ext_baseline), _not_created(host)))


@pytest.mark.upgrade
def test_extensions_preserved_across_upgrade(ext_baseline, host):
    after = {r["extname"] for r in _rows(host, "SELECT extname FROM pg_extension")}
    missing = sorted(set(ext_baseline) - after)
    assert not missing, "extensions lost in the upgrade: %s" % missing


@pytest.mark.upgrade
def test_extensions_have_their_files_on_the_new_server(ext_baseline, host):
    """An extension the database has but the new server has no control file
    for: its package for the new major is missing or no longer ships it (the
    PostGIS 3.7 tiger geocoder, which moved to a package of its own). The
    database then cannot update it, and a dump of it does not restore."""
    rows = _rows(
        host,
        "SELECT x.extname, x.extversion FROM pg_extension x "
        "LEFT JOIN pg_available_extensions a ON a.name = x.extname "
        "WHERE a.name IS NULL OR a.default_version IS NULL ORDER BY 1")
    assert not rows, "\n".join(
        ["the new server has no files (control file) for these extensions:"]
        + ["  %s %s" % (r["extname"], r["extversion"]) for r in rows])


@pytest.mark.upgrade
def test_extensions_updated_to_the_new_version(ext_baseline, host):
    rows = _rows(
        host,
        "SELECT x.extname, x.extversion AS installed, a.default_version AS expected "
        "FROM pg_extension x JOIN pg_available_extensions a ON a.name = x.extname "
        "WHERE x.extversion <> a.default_version ORDER BY 1")
    assert not rows, "\n".join(
        ["extensions not at the new server's version after the update:"]
        + ["  %s: %s, expected %s (was %s before the upgrade)"
           % (r["extname"], r["installed"], r["expected"], ext_baseline.get(r["extname"], "-"))
           for r in rows])


@pytest.mark.upgrade
def test_extension_update_reported_no_errors(ext_baseline, host):
    log = host.file(UPDATE_LOG)
    assert log.exists, "%s is missing: the extension update did not run" % UPDATE_LOG
    errors = [line for line in log.content_string.splitlines()
              if "ppg-upgrade:" in line or "ERROR:" in line]
    assert not errors, "\n".join(["the extension update failed:"] + errors)


@pytest.mark.upgrade
def test_postgis_results_unchanged(ext_baseline, host):
    if "postgis" not in ext_baseline:
        pytest.skip("PostGIS was not seeded before the upgrade (no PostGIS on the FROM release)")
    checks = _rows(host, "SELECT name, query, before FROM ppg_upgrade_postgis_checks ORDER BY name")
    assert checks, "no PostGIS checks were recorded before the upgrade"
    changed = []
    for check in checks:
        with host.sudo("postgres"):
            result = host.run("psql -X -At -d %s -c %s" % (DB, shlex.quote(check["query"])))
        after = result.stdout.strip() if result.rc == 0 else "ERROR: %s" % result.stderr.strip()
        if after != check["before"]:
            changed.append("  %s: before %r, after %r" % (check["name"], check["before"], after))
    assert not changed, "\n".join(["PostGIS results changed in the upgrade:"] + changed)


@pytest.mark.upgrade
def test_postgis_index_used_after_upgrade(ext_baseline, host):
    if "postgis" not in ext_baseline:
        pytest.skip("PostGIS was not seeded before the upgrade (no PostGIS on the FROM release)")
    plan = _psql(
        host,
        "SET enable_seqscan = off; EXPLAIN SELECT * FROM ppg_upgrade_places "
        "WHERE geom && ST_MakeEnvelope(0, 0, 10, 10, 4326)")
    assert "ppg_upgrade_places_geom" in plan, plan


@pytest.mark.upgrade
def test_known_issue_extensions_reported(ext_baseline, host):
    """Extensions left out because of an open bug (versions.yml
    known_issue_extensions) are not upgrade-tested: skip visibly, naming them,
    so the run never looks fully green while the bug is open."""
    rows = _rows(host, "SELECT extname, reason FROM ppg_upgrade_ext_skipped "
                       "WHERE reason LIKE 'known issue: %' ORDER BY 1")
    if rows:
        pytest.skip("not upgrade-tested because of open bugs: " + "; ".join(
            "%s (%s)" % (r["extname"], r["reason"][len("known issue: "):]) for r in rows))
