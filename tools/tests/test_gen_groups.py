import pathlib

import pytest
import yaml

from tools import gen_groups, render

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
DATA = gen_groups.load_versions()


def test_expected_group_names():
    names = sorted(gen_groups.group_name(i, t) for i, t in gen_groups.all_groups(DATA))
    assert len(names) == 33
    assert "pg-14" in names
    assert "pg-18-major-upgrade" in names
    assert "psp-16-meta-ha" in names
    # pg-19 is limited to server + upgrades through `types:` in versions.yml
    assert [n for n in names if n.startswith("pg-19")] == [
        "pg-19", "pg-19-major-upgrade", "pg-19-minor-upgrade"]


@pytest.mark.parametrize("instance,type_name", list(gen_groups.all_groups(DATA)))
def test_rendered_yaml_parses(instance, type_name):
    files = gen_groups.render_group(DATA, instance, type_name)
    for rel, content in files.items():
        if rel.endswith(".yml"):
            yaml.safe_load(content)


@pytest.mark.parametrize("instance,type_name", list(gen_groups.all_groups(DATA)))
def test_rendered_scenario_expands(instance, type_name):
    desc = yaml.safe_load(gen_groups.render_group(DATA, instance, type_name)["scenario.yml"])
    names = render.expand_scenarios(desc)
    assert "debian-13" in names


def test_gate_rendering_fail_variant():
    g = dict(name="End play on RedHat 10 and 17.5 and older versions", action="fail",
             msg="Stopping execution on rhel 10 because 17.5 and below are not supported.",
             family="RedHat", os_version="10", version="17.5", op="<=")
    text = gen_groups.render_gate(g)
    assert text.startswith("- name: End play on RedHat 10")
    assert "  fail:\n    msg:" in text
    assert 'ansible_os_family == "RedHat"' in text
    assert "version('17.5', '<=', strict=True)" in text


def test_gate_rendering_end_host_variant():
    g = dict(name="End play on Ubuntu 26 and versions older than 18.4", action="end_host",
             distribution="Ubuntu", os_version="26", version="18.4", op="<")
    text = gen_groups.render_gate(g)
    assert "  meta: end_host" in text
    assert 'ansible_distribution == "Ubuntu"' in text


def test_psp_flavor_delta():
    tasks = gen_groups.render_group(DATA, "psp-16", "server")["tasks/main.yml"]
    assert "replace('psp-','')" in tasks
    assert "install_psp16_tde.yml" in tasks
    assert "Percona Server for PostgreSQL 16" in tasks
    scenario = gen_groups.render_group(DATA, "psp-16", "server")["scenario.yml"]
    assert "tests_psp" in scenario


def test_write_header_marks_files(tmp_path, monkeypatch):
    monkeypatch.setattr(gen_groups, "REPO", tmp_path)
    (tmp_path / "ppg").mkdir()
    (tmp_path / "ppg" / "versions.yml").write_text(
        yaml.safe_dump({"instances": {k: v for k, v in DATA["instances"].items() if k == "pg-17"}}))
    # templates still come from the real repo (loader bound at import time)
    assert gen_groups.write_groups(gen_groups.load_versions()) == 0
    tasks = tmp_path / "ppg" / "pg-17" / "tasks" / "main.yml"
    assert tasks.read_text().startswith(gen_groups.HEADER)
    # second write over generated files succeeds, hand-written file refuses
    assert gen_groups.write_groups(gen_groups.load_versions()) == 0
    tasks.write_text("hand written\n")
    assert gen_groups.write_groups(gen_groups.load_versions()) == 2


def test_shared_tasks_render():
    files = gen_groups.render_shared_tasks(DATA)
    assert sorted(files) == sorted(
        ["tasks/install_ppg%d%s.yml" % (m, s) for m in range(14, 20)
         for s in ("", "_tools", "_extensions")])
    base18 = files["tasks/install_ppg18.yml"]
    assert "percona-postgresql-common-dev" in base18
    assert "Determine required PostgreSQL dev package" not in base18
    # PG 19 moved libpgport.a and the other static libraries into -static
    assert "percona-postgresql19-static" in files["tasks/install_ppg19.yml"]
    assert "percona-postgresql18-static" not in base18
    base17 = files["tasks/install_ppg17.yml"]
    assert "version('17.4', '<=', strict=True)" in base17
    tools14 = files["tasks/install_ppg14_tools.yml"]
    assert "pg_oidc_validator" not in tools14
    assert "base_extensions: ['pg_stat_monitor', 'pgaudit', 'set_user']" in tools14
    tools18 = files["tasks/install_ppg18_tools.yml"]
    assert "percona-pg_oidc_validator18" in tools18
    # PostGIS RPM prefix: 3.5 for 14-18, 3.7 for 19
    assert 'postgis_rhel_package_name_prefix: "percona-postgis35_18"' in tools18
    assert 'postgis_rhel_package_name_prefix: "percona-postgis37_19"' in files["tasks/install_ppg19_tools.yml"]
    # credcheck is installed and preloaded from its first release per major
    # (14.24, 15.19, 16.15, 17.11, 18.6, 19.0): version gate only
    assert "percona-credcheck19" in files["tasks/install_ppg19_tools.yml"]
    assert "percona-postgresql-19-credcheck" in files["tasks/install_ppg19_tools.yml"]
    assert "['credcheck']" in files["tasks/install_ppg19_tools.yml"]
    assert "CREDCHECK_PRELOAD" not in files["tasks/install_ppg19_tools.yml"]
    assert "percona-credcheck18" in tools18
    assert "percona-postgresql-18-credcheck" in tools18
    assert "['credcheck']" in tools18
    assert "version('18.7', '>='" in tools18
    # pg_oidc_validator install gate: <major>.2 by default, 19.0 for pg-19
    assert "version('18.2', '>='" in tools18
    assert "version('19.0', '>='" in files["tasks/install_ppg19_tools.yml"]
    for content in files.values():
        yaml.safe_load(content)


def test_extension_tasks_render():
    """install_ppg<major>_extensions.yml: the extension packages of the tools
    install only, for the new side of a major upgrade -- gated on the version
    being upgraded to, without the services, configs and restarts."""
    files = gen_groups.render_shared_tasks(DATA)
    ext19 = files["tasks/install_ppg19_extensions.yml"]
    for pkg in ("percona-pgaudit19", "percona-pg_repack19", "percona-pg_stat_monitor19",
                "percona-pgaudit19_set_user", "percona-pgvector_19", "percona-pg_tde19",
                "percona-credcheck19", "percona-pg_cron_19", "percona-pgpool-II-pg19-extensions",
                "percona-postgis-tiger-geocoder19", "percona-postgresql-19-postgis-tiger-geocoder"):
        assert pkg in ext19, pkg
    assert 'postgis_rhel_package_name_prefix: "percona-postgis37_19"' in ext19
    # gated on the version upgraded to, never on the FROM version
    assert "pg_version_to_install | string is version" not in ext19
    assert "upgrade_to_pg_version | string is version('19.0', '>='" in ext19
    # the old major's pgpool goes first: the majors' pgpool packages share files
    remove = ext19.index("Remove the pgpool packages of the old major RHEL")
    assert remove < ext19.index("Install percona-pgpool RHEL")
    assert "percona-pgpool-II-pg{{ pg_version_to_install | string | regex_replace" in ext19
    assert "Remove the pgpool packages" not in files["tasks/install_ppg19_tools.yml"]
    for absent in ("patroni", "pgbackrest", "pgbouncer", "pgbadger", "wal2json", "pg_gather",
                   "shared_preload_libraries", "pg_hba", "start_postgres_with_diagnostics",
                   "etcd", "haproxy"):
        assert absent not in ext19, absent
    ext14 = files["tasks/install_ppg14_extensions.yml"]
    assert "percona-pg_tde14" not in ext14  # pg_tde from 17
    assert "percona-postgis35_14" in ext14
    # the full tools install is unchanged: it still gates on its own version
    assert "pg_version_to_install | string is version('19.0', '>='" in files["tasks/install_ppg19_tools.yml"]


def test_major_upgrade_carries_extensions():
    """The major-upgrade groups seed every extension before pg_upgrade,
    install the new major's extension packages and preload list, and update
    the extensions afterwards (tests_ppg/test_upgrade_extensions.py)."""
    for instance in ("pg-15", "pg-16", "pg-17", "pg-18", "pg-19", "psp-16"):
        major = DATA["instances"][instance]["major"]
        main = gen_groups.render_group(DATA, instance, "major-upgrade")["tasks/main.yml"]
        seed = main.index("tasks/seed_upgrade_extensions.yml")
        install = main.index("tasks/install_ppg%d_extensions.yml" % major)
        preload = main.index("Carry shared_preload_libraries over to the new cluster")
        upgrade = main.index("- name: Execute pg_upgrade RHEL")
        update = main.index("tasks/update_upgraded_extensions.yml")
        assert seed < install < preload < upgrade < update, instance
        # credcheck: encrypted passwords allowed only while pg_upgrade restores the roles
        allow = main.index("Allow encrypted passwords in the new cluster for pg_upgrade (credcheck)")
        disallow = main.index("Switch encrypted passwords off again after pg_upgrade (credcheck)")
        assert preload < allow < upgrade < main.index("Fail when pg_upgrade failed") < disallow < update, instance
        removed = {17: '["adminpack", "old_snapshot"]', 18: '["percona_pg_telemetry"]'}.get(major, "[]")
        assert "upgrade_ext_removed: %s" % removed in main, instance
        assert 'upgrade_ext_excluded: ["pg_tde"]' in main
        known = DATA["instances"][instance]["major-upgrade"].get("known_issue_extensions", {})
        assert "upgrade_ext_known_issues: " in main
        for name in known:
            assert '"%s":' % name in main, (instance, name)
        assert "Fail when pg_upgrade failed" in main
        assert 'upgrade_ext_recreate: ["pgaudit"]' in main
        yaml.safe_load(main)


def test_major_upgrade_from_defaults_track_the_from_major():
    """Every major-upgrade default_from_version is a copy of the previous
    major's default_version -- nothing in the file links the two, so a minor
    bump that misses the copies is exactly the drift this catches."""
    for name, inst in DATA["instances"].items():
        got = inst["major-upgrade"]["default_from_version"]
        from_name = gen_groups.from_instance(DATA, name)
        if from_name is None:
            # ppg-13 and older are gone from the file (EOL, no test fixtures
            # left either), so pg-14-major-upgrade has nothing to track: only
            # the flavor and major of its frozen FROM default are checked
            assert got.startswith("ppg-%d." % (inst["major"] - 1)), (
                "ppg/versions.yml: %s major-upgrade default_from_version is %r,"
                " expected a ppg-%d.<minor> (the previous major is EOL and no "
                "longer in this file, so this value is frozen)"
                % (name, got, inst["major"] - 1))
            continue
        want = DATA["instances"][from_name]["default_version"]
        assert got == want, (
            "ppg/versions.yml: %s major-upgrade default_from_version is %r but "
            "instance %s default_version is %r -- major-upgrade starts from the "
            "previous major, so set %s major-upgrade default_from_version to %r"
            % (name, got, from_name, want, name, want))


def test_minor_upgrade_from_defaults_stay_in_the_same_major():
    """minor-upgrade goes minor -> minor inside one major: same flavor, same
    major, and strictly older than the version it upgrades to."""
    for name, inst in DATA["instances"].items():
        if "minor-upgrade" not in inst.get("types", gen_groups.TYPES):
            continue
        to = inst["default_version"]
        got = inst["minor-upgrade"]["default_from_version"]
        prefix = to.rsplit(".", 1)[0] + "."
        assert got.startswith(prefix), (
            "ppg/versions.yml: %s minor-upgrade default_from_version is %r, "
            "expected an older minor of %r (i.e. %s<minor>)"
            % (name, got, to, prefix))
        to_minor = int(to.rsplit(".", 1)[1])
        if to_minor == 0:
            # first minor of a new major: nothing older exists, FROM == TO
            assert got == to
            continue
        assert int(got.rsplit(".", 1)[1]) < to_minor, (
            "ppg/versions.yml: %s minor-upgrade default_from_version %r is not "
            "older than default_version %r -- an upgrade test needs an older "
            "FROM version" % (name, got, to))


def test_validate_rejects_missing_param_defaults():
    import copy
    data = copy.deepcopy(DATA)
    del data["instances"]["pg-17"]["default_version"]
    with pytest.raises(ValueError, match="pg-17 has no default_version"):
        gen_groups.validate(data)
