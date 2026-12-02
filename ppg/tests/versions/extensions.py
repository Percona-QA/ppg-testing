DEB_EXTENSIONS = ["pageinspect",
                    "plpython3u",
                    "pg_visibility",
                    "pg_buffercache",
                    "pgstattuple",
                    "cube",
                    "pgrowlocks",
                    "unaccent",
                    "tsm_system_rows",
                    "intarray",
                    "seg",
                    "xml2",
                    "intagg",
                    "pltcl",
                    "btree_gist",
                    "refint",
                    "tablefunc",
                    "dict_int",
                    "pg_prewarm",
                    "pg_freespacemap",
                    "pg_trgm",
                    "earthdistance",
                    "pltclu",
                    "bloom",
                    "hstore",
                    "pg_stat_statements",
                    "ltree",
                    "lo",
                    "dblink",
                    "dict_xsyn",
                    "isn",
                    "plperlu",
                    "tcn",
                    "sslinfo",
                    "jsonb_plpython3u",
                    "amcheck",
                    "pgcrypto",
                    "fuzzystrmatch",
                    "tsm_system_time",
                    "uuid-ossp",
                    "postgres_fdw",
                    "citext",
                    "moddatetime",
                    "insert_username",
                    "btree_gin",
                    "hstore_plpython3u",
                    "adminpack",
                    "autoinc",
                    "plperl",
                    "pg_stat_monitor"
                    ]

RPM_EXTENSIONS = ["hstore",
                    "adminpack",
                    "amcheck",
                    "cube",
                    "insert_username",
                    "autoinc",
                    "bloom",
                    "earthdistance",
                    "intagg",
                    "btree_gin",
                    "file_fdw",
                    "fuzzystrmatch",
                    "btree_gist",
                    "intarray",
                    "citext",
                    "dblink",
                    "dict_xsyn",
                    "lo",
                    "dict_int",
                    "isn",
                    "ltree",
                    "moddatetime",
                    "pgrowlocks",
                    "pageinspect",
                    "pg_trgm",
                    "tcn",
                    "pgstattuple",
                    "pg_buffercache",
                    "xml2",
                    "postgres_fdw",
                    "pg_freespacemap",
                    "pg_prewarm",
                    "pg_visibility",
                    "refint",
                    "pgcrypto",
                    "pg_stat_statements",
                    "seg",
                    "sslinfo",
                    "tablefunc",
                    "tsm_system_rows",
                    "tsm_system_time",
                    "plperlu",
                    "unaccent",
                    "uuid-ossp",
                    "pltcl",
                    "pltclu",
                    "plperl",
                    "pg_stat_monitor"
                    ]


def get_extensions(distro_type):
    """Return the expected extensions list for a molecule scenario name
    (e.g. "debian-12", "ubuntu-noble", "rhel-9"). One list per package
    family serves every supported PG major (14+) and product (ppg/psp).
    """
    if distro_type.startswith(("debian", "ubuntu")):
        return DEB_EXTENSIONS
    return RPM_EXTENSIONS


# --- Major upgrades (tests_ppg/test_upgrade_extensions.py) -----------------
# Extensions of the Percona components each FROM release must offer before a
# major upgrade, on top of the contrib list above: {extension: {major: first
# release of that major that ships it}}. A major missing from the dict ships
# the extension from its first release; None: that major does not ship it.
# These are the install gates of ppg/versions.yml (install_tools) written out
# as a list of what is supported, so a package dropped from the tools install
# by mistake shows up as a missing extension instead of silently not being
# tested.
_POSTGIS = {14: "14.8", 15: "15.3"}
COMPONENT_EXTENSIONS = {
    "pgaudit": {},
    "set_user": {},
    "pg_repack": {},
    "postgis": _POSTGIS,
    "postgis_raster": _POSTGIS,
    "postgis_topology": _POSTGIS,
    "postgis_tiger_geocoder": _POSTGIS,
    "address_standardizer": _POSTGIS,
    "address_standardizer_data_us": _POSTGIS,
    "vector": {14: "14.15", 15: "15.10", 16: "16.6", 17: "17.2"},
    "pg_cron": {14: "14.22", 15: "15.17", 16: "16.13", 17: "17.9", 18: "18.3"},
    "credcheck": {14: "14.25", 15: "15.20", 16: "16.16", 17: "17.12", 18: "18.7", 19: "19.0"},
    "pg_tde": {14: None, 15: None, 16: None, 17: "17.7"},
    # not listed: pg_oidc_validator (a validator module, no control file) and
    # wal2json (an output plugin)
}

# Extensions the seeding may leave uncreated, with why. Anything else it could
# not create fails test_extensions_not_created_only_where_expected. Names are
# regular expressions (full match).
UPGRADE_NOT_CREATED_ALLOWED = {
    "pg_cron": "can only be created in the database cron.database_name (postgres)",
    # Debian's PostGIS packages ship versioned aliases (postgis-3, ...) with
    # no install script of their own
    r".+-3": "Debian PostGIS version alias, not an installable extension",
}

_PLPYTHON3_TRANSFORMS = ["hstore_plpython3u", "jsonb_plpython3u", "ltree_plpython3u"]


def expected_upgrade_extensions(from_version, distro_type):
    """The extensions a FROM release (e.g. "18.7") must offer on a molecule
    scenario (e.g. "ubuntu-noble"): the contrib list of its package family
    plus the components that release ships."""
    from packaging import version as _v

    from_v = _v.parse(from_version)
    major = from_v.major
    expected = set(get_extensions(distro_type))
    if major >= 17:
        expected.discard("adminpack")  # dropped in PostgreSQL 17
    # the plpython3u transforms are only packaged on Debian (as in test_bvt)
    if not distro_type.startswith("debian"):
        expected -= set(_PLPYTHON3_TRANSFORMS)
    for name, firsts in COMPONENT_EXTENSIONS.items():
        if major in firsts and firsts[major] is None:
            continue
        first = firsts.get(major)
        if first is None or from_v >= _v.parse(first):
            expected.add(name)
    return expected
