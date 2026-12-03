-- Before a major upgrade (tasks/seed_upgrade_extensions.yml): create every
-- extension the FROM server offers in the database ppg_upgrade_ext, record
-- them, and load PostGIS test data whose query results the tests compare after
-- the upgrade (ppg/tests/tests_ppg/test_upgrade_extensions.py).
--
-- psql variables: skip_removed (comma-separated extensions the new major no
-- longer ships upstream), skip_excluded (left to their own upgrade tests),
-- skip_known ("name|reason;..." of extensions an open bug keeps from
-- upgrading), to_major.

\set ON_ERROR_STOP 1

-- Extensions not created, and why (also those whose CREATE EXTENSION failed,
-- e.g. they need shared_preload_libraries or must live in another database).
CREATE TABLE ppg_upgrade_ext_skipped (extname text PRIMARY KEY, reason text NOT NULL);
INSERT INTO ppg_upgrade_ext_skipped
SELECT name, 'removed from PostgreSQL ' || :'to_major' || ' upstream'
FROM unnest(string_to_array(:'skip_removed', ',')) AS name WHERE name <> '';
INSERT INTO ppg_upgrade_ext_skipped
SELECT name, 'has its own upgrade tests'
FROM unnest(string_to_array(:'skip_excluded', ',')) AS name WHERE name <> ''
ON CONFLICT DO NOTHING;
INSERT INTO ppg_upgrade_ext_skipped
SELECT split_part(entry, '|', 1), 'known issue: ' || split_part(entry, '|', 2)
FROM unnest(string_to_array(:'skip_known', ';')) AS entry WHERE entry <> ''
ON CONFLICT DO NOTHING;

DO $$
DECLARE
    e record;
BEGIN
    FOR e IN
        SELECT name FROM pg_available_extensions
        WHERE installed_version IS NULL
          AND name NOT IN (SELECT extname FROM ppg_upgrade_ext_skipped)
        ORDER BY name
    LOOP
        BEGIN
            -- CASCADE: dependencies first (postgis_tiger_geocoder -> fuzzystrmatch)
            EXECUTE format('CREATE EXTENSION IF NOT EXISTS %I CASCADE', e.name);
        EXCEPTION WHEN others THEN
            INSERT INTO ppg_upgrade_ext_skipped VALUES (e.name, SQLERRM)
            ON CONFLICT DO NOTHING;
        END;
    END LOOP;
END
$$;

-- What the database has before the upgrade: the tests check that each one is
-- still there afterwards, has its files on the new server and was updated.
CREATE TABLE ppg_upgrade_ext_baseline AS
SELECT extname, extversion FROM pg_extension;

-- PostGIS: data of each kind a user has, and queries whose results must not
-- change. The queries are stored as text (no views or functions of ours that
-- would hold on to PostGIS objects during ALTER EXTENSION ... UPDATE), except
-- for one view, as users have.
CREATE TABLE ppg_upgrade_postgis_checks (name text PRIMARY KEY, query text NOT NULL, before text);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'postgis') THEN
        RETURN;
    END IF;
    EXECUTE $q$
        CREATE TABLE ppg_upgrade_places (id int PRIMARY KEY, name text, geom geometry(Point, 4326));
        INSERT INTO ppg_upgrade_places
        SELECT g, 'p' || g, ST_SetSRID(ST_MakePoint((g * 37 % 360) - 180, (g * 17 % 180) - 90), 4326)
        FROM generate_series(1, 10000) g;
        CREATE INDEX ppg_upgrade_places_geom ON ppg_upgrade_places USING gist (geom);
        CREATE TABLE ppg_upgrade_areas (id int PRIMARY KEY, geom geometry(Polygon, 3857));
        INSERT INTO ppg_upgrade_areas
        SELECT g, ST_Transform(ST_Buffer(ST_SetSRID(ST_MakePoint(g * 0.5, g * 0.25), 4326)::geography, 1000)::geometry, 3857)
        FROM generate_series(1, 100) g;
        CREATE VIEW ppg_upgrade_near_origin AS
        SELECT id, name FROM ppg_upgrade_places
        WHERE ST_DWithin(geom::geography, ST_MakePoint(0, 0)::geography, 2000000);
    $q$;
    INSERT INTO ppg_upgrade_postgis_checks (name, query) VALUES
        ('points', 'SELECT count(*) || '' '' || md5(string_agg(ST_AsText(geom), '','' ORDER BY id)) FROM ppg_upgrade_places'),
        ('polygon areas', 'SELECT count(*) || '' '' || round(sum(ST_Area(geom))) FROM ppg_upgrade_areas'),
        ('transform', 'SELECT ST_AsText(ST_SnapToGrid(ST_Transform(ST_SetSRID(ST_MakePoint(10, 50), 4326), 3857), 0.01))'),
        ('index search', 'SELECT count(*) FROM ppg_upgrade_places WHERE geom && ST_MakeEnvelope(-20, -20, 20, 20, 4326)'),
        ('view', 'SELECT count(*) FROM ppg_upgrade_near_origin');

    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'postgis_raster') THEN
        EXECUTE $q$
            CREATE TABLE ppg_upgrade_rast (id int PRIMARY KEY, r raster);
            INSERT INTO ppg_upgrade_rast
            VALUES (1, ST_AddBand(ST_MakeEmptyRaster(10, 10, 0, 0, 1, -1, 0, 0, 4326), '8BUI'::text, 7, 0));
        $q$;
        INSERT INTO ppg_upgrade_postgis_checks (name, query) VALUES
            ('raster', 'SELECT ST_Value(r, 1, 5, 5) || '' '' || ST_Width(r) || '' '' || ST_SRID(r) FROM ppg_upgrade_rast');
    END IF;

    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'postgis_topology') THEN
        PERFORM topology.CreateTopology('ppg_upgrade_topo', 4326);
        INSERT INTO ppg_upgrade_postgis_checks (name, query) VALUES
            ('topology', 'SELECT name || '' '' || srid FROM topology.topology WHERE name = ''ppg_upgrade_topo''');
    END IF;

    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'postgis_tiger_geocoder') THEN
        INSERT INTO ppg_upgrade_postgis_checks (name, query) VALUES
            ('tiger geocoder', 'SELECT tiger.pprint_addy(tiger.normalize_address(''1 Main St, Boston, MA 02101''))');
    END IF;
END
$$;

-- The results before the upgrade
DO $$
DECLARE
    c record;
    r text;
BEGIN
    FOR c IN SELECT name, query FROM ppg_upgrade_postgis_checks LOOP
        EXECUTE c.query INTO r;
        UPDATE ppg_upgrade_postgis_checks SET before = r WHERE name = c.name;
    END LOOP;
END
$$;

SELECT 'seeded: ' || string_agg(extname || ' ' || extversion, ', ' ORDER BY extname) FROM ppg_upgrade_ext_baseline;
SELECT 'not created: ' || extname || ' (' || reason || ')' FROM ppg_upgrade_ext_skipped ORDER BY extname;
SELECT 'postgis check: ' || name || ' = ' || coalesce(before, '<null>') FROM ppg_upgrade_postgis_checks ORDER BY name;
