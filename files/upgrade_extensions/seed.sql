-- Before a major upgrade (tasks/seed_upgrade_extensions.yml): create every
-- extension the FROM server offers in the database ppg_upgrade_ext and record
-- them, so the tests can check that each one survives the upgrade, has its
-- files on the new server and is updated to the new version
-- (ppg/tests/tests_ppg/test_upgrade_extensions.py).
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
            -- CASCADE: dependencies first (e.g. earthdistance -> cube)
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

SELECT 'seeded: ' || string_agg(extname || ' ' || extversion, ', ' ORDER BY extname) FROM ppg_upgrade_ext_baseline;
SELECT 'not created: ' || extname || ' (' || reason || ')' FROM ppg_upgrade_ext_skipped ORDER BY extname;
