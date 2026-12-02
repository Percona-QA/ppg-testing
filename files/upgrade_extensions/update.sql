-- After pg_upgrade, in every database (tasks/update_upgraded_extensions.yml):
-- what a user runs to bring the extensions to the new server's versions.
-- PostGIS through postgis_extensions_upgrade(), then ALTER EXTENSION ... UPDATE
-- for every extension whose installed version is not the new server's default
-- (the same as pg_upgrade's update_extensions.sql). Failures are reported as
-- "ppg-upgrade:" warnings, which the tests look for; an extension without its
-- files on the new server is left alone here and reported by the tests.

DO $$
DECLARE
    e record;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'postgis') THEN
        BEGIN
            PERFORM postgis_extensions_upgrade();
        EXCEPTION WHEN others THEN
            RAISE WARNING 'ppg-upgrade: database %: postgis_extensions_upgrade() failed: %',
                current_database(), SQLERRM;
        END;
    END IF;
    FOR e IN
        SELECT x.extname
        FROM pg_extension x
        JOIN pg_available_extensions a ON a.name = x.extname
        WHERE a.default_version IS NOT NULL AND x.extversion <> a.default_version
        ORDER BY x.extname
    LOOP
        BEGIN
            EXECUTE format('ALTER EXTENSION %I UPDATE', e.extname);
        EXCEPTION WHEN others THEN
            RAISE WARNING 'ppg-upgrade: database %: ALTER EXTENSION % UPDATE failed: %',
                current_database(), e.extname, SQLERRM;
        END;
    END LOOP;
END
$$;
