-- After pg_upgrade, in every database (tasks/update_upgraded_extensions.yml):
-- what a user runs to bring the extensions to the new server's versions,
-- ALTER EXTENSION ... UPDATE for every extension whose installed version is
-- not the new server's default (as pg_upgrade's update_extensions.sql). It
-- runs in up to three passes, so an extension that can only be updated after
-- one it depends on still gets there. What still fails is reported as
-- "ppg-upgrade:" warnings, which the tests look for; an extension without its
-- files on the new server is left alone here and reported by the tests.

DO $$
DECLARE
    e record;
    failed text[];
    msg text;
BEGIN
    FOR pass IN 1..3 LOOP
        failed := '{}';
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
                failed := failed || format('ALTER EXTENSION %s UPDATE failed: %s', e.extname, SQLERRM);
            END;
        END LOOP;
        EXIT WHEN cardinality(failed) = 0;
    END LOOP;
    FOREACH msg IN ARRAY failed LOOP
        RAISE WARNING 'ppg-upgrade: database %: %', current_database(), msg;
    END LOOP;
END
$$;
