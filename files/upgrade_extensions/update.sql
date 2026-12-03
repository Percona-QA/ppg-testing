-- After pg_upgrade, in every database (tasks/update_upgraded_extensions.yml):
-- what a user runs to bring the extensions to the new server's versions.
-- Extensions whose upstream ships no update scripts between PostgreSQL majors
-- (psql variable "recreate", comma-separated; e.g. pgaudit) are dropped and
-- created again, as their upstream documents. The others get
-- ALTER EXTENSION ... UPDATE when their installed version is not the new
-- server's default (as pg_upgrade's update_extensions.sql). The update
-- runs in up to three passes, so an extension that can only be updated after
-- one it depends on still gets there. What still fails is reported as
-- "ppg-upgrade:" warnings, which the tests look for; an extension without its
-- files on the new server is left alone here and reported by the tests.

SELECT set_config('ppg_upgrade.recreate', :'recreate', false) \g /dev/null

DO $$
DECLARE
    e record;
    failed text[] := '{}';
    msg text;
BEGIN
    -- drop and create again, in the schema it was in
    FOR e IN
        SELECT x.extname, n.nspname
        FROM pg_extension x
        JOIN pg_namespace n ON n.oid = x.extnamespace
        JOIN pg_available_extensions a ON a.name = x.extname
        WHERE x.extname = ANY (string_to_array(current_setting('ppg_upgrade.recreate'), ','))
          AND a.default_version IS NOT NULL AND x.extversion <> a.default_version
    LOOP
        BEGIN
            EXECUTE format('DROP EXTENSION %I', e.extname);
            EXECUTE format('CREATE EXTENSION %I SCHEMA %I', e.extname, e.nspname);
            RAISE NOTICE 'ppg-upgrade info - database %: % dropped and created again', current_database(), e.extname;
        EXCEPTION WHEN others THEN
            failed := failed || format('DROP/CREATE EXTENSION %s failed: %s', e.extname, SQLERRM);
        END;
    END LOOP;

    FOR pass IN 1..3 LOOP
        failed := array(SELECT f FROM unnest(failed) f WHERE f LIKE 'DROP/CREATE%');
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
        EXIT WHEN NOT EXISTS (SELECT 1 FROM unnest(failed) f WHERE f NOT LIKE 'DROP/CREATE%');
    END LOOP;
    FOREACH msg IN ARRAY failed LOOP
        RAISE WARNING 'ppg-upgrade: database %: %', current_database(), msg;
    END LOOP;
END
$$;
