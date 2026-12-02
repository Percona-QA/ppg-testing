"""Tests for the percona-pgadmin4 image, running next to a Percona PostgreSQL
server (docker-compose.yml). They drive pgAdmin through its web API, as a
user does in the browser: log in, register the server, connect, run queries,
create a database, Backup/Restore, Import/Export, ERD, Schema Diff, the PSQL
Tool; and start the image the ways users do (servers.json, password from a
file, TLS, a random UID).

Environment (set by tasks/main.yml): PGADMIN_PORT, PGADMIN_CONTAINER_NAME,
PG_CONTAINER_NAME, PG_HOST, POSTGRES_PASSWORD, PGADMIN_DEFAULT_EMAIL,
PGADMIN_DEFAULT_PASSWORD, SERVER_VERSION, COMPONENT_VERSION, PGADMIN_IMAGE.
"""

import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

import docker
import pytest

from pgadmin_api import PgAdmin, PgAdminError

client = docker.from_env()

PGADMIN_URL = f"http://localhost:{os.getenv('PGADMIN_PORT', '8080')}"
PGADMIN_CONTAINER = os.getenv("PGADMIN_CONTAINER_NAME", "ppg_pgadmin4")
PGADMIN_IMAGE = os.getenv("PGADMIN_IMAGE", "")
PG_CONTAINER = os.getenv("PG_CONTAINER_NAME", "ppg_server_primary")
PG_HOST = os.getenv("PG_HOST", "pg-primary")  # as pgAdmin sees it
PG_PORT = int(os.getenv("PG_PORT", "5432"))
PG_PASSWORD = os.getenv("POSTGRES_PASSWORD", "mysecretpassword")
EMAIL = os.getenv("PGADMIN_DEFAULT_EMAIL", "qa@percona.com")
PASSWORD = os.getenv("PGADMIN_DEFAULT_PASSWORD", "QaPgAdmin-2026")
SERVER_VERSION = os.getenv("SERVER_VERSION", "18.3")
PG_MAJOR = int(SERVER_VERSION.split(".")[0])
PGADMIN_VERSION = os.getenv("COMPONENT_VERSION", "")

# Red Hat ecosystem image labels
LABEL_NAME = os.getenv("PPG_LABEL_NAME_PGADMIN", "Percona pgAdmin 4")
LABEL_MAINTAINER = os.getenv("PPG_LABEL_MAINTAINER", "Percona Development <info@percona.com>")
LABEL_VENDOR = os.getenv("PPG_LABEL_VENDOR", "Percona")
REQUIRED_LABELS = ("name", "vendor", "version", "release", "summary", "description", "maintainer")
RED_HAT_TRADEMARK = ("Red Hat", "RHEL", "RedHat")

PGADMIN_DIR = "/usr/lib/python3.12/site-packages/pgadmin4"
GENERATED_JS = f"{PGADMIN_DIR}/pgadmin/static/js/generated"  # the web UI's bundles
# headless Chromium for test_ui_loads_in_a_browser (amd64 and arm64)
PLAYWRIGHT_IMAGE = os.getenv("PLAYWRIGHT_IMAGE", "mcr.microsoft.com/playwright/python:v1.63.0-noble")
PLAYWRIGHT_VERSION = PLAYWRIGHT_IMAGE.rsplit(":v", 1)[-1].split("-")[0]  # 1.49.1
UI_CHECK = Path(__file__).with_name("ui_check.py")
BUNDLED_MAJORS = (14, 15, 16, 17, 18)  # client tools the image ships (Dockerfile)


def pgadmin_exec(cmd, user=None):
    """Run a command in the pgAdmin container: (exit code, output)."""
    container = client.containers.get(PGADMIN_CONTAINER)
    rc, out = container.exec_run(["bash", "-c", cmd], user=user or "")
    return rc, out.decode(errors="replace").strip()


def wait_for_ping(url=PGADMIN_URL, timeout=180, verify=True):
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            last = PgAdmin(url, timeout=5, verify=verify).ping()
            if last == "PING":
                return
        except Exception as err:  # not up yet
            last = str(err)
        time.sleep(2)
    pytest.fail(f"pgAdmin at {url} did not answer /misc/ping in {timeout}s: {last}")


def start_pgadmin(environment, files=None, port=8080):
    """Start one more pgAdmin container from the image under test, with files
    copied in before it starts (no bind mounts: SELinux on the RHEL hosts);
    (container, URL on the host). The caller removes it."""
    image = PGADMIN_IMAGE or client.containers.get(PGADMIN_CONTAINER).image.id
    container = client.containers.create(
        image, environment=environment, ports={f"{port}/tcp": None}  # a free host port
    )
    if files:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for path, data in files.items():
                info = tarfile.TarInfo(path.lstrip("/"))
                info.size, info.mode, info.uid, info.gid = len(data), 0o640, 5050, 0
                tar.addfile(info, io.BytesIO(data))
        container.put_archive("/", buf.getvalue())
    container.start()
    container.reload()
    host_port = container.attrs["NetworkSettings"]["Ports"][f"{port}/tcp"][0]["HostPort"]
    scheme = "https" if "PGADMIN_ENABLE_TLS" in environment else "http"
    return container, f"{scheme}://localhost:{host_port}"


def container_failure(container, what):
    container.reload()
    logs = container.logs(tail=40).decode(errors="replace")
    return f"{what} (container {container.status}):\n{logs}"


@pytest.fixture(scope="module")
def pa():
    """A logged-in pgAdmin session."""
    wait_for_ping()
    session = PgAdmin(PGADMIN_URL)
    session.login(EMAIL, PASSWORD)
    return session


@pytest.fixture(scope="module")
def server(pa):
    """The PostgreSQL server, registered and connected: (group id, server id,
    connect answer)."""
    gid = pa.server_group()
    sid = pa.add_server(gid, f"QA PG {PG_MAJOR}", PG_HOST, PG_PORT, "postgres")
    info = pa.connect(gid, sid, PG_PASSWORD)
    return gid, sid, info


# --- the image itself ---------------------------------------------------------


def test_image_labels():
    labels = client.containers.get(PGADMIN_CONTAINER).image.labels
    missing = [k for k in REQUIRED_LABELS if not labels.get(k)]
    assert not missing, f"missing labels: {missing}"
    assert labels["name"] == LABEL_NAME
    assert labels["vendor"] == LABEL_VENDOR
    assert labels["maintainer"] == LABEL_MAINTAINER
    for key in ("name", "vendor", "maintainer"):
        assert not any(t in labels[key] for t in RED_HAT_TRADEMARK), (key, labels[key])
    if PGADMIN_VERSION:
        assert labels["version"] == PGADMIN_VERSION


def test_pgadmin_version():
    rc, out = pgadmin_exec(
        f"cd {PGADMIN_DIR} && python3.12 -c 'import version; print(version.APP_VERSION)'"
    )
    assert rc == 0, out
    if PGADMIN_VERSION:
        assert out.splitlines()[-1] == PGADMIN_VERSION


def test_runs_as_the_pgadmin_user_not_root():
    container = client.containers.get(PGADMIN_CONTAINER)
    assert container.attrs["Config"]["User"] == "5050"
    rc, out = pgadmin_exec("id -u")
    assert (rc, out) == (0, "5050")


@pytest.mark.parametrize("major", BUNDLED_MAJORS)
def test_bundled_client_tools(major):
    """pg_dump, pg_restore, pg_dumpall and psql of every bundled major run, so
    Backup/Restore and the PSQL tool work against that major."""
    for tool in ("pg_dump", "pg_restore", "pg_dumpall", "psql"):
        rc, out = pgadmin_exec(f"/usr/pgsql-{major}/bin/{tool} --version")
        assert rc == 0 and f"(PostgreSQL) {major}." in out, f"{tool} {major}: {out}"


def test_client_tools_for_this_server_major():
    """pgAdmin runs pg_dump/pg_restore of the server's major (or newer): an
    older pg_dump refuses a newer server. The image must ship this major's
    tools and point pgAdmin at them."""
    rc, out = pgadmin_exec(f"test -x /usr/pgsql-{PG_MAJOR}/bin/pg_dump")
    assert rc == 0, (
        f"the image has no PG {PG_MAJOR} client tools (/usr/pgsql-{PG_MAJOR}/bin): "
        f"Backup/Restore against a PG {PG_MAJOR} server cannot work"
    )
    rc, paths = pgadmin_exec("echo \"$PGADMIN_CONFIG_DEFAULT_BINARY_PATHS\"")
    assert f"'pg-{PG_MAJOR}': '/usr/pgsql-{PG_MAJOR}/bin'" in paths, paths


def test_ui_bundle_is_a_production_build():
    """The web UI's JavaScript must be a production build. A development build
    calls React's jsxDEV, which the production React does not have: the page
    stays blank after login (the first 9.17 build: react-checkbox-tree 2.1.x
    resolved by npm instead of the 2.0.2 of upstream's yarn.lock)."""
    rc, out = pgadmin_exec(f"test -d {GENERATED_JS} && ls {GENERATED_JS} | wc -l")
    assert rc == 0 and int(out) > 0, f"no UI bundles in {GENERATED_JS}: {out}"
    # a call, minified as (0,r.jsxDEV)(...) or r.jsxDEV(...), in the .js files
    # (not the .map sources)
    rc, out = pgadmin_exec(
        f"grep -rEo --include='*.js' '.{{0,40}}jsxDEV\\)?\\(.{{0,40}}' {GENERATED_JS} | head -5"
    )
    assert not out, f"development-mode React (calls to jsxDEV) in the UI bundles:\n{out}"


# --- pgAdmin with the server --------------------------------------------------


def test_ping():
    wait_for_ping()


def test_wrong_password_is_refused():
    wait_for_ping()
    with pytest.raises(PgAdminError, match="login as .* failed"):
        PgAdmin(PGADMIN_URL).login(EMAIL, PASSWORD + "-wrong")


def test_servers_json_is_imported_at_the_first_start(pa):
    names = [s["label"] for s in pa.servers(pa.server_group())]
    assert "QA servers.json import" in names, names


def test_connect_to_the_server(server):
    _, _, info = server
    assert info["connected"] is True
    assert info["version"] // 10000 == PG_MAJOR, info["version"]


def test_query_tool(pa, server):
    gid, sid, _ = server
    rows = pa.query(gid, sid, "postgres", "SELECT version(), 40 + 2")
    assert rows[0][1] == 42
    assert f"PostgreSQL {SERVER_VERSION}" in rows[0][0], rows[0][0]


def test_create_database_from_the_dialog(pa, server):
    """Create > Database... with the dialog's defaults (encoding UTF8, from
    template1). Needs a UTF8 server (docker-compose.yml): on a SQL_ASCII one
    PostgreSQL refuses it ("new encoding (UTF8) is incompatible with the
    encoding of the template database")."""
    gid, sid, _ = server
    name = f"qa_dialog_{uuid.uuid4().hex[:8]}"
    pa.create_database_dialog(gid, sid, name)
    assert name in pa.databases(gid, sid)
    rows = pa.query(
        gid,
        sid,
        name,
        "SELECT pg_encoding_to_char(encoding), pg_get_userbyid(datdba) "
        "FROM pg_database WHERE datname = current_database()",
    )
    assert rows == [["UTF8", "postgres"]], rows


def test_import_export(pa, server):
    """Import/Export Data...: export a table to CSV (with a header) and
    import the file into an empty table of another database."""
    gid, sid, _ = server
    tag = uuid.uuid4().hex[:8]
    source, target = f"qa_exp_{tag}", f"qa_imp_{tag}"
    for db in (source, target):
        pa.create_database(gid, sid, db)
        pa.query(gid, sid, db, "CREATE TABLE qa_io (id int PRIMARY KEY, note text, at date)")
    pa.query(
        gid,
        sid,
        source,
        "INSERT INTO qa_io SELECT g, 'row ' || g || ', \"quoted\"', DATE '2026-01-01' + g "
        "FROM generate_series(1, 500) g",
    )
    assert "COPY 500" in pa.import_export(sid, source, "qa_io", f"{source}.csv", is_import=False)
    assert "COPY 500" in pa.import_export(sid, target, "qa_io", f"{source}.csv", is_import=True)
    check = "SELECT count(*)::int, md5(string_agg(id || note || at, ',' ORDER BY id)) FROM qa_io"
    assert pa.query(gid, sid, target, check) == pa.query(gid, sid, source, check)


def test_erd_tool(pa, server):
    """The ERD Tool on a database draws its tables (and reads their keys)."""
    gid, sid, _ = server
    db = f"qa_erd_{uuid.uuid4().hex[:8]}"
    pa.create_database(gid, sid, db)
    pa.query(
        gid,
        sid,
        db,
        "CREATE TABLE customers (id int PRIMARY KEY, name text);"
        "CREATE TABLE orders (id int PRIMARY KEY, customer int REFERENCES customers);",
    )
    assert pa.erd_tables(gid, sid, db) == ["public.customers", "public.orders"]


# Percona Server for PostgreSQL 18 gives every column a pg_attver option with
# its own number, so Schema Diff sees identical columns as different and adds
# "ALTER COLUMN ... SET (pg_attver=N);" to its script. Expected server behaviour:
# the tests leave those statements out.
PG_ATTVER = re.compile(
    r"ALTER TABLE IF EXISTS [^;]*?ALTER COLUMN [^;]*?SET \(pg_attver=\d+\);\s*", re.S
)


def without_pg_attver(diff):
    """Schema Diff's result without what pg_attver alone makes different."""
    out = {}
    for name, d in diff.items():
        ddl = PG_ATTVER.sub("", d["diff"]).strip()
        if d["status"] == "Different" and not ddl:
            continue  # identical apart from pg_attver
        out[name] = {"status": d["status"], "diff": ddl}
    return out


def test_schema_diff(pa, server):
    """Schema Diff of two databases finds a table only in the source, one only
    in the target and one that differs, and nothing else (pg_attver aside)."""
    gid, sid, _ = server
    tag = uuid.uuid4().hex[:8]
    source, target = f"qa_diff_src_{tag}", f"qa_diff_tgt_{tag}"
    pa.create_database(gid, sid, source)
    pa.create_database(gid, sid, target)
    pa.query(gid, sid, source, "CREATE TABLE same (id int); CREATE TABLE changed (id int, note text);"
             "CREATE TABLE only_source (id int)")
    pa.query(gid, sid, target, "CREATE TABLE same (id int); CREATE TABLE changed (id int);"
             "CREATE TABLE only_target (id int)")
    diff = without_pg_attver(pa.schema_diff(sid, source, target, gid))
    statuses = {name: d["status"] for name, d in diff.items()}
    assert statuses == {
        "Tables/changed": "Different",
        "Tables/only_source": "Source Only",
        "Tables/only_target": "Target Only",
    }, "\n".join(f"{name}: {d['status']}\n{d['diff']}" for name, d in diff.items())
    assert "ADD COLUMN note" in diff["Tables/changed"]["diff"], diff["Tables/changed"]["diff"]


def test_psql_tool(pa, server):
    """Tools > PSQL Tool: psql of the image starts in a terminal, connected to
    the database, and runs a query. (ENABLE_PSQL is set in docker-compose.yml,
    as users must; it is off by default.)"""
    gid, sid, _ = server
    out = pa.psql(gid, sid, "postgres", "SELECT 40 + 2 AS answer;", expect="(1 row)")
    assert "psql (" in out and "42" in out, out[-500:]


def test_backup_and_restore(pa, server):
    """Backup (custom format) and Restore with the image's tools, as from the
    database's Backup... and Restore... dialogs."""
    gid, sid, _ = server
    tag = uuid.uuid4().hex[:8]
    source, target = f"qa_src_{tag}", f"qa_restore_{tag}"
    pa.create_database(gid, sid, source)
    pa.query(
        gid,
        sid,
        source,
        "CREATE TABLE qa_pgadmin (id int PRIMARY KEY, note text);"
        "INSERT INTO qa_pgadmin SELECT g, 'row ' || g FROM generate_series(1, 1000) g;",
    )
    pa.backup(sid, source, f"{source}.dump")
    pa.create_database(gid, sid, target)
    pa.restore(sid, target, f"{source}.dump")
    rows = pa.query(gid, sid, target, "SELECT count(*)::int, max(note) FROM qa_pgadmin")
    assert rows == [[1000, "row 999"]], rows


def test_ui_loads_in_a_browser():
    """Log in with headless Chromium (a Playwright container on pgAdmin's
    network): the login form shows, and after login the Object Explorer with
    its Servers group, without uncaught JavaScript errors. The API tests pass
    even when the browser shows a blank page."""
    wait_for_ping()
    pgadmin = client.containers.get(PGADMIN_CONTAINER)
    network = next(iter(pgadmin.attrs["NetworkSettings"]["Networks"]))
    container = client.containers.run(
        PLAYWRIGHT_IMAGE,
        [
            "sh",
            "-c",
            # the image has the browsers; the Python package of the same version
            # is installed at run time
            f"pip install -q --break-system-packages playwright=={PLAYWRIGHT_VERSION} "
            '&& python3 -c "$0" "$@"',
            UI_CHECK.read_text(),
            f"http://{PGADMIN_CONTAINER}:8080",
            EMAIL,
            PASSWORD,
        ],
        network=network,
        ipc_mode="host",  # Chromium needs more shared memory than docker's 64 MB
        init=True,
        detach=True,
    )
    try:
        rc = container.wait(timeout=300)["StatusCode"]
        out = container.logs(stdout=True, stderr=False).decode(errors="replace").strip()
        err = container.logs(stdout=False, stderr=True).decode(errors="replace")[-2000:]
    finally:
        container.remove(force=True)
    assert rc == 0 and out, f"the browser check did not run (exit {rc}): {err}"
    seen = json.loads(out.splitlines()[-1])
    assert seen["login_form"], f"no login form: {seen}"
    assert seen["object_explorer"], f"no Object Explorer after login: {seen}"
    assert not seen["page_errors"], f"JavaScript errors: {seen['page_errors']}"
    assert not seen["failed_requests"], f"pgAdmin files not loaded: {seen['failed_requests']}"


def test_settings_survive_a_restart(pa, server):
    """The registered server is kept in /var/lib/pgadmin (a volume) across a
    container restart."""
    client.containers.get(PGADMIN_CONTAINER).restart(timeout=30)
    wait_for_ping()
    again = PgAdmin(PGADMIN_URL)
    again.login(EMAIL, PASSWORD)
    names = [s["label"] for s in again.servers(again.server_group())]
    assert f"QA PG {PG_MAJOR}" in names, names


def test_password_from_a_file():
    """PGADMIN_DEFAULT_PASSWORD_FILE (a docker/Kubernetes secret) instead of
    PGADMIN_DEFAULT_PASSWORD: the first user is created with the file's
    password (a trailing newline is not part of it)."""
    secret = f"QaFile-{uuid.uuid4().hex[:10]}"
    container, url = start_pgadmin(
        {"PGADMIN_DEFAULT_EMAIL": EMAIL, "PGADMIN_DEFAULT_PASSWORD_FILE": "/run/secrets/pgadmin_password"},
        {"/run/secrets/pgadmin_password": (secret + "\n").encode()},
    )
    try:
        wait_for_ping(url)
        session = PgAdmin(url)
        session.login(EMAIL, secret)
        assert session.server_group()
        with pytest.raises(PgAdminError):
            PgAdmin(url).login(EMAIL, PASSWORD)
    except BaseException:
        print(container_failure(container, "password file"))
        raise
    finally:
        container.remove(force=True)


def test_tls():
    """PGADMIN_ENABLE_TLS with a certificate in /certs: pgAdmin answers over
    HTTPS with that certificate, and login works."""
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = Path(tmp, "server.cert"), Path(tmp, "server.key")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
             "-keyout", str(key), "-out", str(cert)],
            check=True,
            capture_output=True,
        )
        container, url = start_pgadmin(
            {
                "PGADMIN_DEFAULT_EMAIL": EMAIL,
                "PGADMIN_DEFAULT_PASSWORD": PASSWORD,
                "PGADMIN_ENABLE_TLS": "True",
                "PGADMIN_LISTEN_PORT": "8443",
            },
            {"/certs/server.cert": cert.read_bytes(), "/certs/server.key": key.read_bytes()},
            port=8443,
        )
        try:
            assert url.startswith("https://")
            wait_for_ping(url, verify=str(cert))  # fails if not our certificate
            session = PgAdmin(url, verify=str(cert))
            session.login(EMAIL, PASSWORD)
            assert session.server_group()
        except BaseException:
            print(container_failure(container, "TLS"))
            raise
        finally:
            container.remove(force=True)


def test_runs_under_a_random_uid():
    """OpenShift runs images under a random UID in group 0: the image must
    start and answer anyway."""
    image = PGADMIN_IMAGE or client.containers.get(PGADMIN_CONTAINER).image.id
    container = client.containers.run(
        image,
        detach=True,
        user="1000750000:0",
        environment={"PGADMIN_DEFAULT_EMAIL": EMAIL, "PGADMIN_DEFAULT_PASSWORD": PASSWORD},
    )
    try:
        deadline, out = time.time() + 180, ""
        while time.time() < deadline:
            container.reload()
            if container.status == "exited":
                break
            rc, raw = container.exec_run(["curl", "-fsS", "http://localhost:8080/misc/ping"])
            out = raw.decode(errors="replace")
            if rc == 0 and out.strip() == "PING":
                return
            time.sleep(3)
        logs = container.logs(tail=50).decode(errors="replace")
        pytest.fail(f"no PING under a random UID (status {container.status}): {out}\n{logs}")
    finally:
        container.remove(force=True)
