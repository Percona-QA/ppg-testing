"""A small client for the pgAdmin 4 web API, enough to drive what a user does
in the browser: log in, register a server, connect, run a query, back up and
restore a database, Import/Export, and the tools that talk over socket.io
(ERD, Schema Diff, PSQL Tool). Used by the percona-pgadmin4 image tests.

Needs `requests` (it comes with the `docker` Python package) and, for the
socket.io tools, `python-socketio[client]`."""

from __future__ import annotations

import json
import random
import re
import time
from typing import Any

import requests


class PgAdminError(AssertionError):
    pass


class PgAdmin:
    def __init__(self, base_url: str, timeout: float = 30, verify: bool | str = True) -> None:
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.trust_env = False  # never through an HTTP proxy
        self.session.verify = verify  # for https: the CA file to trust
        self.csrf = ""

    # --- plumbing -----------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        # Referer: over HTTPS pgAdmin's CSRF check also wants it, as browsers send
        return {
            "X-pgA-CSRFToken": self.csrf,
            "Content-Type": "application/json",
            "Referer": self.base + "/",
        }

    def get(self, path: str) -> requests.Response:
        return self.session.get(
            self.base + path, headers=self._headers(), timeout=self.timeout
        )

    def post(self, path: str, data: dict[str, Any] | None = None) -> requests.Response:
        return self.session.post(
            self.base + path,
            headers=self._headers(),
            data=json.dumps(data or {}),
            timeout=self.timeout,
        )

    def json_ok(self, resp: requests.Response, what: str) -> Any:
        """The response's data, or a failure that says what pgAdmin answered."""
        try:
            body = resp.json()
        except ValueError:
            raise PgAdminError(f"{what}: HTTP {resp.status_code}, not JSON: {resp.text[:300]}")
        if resp.status_code != 200 or not body.get("success", 1):
            raise PgAdminError(
                f"{what}: HTTP {resp.status_code}: {body.get('errormsg') or resp.text[:300]}"
            )
        # node lists answer in "result", most other calls in "data"
        return body["data"] if body.get("data") is not None else body.get("result")

    # --- what a user does ---------------------------------------------------
    def ping(self) -> str:
        return self.session.get(self.base + "/misc/ping", timeout=self.timeout).text

    def login(self, email: str, password: str) -> None:
        page = self.session.get(self.base + "/login", timeout=self.timeout).text
        m = re.search(r'csrfToken"\s*:\s*"([^"]+)"', page)
        if not m:
            raise PgAdminError("login page has no CSRF token")
        resp = self.session.post(
            self.base + "/authenticate/login",
            data={"email": email, "password": password, "csrf_token": m.group(1)},
            allow_redirects=False,
            timeout=self.timeout,
        )
        # success: a redirect to the browser; failure: back to /login
        if resp.status_code != 302 or "/browser" not in resp.headers.get("Location", ""):
            raise PgAdminError(
                f"login as {email} failed: HTTP {resp.status_code} -> {resp.headers.get('Location')}"
            )
        # the session's CSRF token for API calls, as the browser gets it
        js = self.session.get(self.base + "/browser/js/utils.js", timeout=self.timeout).text
        m = re.search(r"pgAdmin\['csrf_token'\] = '([^']+)'", js)
        if not m:
            raise PgAdminError("no CSRF token after login (/browser/js/utils.js)")
        self.csrf = m.group(1)

    def server_group(self) -> int:
        groups = self.json_ok(self.get("/browser/server_group/nodes/"), "server groups")
        return int(groups[0]["_id"])

    def servers(self, gid: int) -> list[dict[str, Any]]:
        return self.json_ok(self.get(f"/browser/server/nodes/{gid}/"), "servers")

    def add_server(
        self, gid: int, name: str, host: str, port: int, user: str, db: str = "postgres"
    ) -> int:
        """Register a server (as Object > Register > Server); its id."""
        resp = self.post(
            f"/browser/server/obj/{gid}/",
            {
                "name": name,
                "host": host,
                "port": port,
                "username": user,
                "db": db,
                "sslmode": "prefer",
                "connect_now": False,
                "save_password": False,
            },
        )
        try:
            return int(resp.json()["node"]["_id"])  # answered as {"node": {...}}
        except (ValueError, KeyError):
            raise PgAdminError(f"add server {name}: HTTP {resp.status_code}: {resp.text[:300]}")

    def connect(self, gid: int, sid: int, password: str) -> dict[str, Any]:
        return self.json_ok(
            self.post(f"/browser/server/connect/{gid}/{sid}", {"password": password}),
            "connect",
        )

    def databases(self, gid: int, sid: int) -> dict[str, int]:
        nodes = self.json_ok(self.get(f"/browser/database/nodes/{gid}/{sid}/"), "databases")
        return {d["label"]: int(d["_id"]) for d in nodes}

    def create_database_dialog(
        self, gid: int, sid: int, name: str, owner: str = "postgres", encoding: str = "UTF8"
    ) -> int:
        """Create a database as the Create > Database... dialog does (its
        defaults: encoding UTF8, template1); its id."""
        resp = self.post(
            f"/browser/database/obj/{gid}/{sid}/",
            {
                "name": name,
                "datowner": owner,
                "encoding": encoding,
                "datconnlimit": -1,
                "datallowconn": True,
                "is_template": False,
                "datacl": [],
                "seclabels": [],
                "variables": [],
                "schema_res": [],
            },
        )
        try:
            body = resp.json()
        except ValueError:
            body = {}
        if "node" not in body:  # an error is answered as {"errormsg": ...}
            raise PgAdminError(
                f"create database {name}: HTTP {resp.status_code}: "
                f"{body.get('errormsg') or resp.text[:300]}"
            )
        return int(body["node"]["_id"])

    def create_database(self, gid: int, sid: int, name: str) -> None:
        """CREATE DATABASE from the Query Tool on postgres (auto-commit)."""
        self.query(gid, sid, "postgres", f'CREATE DATABASE "{name}"')

    def query(
        self, gid: int, sid: int, database: str, sql: str, wait: float = 60
    ) -> list[list[Any]]:
        """Run sql in the Query Tool on a database (auto-commit, as the Query
        Tool's default) and return its rows."""
        did = self.databases(gid, sid)[database]
        trans = random.randint(1, 9_999_999)
        self.json_ok(
            self.post(
                f"/sqleditor/initialize/sqleditor/{trans}/{gid}/{sid}/{did}",
                {"dbname": database},
            ),
            f"open the Query Tool on {database}",
        )
        try:
            self.json_ok(
                self.post(f"/sqleditor/query_tool/start/{trans}", {"sql": sql}),
                f"run {sql!r}",
            )
            deadline = time.time() + wait
            while True:
                data = self.json_ok(self.get(f"/sqleditor/poll/{trans}"), f"poll {sql!r}")
                if data.get("status") != "Busy":
                    break
                if time.time() > deadline:
                    raise PgAdminError(f"{sql!r} still running after {wait}s")
                time.sleep(0.5)
            if data.get("status") != "Success":
                raise PgAdminError(f"{sql!r}: {data.get('status')}: {data.get('result')}")
            return data.get("result") or []
        finally:
            self.session.delete(
                f"{self.base}/sqleditor/close/{trans}", headers=self._headers(), timeout=self.timeout
            )

    def _wait_job(self, job_id: str, what: str, wait: float) -> dict[str, Any]:
        deadline = time.time() + wait
        while True:
            status = self.get(f"/misc/bgprocess/{job_id}/0/0/").json()
            if status.get("exit_code") is not None:
                return status
            if time.time() > deadline:
                raise PgAdminError(f"{what} still running after {wait}s")
            time.sleep(1)

    @staticmethod
    def _job_output(status: dict[str, Any]) -> str:
        lines = [l[1] if isinstance(l, list) else str(l) for l in status["err"]["lines"]]
        lines += [l[1] if isinstance(l, list) else str(l) for l in status["out"]["lines"]]
        return "\n".join(lines)

    def backup(self, sid: int, database: str, filename: str, wait: float = 120) -> str:
        """Back up a database (custom format) with the image's pg_dump; returns
        the job's output. Fails when pg_dump fails."""
        job = self.json_ok(
            self.post(
                f"/backup/job/{sid}",
                {"file": filename, "format": "custom", "database": database, "type": "objects"},
            ),
            f"start backup of {database}",
        )
        status = self._wait_job(job["job_id"], f"backup of {database}", wait)
        out = self._job_output(status)
        if status["exit_code"] != 0:
            raise PgAdminError(f"backup of {database} failed (exit {status['exit_code']}): {out}")
        return out

    def restore(self, sid: int, database: str, filename: str, wait: float = 120) -> str:
        job = self.json_ok(
            self.post(
                f"/restore/job/{sid}",
                {"file": filename, "format": "custom", "database": database},
            ),
            f"start restore into {database}",
        )
        status = self._wait_job(job["job_id"], f"restore into {database}", wait)
        out = self._job_output(status)
        if status["exit_code"] != 0:
            raise PgAdminError(f"restore into {database} failed (exit {status['exit_code']}): {out}")
        return out

    def import_export(
        self,
        sid: int,
        database: str,
        table: str,
        filename: str,
        is_import: bool,
        schema: str = "public",
        wait: float = 120,
    ) -> str:
        """Import/Export Data... of a table as CSV with a header (psql \\copy
        run by pgAdmin); returns the job's output."""
        what = f"{'import into' if is_import else 'export of'} {table}"
        job = self.json_ok(
            self.post(
                f"/import_export/job/{sid}",
                {
                    "is_import": is_import,
                    "filename": filename,
                    "format": "csv",
                    "header": True,
                    "delimiter": ",",
                    "quote": '"',
                    "escape": '"',
                    "encoding": "UTF8",
                    "database": database,
                    "schema": schema,
                    "table": table,
                },
            ),
            f"start {what}",
        )
        status = self._wait_job(job["job_id"], what, wait)
        out = self._job_output(status)
        if status["exit_code"] != 0:
            raise PgAdminError(f"{what} failed (exit {status['exit_code']}): {out}")
        return out

    # --- tools that talk over socket.io (ERD, Schema Diff, PSQL) -----------
    def _socket(self, namespace: str) -> Any:
        """A socket.io client on the logged-in session, as the browser has."""
        import socketio  # python-socketio[client]

        sio = socketio.Client(http_session=self.session, reconnection=False)
        sio.connect(
            self.base,
            namespaces=[namespace],
            headers={"X-pgA-CSRFToken": self.csrf},
            transports=["websocket", "polling"],
            wait_timeout=self.timeout,
        )
        return sio

    def _emit_and_wait(
        self, namespace: str, event: str, params: dict[str, Any], done: str, failed: str, wait: float
    ) -> Any:
        """Emit event and return the payload of done, or fail with failed's."""
        import threading

        got: dict[str, Any] = {}
        finished = threading.Event()
        sio = self._socket(namespace)
        try:

            def on_done(data: Any) -> None:
                got["ok"] = data
                finished.set()

            def on_failed(data: Any) -> None:
                got["error"] = data
                finished.set()

            sio.on(done, on_done, namespace=namespace)
            sio.on(failed, on_failed, namespace=namespace)
            sio.emit(event, params, namespace=namespace)
            if not finished.wait(wait):
                raise PgAdminError(f"{namespace} {event}: no answer after {wait}s")
        finally:
            sio.disconnect()
        if "error" in got:
            raise PgAdminError(f"{namespace} {event}: {got['error']}")
        return got["ok"]

    def connect_database(self, gid: int, sid: int, database: str) -> int:
        """Connect a database in the Object Explorer (a click on it); its id.
        ERD and Schema Diff use that connection."""
        did = self.databases(gid, sid)[database]
        self.json_ok(
            self.post(f"/browser/database/connect/{gid}/{sid}/{did}"),
            f"connect database {database}",
        )
        return did

    def erd_tables(self, gid: int, sid: int, database: str, wait: float = 60) -> list[str]:
        """Open the ERD Tool on a database; the schema.table of the tables it
        draws."""
        did = self.connect_database(gid, sid, database)
        trans = random.randint(1, 9_999_999)
        self.json_ok(
            self.post(f"/erd/initialize/{trans}/{gid}/{sid}/{did}"),
            f"open the ERD Tool on {database}",
        )
        try:
            tables = self._emit_and_wait(
                "/erd",
                "tables",
                {"trans_id": trans, "sid": sid, "did": did},
                "tables_success",
                "tables_failed",
                wait,
            )
        finally:
            self.session.delete(
                f"{self.base}/erd/close/{trans}/{gid}/{sid}/{did}",
                headers=self._headers(),
                timeout=self.timeout,
            )
        return sorted(f"{t['schema']}.{t['name']}" for t in tables)

    def schema_diff(
        self, sid: int, source_db: str, target_db: str, gid: int, wait: float = 120
    ) -> dict[str, str]:
        """Compare two databases of a server with Schema Diff; {"Tables/<name>":
        {"status": Different | Source Only | Target Only, "diff": the DDL
        Schema Diff would run}} of what is not identical."""
        dbs = {db: self.connect_database(gid, sid, db) for db in (source_db, target_db)}
        trans = random.randint(1, 9_999_999)
        self.json_ok(self.get(f"/schema_diff/initialize/{trans}"), "open Schema Diff")
        try:
            result = self._emit_and_wait(
                "/schema_diff",
                "compare_database",
                {
                    "trans_id": trans,
                    "source_sid": sid,
                    "source_did": dbs[source_db],
                    "target_sid": sid,
                    "target_did": dbs[target_db],
                    "ignore_owner": 0,
                    "ignore_whitespaces": 0,
                    "ignore_tablespace": 0,
                    "ignore_grants": 0,
                },
                "compare_database_success",
                "compare_database_failed",
                wait,
            )
        finally:
            self.session.delete(
                f"{self.base}/schema_diff/close/{trans}", headers=self._headers(), timeout=self.timeout
            )
        return {
            f"{r['label']}/{r['title']}": {"status": r["status"], "diff": r.get("diff_ddl", "")}
            for r in result
            if r.get("status") != "Identical" and "title" in r
        }

    def psql(
        self, gid: int, sid: int, database: str, command: str, expect: str, wait: float = 60
    ) -> str:
        """Open the PSQL Tool on a database, type command and Enter; the
        terminal output once expect shows up in it."""
        import threading

        out: list[str] = []
        state: dict[str, Any] = {}
        seen = threading.Event()
        ns = "/pty"
        did = self.connect_database(gid, sid, database)
        trans = random.randint(1, 9_999_999)
        resp = self.session.post(  # the PSQL Tool's tab, as Tools > PSQL Tool opens it
            f"{self.base}/psql/panel/{trans}",
            params={
                "sgid": gid,
                "sid": sid,
                "did": did,
                "db": database,
                "title": f"{database}/postgres",
                "server_type": "pg",
            },
            headers={"X-pgA-CSRFToken": self.csrf},
            timeout=self.timeout,
        )
        if resp.status_code != 200:
            raise PgAdminError(f"open the PSQL Tool: HTTP {resp.status_code}: {resp.text[:300]}")
        sio = self._socket(ns)
        try:

            def on_output(data: Any) -> None:
                out.append(str(data.get("result", "")) if isinstance(data, dict) else str(data))
                if expect in "".join(out):
                    seen.set()

            def on_error(data: Any) -> None:
                state["error"] = data
                seen.set()

            sio.on("pty-output", on_output, namespace=ns)
            sio.on("conn_error", on_error, namespace=ns)
            sio.on("conn_not_allow", lambda d: on_error("the PSQL Tool is disabled"), namespace=ns)
            sio.emit("start_process", {"sid": sid, "db": database, "stype": "pg"}, namespace=ns)
            sio.emit("resize", {"cols": 120, "rows": 40}, namespace=ns)
            time.sleep(3)  # psql connects and prints its prompt
            # One event for the command and its Enter: pgAdmin handles each event
            # on its own thread, so a separate Enter can reach psql first.
            sio.emit("socket_input", {"input": command + "\r", "key_name": "paste"}, namespace=ns)
            if not seen.wait(wait):
                raise PgAdminError(f"PSQL Tool: {expect!r} not in the output: {''.join(out)[-500:]!r}")
        finally:
            sio.disconnect()
        if "error" in state:
            raise PgAdminError(f"PSQL Tool: {state['error']}")
        return "".join(out)
