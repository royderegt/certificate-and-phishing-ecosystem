"""DuckDB-backed store for CT entries.

Holds CTEntryStore which encapsulates the connection, table creation and inserts.
"""
import json
import duckdb


class CTEntryStore:
    """Small wrapper around a DuckDB connection for storing CT entries."""

    def __init__(self, db_path: str):
        # open or create the DuckDB file
        self.con = duckdb.connect(database=db_path, read_only=False)
        self._ensure_table()

    def _ensure_table(self) -> None:
        # store parsed metadata directly in ct_entries; do not store raw leaf/extra blobs
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS ct_entries (
                log_index BIGINT PRIMARY KEY,
                leaf_timestamp TIMESTAMP,
                entry_type INTEGER,
                subject_cn VARCHAR,
                subject_alternative_names VARCHAR,
                issuer VARCHAR,
                not_before TIMESTAMP,
                not_after TIMESTAMP,
                serial_number VARCHAR,
                cert_type VARCHAR
            )
            """
        )

    def insert_entry(self, idx: int, meta: dict) -> None:
        """Insert parsed metadata for a CT entry into ct_entries.

        Expects `meta` as produced by `CTEntryParser.parse_entry()`.
        """
        first = meta.get("first_cert") or {}
        leaf_ts = meta.get("leaf_timestamp")
        entry_type = meta.get("entry_type")
        subject_cn = first.get("subject_cn") if first else None
        sans = first.get("subject_alternative_names") if first else None
        issuer = first.get("issuer") if first else None
        not_before = first.get("not_before") if first else None
        not_after = first.get("not_after") if first else None
        serial_number = str(first.get("serial_number")) if first and first.get("serial_number") is not None else None
        cert_type = meta.get("cert_type")

        # Ensure SANs are JSON-serializable: coerce entries to strings
        try:
            if sans is not None:
                coerced_sans = [str(s) for s in sans]
                sans_json = json.dumps(coerced_sans)
            else:
                sans_json = None
        except Exception:
            # fallback to json.dumps with default=str and log the offending object
            try:
                sans_json = json.dumps(sans, default=str) if sans is not None else None
            except Exception as e:
                sans_json = None
                try:
                    import logging
                    logging.getLogger("scan_ct.db").warning("Failed to JSON-serialize SANs for idx=%s: %s", idx, repr(sans))
                except Exception:
                    pass

        try:
            self.con.execute(
                "INSERT INTO ct_entries (log_index, leaf_timestamp, entry_type, subject_cn, subject_alternative_names, issuer, not_before, not_after, serial_number, cert_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (idx, leaf_ts, entry_type, subject_cn, sans_json, issuer, not_before, not_after, serial_number, cert_type),
            )
        except Exception:
            # ignore duplicates or transient errors for now
            pass

    def insert_entries(self, rows: list[tuple]) -> int:
        """Bulk insert multiple rows provided as (idx, meta) tuples.

        Returns the number of rows successfully inserted.
        """
        params = []
        for idx, meta in rows:
            first = meta.get("first_cert") or {}
            leaf_ts = meta.get("leaf_timestamp")
            entry_type = meta.get("entry_type")
            subject_cn = first.get("subject_cn") if first else None
            sans = first.get("subject_alternative_names") if first else None
            issuer = first.get("issuer") if first else None
            not_before = first.get("not_before") if first else None
            not_after = first.get("not_after") if first else None
            serial_number = str(first.get("serial_number")) if first and first.get("serial_number") is not None else None
            cert_type = meta.get("cert_type")
            # ensure any non-JSON-native objects (e.g. IPv4Address) are stringified
            try:
                if sans is not None:
                    coerced_sans = [str(s) for s in sans]
                    sans_json = json.dumps(coerced_sans)
                else:
                    sans_json = None
            except Exception:
                try:
                    sans_json = json.dumps(sans, default=str) if sans is not None else None
                except Exception:
                    sans_json = None
                    try:
                        import logging
                        logging.getLogger("scan_ct.db").warning("Failed to JSON-serialize SANs in bulk insert for idx=%s: %s", idx, repr(sans))
                    except Exception:
                        pass
            params.append((idx, leaf_ts, entry_type, subject_cn, sans_json, issuer, not_before, not_after, serial_number, cert_type))

        inserted = 0
        if not params:
            return 0

        sql = "INSERT INTO ct_entries (log_index, leaf_timestamp, entry_type, subject_cn, subject_alternative_names, issuer, not_before, not_after, serial_number, cert_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        try:
            # prefer executemany if available for better performance
            try:
                self.con.executemany(sql, params)
                inserted = len(params)
            except Exception:
                # fallback: execute in a transaction loop
                self.con.execute("BEGIN TRANSACTION")
                for p in params:
                    try:
                        self.con.execute(sql, p)
                        inserted += 1
                    except Exception:
                        # ignore individual failures
                        continue
                try:
                    self.con.execute("COMMIT")
                except Exception:
                    try:
                        self.con.execute("ROLLBACK")
                    except Exception:
                        pass
        except Exception:
            # if bulk insert fails, return how many we managed
            pass

        return inserted

    def close(self) -> None:
        try:
            self.con.close()
        except Exception:
            pass
