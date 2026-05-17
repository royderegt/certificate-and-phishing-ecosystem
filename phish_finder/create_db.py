#!/usr/bin/env python3
"""
Create the PostgreSQL database and base schema for the project.

Usage:
    python create_db.py [--db-name phish_finder] [--host localhost] [--port 5432] [--user postgres] [--password password]

It connects to the maintenance database (default: 'postgres'), creates the target database if it doesn't exist,
then creates the `new_domains`, `certificates`, `certificate_domains`, and `dns_responses` tables. If the tables
already exist the script will add missing columns required for crt.sh processing.
"""
from __future__ import annotations
import argparse
import sys
import os
from typing import Dict

import psycopg2
from psycopg2 import sql


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Create Postgres database and base tables")
    p.add_argument("--db-name", default="phish_finder", help="Name of database to create")
    p.add_argument("--host", default="localhost")
    p.add_argument("--port", default=5432, type=int)
    p.add_argument("--user", default="postgres")
    p.add_argument("--password", default=None, help="Postgres password (or set via PGPASSWORD env var)")
    p.add_argument("--maintenance-db", default="postgres", help="Maintenance DB to connect to for creating the database")
    return p.parse_args()


def build_conn_params(args: argparse.Namespace) -> Dict[str, object]:
    params: Dict[str, object] = {"host": args.host, "port": args.port, "user": args.user}
    if args.password:
        params["password"] = args.password
    else:
        # Allow PGPASSWORD env var to be used by psycopg2
        pgpassword = os.environ.get("PGPASSWORD")
        if pgpassword:
            params["password"] = pgpassword
    return params


def ensure_database(conn_params: Dict[str, object], db_name: str, maintenance_db: str) -> None:
    """Connect to maintenance DB and create database if missing."""
    conn = psycopg2.connect(dbname=maintenance_db, **conn_params)
    conn.autocommit = True
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db_name,))
        exists = cur.fetchone() is not None
        if exists:
            print(f"Database '{db_name}' already exists")
        else:
            print(f"Creating database '{db_name}'")
            cur.execute(sql.SQL("CREATE DATABASE {};").format(sql.Identifier(db_name)))
    finally:
        cur.close()
        conn.close()


def ensure_tables(conn_params: Dict[str, object], db_name: str) -> None:
    """Connect to target DB and create required tables and columns."""
    conn = psycopg2.connect(dbname=db_name, **conn_params)
    cur = conn.cursor()
    try:
        # Create new_domains table (idempotent)
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS new_domains (
                id SERIAL PRIMARY KEY,
                domain TEXT NOT NULL,
                added_date DATE NOT NULL,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
                UNIQUE(domain, added_date)
            );
            """
        )
        conn.commit()
        # Ensure crt.sh tracking columns exist on new_domains
        cur.execute("ALTER TABLE new_domains ADD COLUMN IF NOT EXISTS crtsh_checked BOOLEAN DEFAULT FALSE")
        cur.execute("ALTER TABLE new_domains ADD COLUMN IF NOT EXISTS crtsh_checked_at TIMESTAMP WITH TIME ZONE NULL")
        conn.commit()

        # Create certificates table
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS certificates (
                id BIGSERIAL PRIMARY KEY,
                crtsh_id BIGINT NOT NULL UNIQUE,
                issuer_ca_id BIGINT,
                issuer_name TEXT,
                issuer_organization TEXT,
                common_name TEXT,
                name_value TEXT,
                entry_timestamp TIMESTAMP WITH TIME ZONE,
                not_before TIMESTAMP WITH TIME ZONE,
                not_after TIMESTAMP WITH TIME ZONE,
                serial_number TEXT,
                result_count INTEGER,
                domain_id INTEGER REFERENCES new_domains(id) ON DELETE CASCADE,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
            );
            """
        )
        conn.commit()

        # Create certificate_domains mapping table for many-to-many relation
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS certificate_domains (
                certificate_id BIGINT REFERENCES certificates(id) ON DELETE CASCADE,
                domain_id INTEGER REFERENCES new_domains(id) ON DELETE CASCADE,
                PRIMARY KEY (certificate_id, domain_id)
            );
            """
        )
        conn.commit()

        # Create dns_responses table to store DoH queries per domain (one-to-many over time)
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS dns_responses (
                id BIGSERIAL PRIMARY KEY,
                domain_id INTEGER REFERENCES new_domains(id) ON DELETE CASCADE,
                query_time TIMESTAMP WITH TIME ZONE DEFAULT now(),
                status TEXT,
                a_records TEXT[],
                aaaa_records TEXT[],
                raw_response JSONB,
                responder TEXT,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
            );
            """
        )
        conn.commit()

        # Index for faster domain lookups
        cur.execute("CREATE INDEX IF NOT EXISTS idx_dns_responses_domain_id ON dns_responses(domain_id);")
        conn.commit()

        # Censys query storage (hybrid: selected columns + raw JSON)
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS censys_queries (
                id BIGSERIAL PRIMARY KEY,
                ip INET NOT NULL UNIQUE,
                location_continent TEXT,
                location_country TEXT,
                location_city TEXT,
                asn BIGINT,
                as_name TEXT,
                whois_organization TEXT,
                whois_network_name TEXT,
                raw_response JSONB,
                queried_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
                created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
            );
            """
        )
        conn.commit()
        cur.execute("CREATE INDEX IF NOT EXISTS idx_censys_queries_asn ON censys_queries(asn);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_censys_queries_country ON censys_queries(location_country);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_censys_queries_queried_at ON censys_queries(queried_at);")
        conn.commit()

        # Create tranco table to store DNS/enum results for Tranco domains (similar structure to censys_queries)
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS tranco (
                id BIGSERIAL PRIMARY KEY,
                domain_name TEXT NOT NULL,
                ipv4 INET[],
                ipv6 INET[],
                location_continent TEXT,
                location_country TEXT,
                location_city TEXT,
                asn BIGINT,
                as_name TEXT,
                whois_organization TEXT,
                whois_network_name TEXT,
                raw_response JSONB,
                queried_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
                created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
            );
            """
        )
        conn.commit()
        cur.execute("CREATE INDEX IF NOT EXISTS idx_tranco_asn ON tranco(asn);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_tranco_country ON tranco(location_country);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_tranco_queried_at ON tranco(queried_at);")
        conn.commit()

        print(
            "Ensured tables 'new_domains', 'certificates', 'certificate_domains', 'dns_responses', 'censys_queries', and 'tranco' exist and are up to date"
        )
    finally:
        cur.close()
        conn.close()


def main() -> int:
    args = parse_args()
    conn_params = build_conn_params(args)

    try:
        ensure_database(conn_params, args.db_name, args.maintenance_db)
        ensure_tables(conn_params, args.db_name)
    except Exception as e:
        print("Error while creating database/tables:", e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
