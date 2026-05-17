#!/usr/bin/env python3
"""
Fetch certificates by connecting to domains (TLS) for domains listed in a file and store them in `tranco_certificates`.

Behavior:
- Read domains (one per line) from a file provided with --domains-file
- For each domain, open a TLS connection to port 443 and retrieve the peer certificate (DER)
- Parse the certificate with cryptography.x509 and extract fields similar to crt.sh output
- Create `tranco_certificates` table if it doesn't exist
- Insert certificate rows for the given original domain (unique on crtsh_id + original_domain)
- Print progress for every domain, showing how many cert rows already exist for that original domain

Usage:
    python fetch_tranco_certificates.py --domains-file tranco_list.txt --limit 100

"""
from __future__ import annotations
import argparse
import base64
import json
import os
import time
from typing import Any, Dict, List, Optional
import datetime

import ssl
import socket
import psycopg2
from psycopg2.extras import execute_values
from cryptography import x509
from cryptography.x509.oid import NameOID


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Fetch certificates by connecting to domains and store them in tranco_certificates")
    p.add_argument("--domains-file", required=True, help="Path to file containing domains (one per line)")
    p.add_argument("--db-url", default=os.environ.get("DATABASE_URL") or "postgresql://postgres:postgres@localhost:5432/phish_finder", help="Postgres connection URL")
    p.add_argument("--limit", type=int, default=0, help="Maximum domains to process (0 = all)")
    p.add_argument("--dry-run", action="store_true", help="Don't write to DB; just print")
    p.add_argument("--verbose", action="store_true", help="Verbose output")
    p.add_argument("--timeout", type=float, default=5.0, help="Socket connect/read timeout in seconds")
    return p.parse_args()


def ensure_table(conn) -> None:
    cur = conn.cursor()
    try:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS tranco_certificates (
                id BIGSERIAL PRIMARY KEY,
                original_domain TEXT NOT NULL,
                crtsh_id BIGINT,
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
                raw_response JSONB,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
                UNIQUE (crtsh_id, original_domain)
            );
            """
        )
        conn.commit()
    finally:
        cur.close()


def read_domains(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8") as f:
        lines = [l.strip() for l in f.readlines()]
    # keep order, filter empties and comments
    domains = [l for l in lines if l and not l.startswith("#")]
    return domains


def get_remote_cert(domain: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    """Connect to domain:443, retrieve the peer cert, and return a dict compatible with insert_tranco_certificates.

    Returns None on failure.
    """
    domain = domain.strip()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                der = ssock.getpeercert(binary_form=True)
    except Exception:
        return None

    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return None

    # issuer and subject
    issuer = cert.issuer
    subject = cert.subject

    # issuer_name as rfc4514 string
    issuer_name = issuer.rfc4514_string() if hasattr(issuer, "rfc4514_string") else ",".join([f"{attr.oid._name}={attr.value}" for attr in issuer])

    # issuer organization
    org_attrs = issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    issuer_organization = org_attrs[0].value if org_attrs else None

    # common name
    cn_attrs = subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = cn_attrs[0].value if cn_attrs else None

    # SANs
    san_list: List[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san = ext.value
        san_list = [str(n) for n in san.get_values_for_type(x509.DNSName)]
    except Exception:
        san_list = []

    name_value = "\n".join(san_list) if san_list else (common_name or "")

    # times -> convert to UTC-aware datetimes
    not_before = cert.not_valid_before
    not_after = cert.not_valid_after
    if not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=datetime.timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=datetime.timezone.utc)

    serial_number = format(cert.serial_number, 'x')

    raw = {
        "subject": subject.rfc4514_string() if hasattr(subject, "rfc4514_string") else None,
        "issuer": issuer_name,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "serial_number": serial_number,
        "san": san_list,
        "der_b64": base64.b64encode(der).decode(),
    }

    return {
        # no crtsh id for live retrieval
        "id": None,
        "issuer_ca_id": None,
        "issuer_name": issuer_name,
        "common_name": common_name,
        "name_value": name_value,
        "entry_timestamp": None,
        "not_before": not_before,
        "not_after": not_after,
        "serial_number": serial_number,
        "result_count": None,
        "raw": raw,
    }


def insert_tranco_certificates(conn, certs: List[Dict[str, Any]], original_domain: str, dry_run: bool = False) -> int:
    if not certs:
        return 0
    cur = conn.cursor()
    try:
        values = []
        for c in certs:
            crtsh_id = c.get("id")
            issuer_ca_id = c.get("issuer_ca_id")
            issuer_name = c.get("issuer_name")
            issuer_organization = None
            # try to extract O from issuer_name if possible (simple parse)
            if issuer_name:
                # look for 'O=' in rfc4514 string
                parts = [p for p in issuer_name.split(",")]
                for p in parts:
                    p = p.strip()
                    if p.startswith("O="):
                        issuer_organization = p[2:]
                        break
            common_name = c.get("common_name")
            name_value = c.get("name_value")
            entry_timestamp = c.get("entry_timestamp")
            not_before = c.get("not_before")
            not_after = c.get("not_after")
            serial_number = c.get("serial_number")
            result_count = c.get("result_count")
            raw = c.get("raw") or {}
            values.append((original_domain, crtsh_id, issuer_ca_id, issuer_name, issuer_organization, common_name, name_value, entry_timestamp or None, not_before or None, not_after or None, serial_number, result_count, json.dumps(raw)))

        if dry_run:
            print(f"[DRY RUN] Would insert {len(values)} cert rows for original_domain={original_domain}")
            return len(values)

        insert_sql = (
            "INSERT INTO tranco_certificates (original_domain, crtsh_id, issuer_ca_id, issuer_name, issuer_organization, common_name, name_value, entry_timestamp, not_before, not_after, serial_number, result_count, raw_response) VALUES %s ON CONFLICT (crtsh_id, original_domain) DO NOTHING RETURNING id, crtsh_id"
        )
        execute_values(cur, insert_sql, values)
        try:
            inserted = cur.fetchall()
        except Exception:
            inserted = []
        conn.commit()
        return len(inserted) if inserted else 0
    finally:
        cur.close()


def main() -> int:
    args = parse_args()

    try:
        domains = read_domains(args.domains_file)
    except Exception as e:
        print(f"Failed reading domains file: {e}")
        return 2

    total = len(domains)
    if args.limit and args.limit > 0:
        domains = domains[: args.limit]
    if total == 0:
        print("No domains found in file")
        return 0

    conn = psycopg2.connect(args.db_url)
    try:
        ensure_table(conn)
    except Exception as e:
        print(f"DB error ensuring tranco_certificates table: {e}")
        conn.close()
        return 2

    processed = 0
    inserted_total = 0
    errors = 0
    skipped = 0

    for idx, domain in enumerate(domains, start=1):
        # show how many certs already present for this original domain
        cur = conn.cursor()
        try:
            cur.execute("SELECT COUNT(*) FROM tranco_certificates WHERE original_domain = %s", (domain,))
            already = cur.fetchone()[0]
        finally:
            cur.close()

        print(f"[{idx}/{len(domains)}] {domain} - already_in_db={already}")

        # If this domain already has certificate rows, skip re-processing it
        if already and already > 0:
            skipped += 1
            if args.verbose:
                print(f"Skipping {domain} because {already} cert rows already exist")
            continue

        cert = get_remote_cert(domain, timeout=args.timeout)
        if cert is None:
            print(f"Failed to retrieve certificate for {domain}; skipping")
            errors += 1
            continue

        try:
            n = insert_tranco_certificates(conn, [cert], domain, dry_run=args.dry_run)
            inserted_total += n
            processed += 1
            if args.verbose:
                print(f"Inserted {n} new cert rows for {domain}")
        except Exception as e:
            print(f"DB error inserting for {domain}: {e}")
            errors += 1
            try:
                conn.rollback()
            except Exception:
                pass
            continue

        # small sleep to be polite
        time.sleep(0.05)

    conn.close()

    print(f"Done. processed={processed}, inserted={inserted_total}, skipped={skipped}, errors={errors}, total_considered={len(domains)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
