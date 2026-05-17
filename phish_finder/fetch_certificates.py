#!/usr/bin/env python3
"""
Fetch certificate history for domains from crt.sh and store results in the `certificates` table.

Behavior:
- Query `new_domains` for rows where crtsh_checked = FALSE (or NULL).
- For each domain (up to --limit), request https://crt.sh/?Identity={domain}&output=json with retries and backoff.
- If no results for a subdomain, attempt the eTLD+1 (registered domain) and attribute certificates back to the original domain via certificate_domains mapping.
- Parse the returned JSON (list of cert entries) and insert each entry into `certificates`.
- Extract issuer_organization from issuer_name (the 'O=...' component if present).
- Link each certificate to the `new_domains` row via certificate_domains mapping.
- Mark the domain as checked by setting crtsh_checked = TRUE and crtsh_checked_at = now().

Usage:
    python fetch_certificates.py --limit 5

Note: This script handles transient HTTP errors from crt.sh with retries. Use --dry-run to avoid DB writes.
"""
from __future__ import annotations
import argparse
import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Set

import requests
import psycopg2
from psycopg2.extras import execute_values
import tldextract


CRT_URL = "https://crt.sh/"
DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})")
ISSUER_O_RE = re.compile(r"\bO=([^,]+)")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Fetch certificates from crt.sh for unprocessed domains")
    p.add_argument("--db-url", default=os.environ.get("DATABASE_URL") or "postgresql://postgres:postgres@localhost:5432/phish_finder", help="Postgres connection URL")
    p.add_argument("--limit", type=int, default=5, help="Maximum domains to process in this run")
    p.add_argument("--dry-run", action="store_true", help="Don't write to DB; just print")
    p.add_argument("--verbose", action="store_true", help="Verbose output")
    p.add_argument("--sleep", type=float, default=1.0, help="Seconds to sleep between requests (backoff base)")
    p.add_argument("--threads", type=int, default=4, help="Number of worker threads to use")
    p.add_argument("--request-timeout", type=float, default=10.0, help="Per-request timeout in seconds for HTTP calls to crt.sh (default: 10s)")
    return p.parse_args()


def get_unchecked_domains(conn, limit: int) -> List[Dict[str, Any]]:
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, domain FROM new_domains WHERE NOT crtsh_checked OR crtsh_checked IS NULL ORDER BY id LIMIT %s", (limit,))
        rows = cur.fetchall()
        return [{"id": r[0], "domain": r[1]} for r in rows]
    finally:
        cur.close()


def fetch_crtsh(domain: str, timeout: int = 10, max_retries: int = 5, backoff: float = 1.0) -> Optional[List[Dict[str, Any]]]:
    params = {"Identity": domain, "output": "json"}
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    for attempt in range(1, max_retries + 1):
        try:
            r = requests.get(CRT_URL, params=params, headers=headers, timeout=timeout)
        except requests.RequestException:
            wait = backoff * attempt
            time.sleep(wait)
            continue
        if r.status_code == 200:
            try:
                # crt.sh sometimes returns HTML or empty body when no results; guard it
                text = r.text.strip()
                if not text:
                    return []
                data = json.loads(text)
                if isinstance(data, list):
                    return data
                # sometimes single object
                if isinstance(data, dict):
                    return [data]
                return []
            except json.JSONDecodeError:
                # Not JSON; treat as no results
                return []
        elif r.status_code in (429, 502, 503, 504):
            print(f"Received {r.status_code} from crt.sh; retrying (attempt {attempt}/{max_retries})")
            # transient errors -> retry with backoff
            wait = backoff * attempt
            time.sleep(wait)
            continue
        else:
            print(f"Unexpected HTTP status {r.status_code} from crt.sh for domain {domain}")
            return None
    return None


def extract_issuer_organization(issuer_name: Optional[str]) -> Optional[str]:
    if not issuer_name:
        return None
    m = ISSUER_O_RE.search(issuer_name)
    if m:
        return m.group(1).strip()
    return None


def etld1(domain: str) -> str:
    # returns registered domain (eTLD+1) for a given host
    ext = tldextract.extract(domain)
    if not ext.domain:
        return domain
    if not ext.suffix:
        return ext.domain
    return f"{ext.domain}.{ext.suffix}"


def insert_certificates(conn, certs: List[Dict[str, Any]], domain_id: int, linked_domain_ids: Optional[Set[int]] = None, dry_run: bool = False) -> int:
    """Insert certificates into `certificates` table and create certificate_domains mappings for linked domains.
    linked_domain_ids: set of new_domains.id values that should be linked to each certificate.
    Returns number of certificate rows inserted (not counting mappings)."""
    if not certs:
        return 0
    cur = conn.cursor()
    try:
        values = []
        for c in certs:
            crtsh_id = c.get("id")
            issuer_ca_id = c.get("issuer_ca_id")
            issuer_name = c.get("issuer_name")
            issuer_organization = extract_issuer_organization(issuer_name)
            common_name = c.get("common_name")
            name_value = c.get("name_value")
            entry_timestamp = c.get("entry_timestamp")
            not_before = c.get("not_before")
            not_after = c.get("not_after")
            serial_number = c.get("serial_number")
            result_count = c.get("result_count")
            values.append((crtsh_id, issuer_ca_id, issuer_name, issuer_organization, common_name, name_value, entry_timestamp or None, not_before or None, not_after or None, serial_number, result_count, domain_id))
        if dry_run:
            print(f"[DRY RUN] Would insert {len(values)} certificates for domain_id={domain_id}")
            return len(values)

        insert_sql = (
            "INSERT INTO certificates (crtsh_id, issuer_ca_id, issuer_name, issuer_organization, common_name, name_value, entry_timestamp, not_before, not_after, serial_number, result_count, domain_id) VALUES %s ON CONFLICT (crtsh_id) DO NOTHING RETURNING id, crtsh_id"
        )
        execute_values(cur, insert_sql, values)
        # fetch returned rows from RETURNING; psycopg2 may have rowcount -1 even when rows are returned
        try:
            inserted_rows = cur.fetchall()
        except Exception:
            inserted_rows = []
        # Build a mapping of crtsh_id -> certificate.id (for both newly inserted and existing)
        crtsh_ids = [v[0] for v in values]
        cur.execute("SELECT id, crtsh_id FROM certificates WHERE crtsh_id = ANY(%s)", (crtsh_ids,))
        cert_rows = cur.fetchall()  # list of (id, crtsh_id)
        cert_id_by_crtsh = {row[1]: row[0] for row in cert_rows}

        # insert mappings into certificate_domains for each linked domain id
        mapping_values = []
        if linked_domain_ids:
            for crtsh_id in crtsh_ids:
                cert_id = cert_id_by_crtsh.get(crtsh_id)
                if not cert_id:
                    continue
                for linked_id in linked_domain_ids:
                    mapping_values.append((cert_id, linked_id))
        if mapping_values:
            mapping_sql = "INSERT INTO certificate_domains (certificate_id, domain_id) VALUES %s ON CONFLICT DO NOTHING"
            execute_values(cur, mapping_sql, mapping_values)

        conn.commit()
        return len(inserted_rows) if inserted_rows else 0
    finally:
        cur.close()


def link_existing_certs_to_domains(conn, crtsh_ids: List[int], linked_domain_ids: Set[int], dry_run: bool = False) -> int:
    # Ensure existing certificates are linked to the provided domain ids
    if not crtsh_ids or not linked_domain_ids:
        return 0
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, crtsh_id FROM certificates WHERE crtsh_id = ANY(%s)", (crtsh_ids,))
        cert_rows = cur.fetchall()
        mapping_values = []
        for row in cert_rows:
            cert_id = row[0]
            for ld in linked_domain_ids:
                mapping_values.append((cert_id, ld))
        if dry_run:
            print(f"[DRY RUN] Would insert {len(mapping_values)} certificate->domain mappings")
            return len(mapping_values)
        if mapping_values:
            execute_values(cur, "INSERT INTO certificate_domains (certificate_id, domain_id) VALUES %s ON CONFLICT DO NOTHING", mapping_values)
            conn.commit()
            return len(mapping_values)
        return 0
    finally:
        cur.close()


def mark_domain_checked(conn, domain_id: int, dry_run: bool = False):
    cur = conn.cursor()
    try:
        if dry_run:
            print(f"[DRY RUN] Would mark domain id={domain_id} as crtsh_checked")
            return
        cur.execute("UPDATE new_domains SET crtsh_checked = TRUE, crtsh_checked_at = now() WHERE id = %s", (domain_id,))
        conn.commit()
    finally:
        cur.close()


def process_domain(conn, domain_row: Dict[str, Any], args: argparse.Namespace) -> None:
    domain_id = domain_row["id"]
    domain = domain_row["domain"]
    if args.verbose:
        print(f"Processing domain id={domain_id} domain={domain}")

    # First attempt: query crt.sh for the domain as-is
    data = fetch_crtsh(domain, timeout=args.request_timeout, backoff=args.sleep)
    tried_etld = False
    etld_domain = etld1(domain)
    if data is None:
        # Hard failure fetching for this domain; leave unchecked so it can be retried
        print(f"Failed to fetch crt.sh for {domain}; skipping")
        return
    if not data and etld_domain and etld_domain != domain:
        # If no results for the subdomain, try the registered domain (eTLD+1)
        if args.verbose:
            print(f"No entries for {domain}; trying parent domain {etld_domain}")
        data = fetch_crtsh(etld_domain, timeout=args.request_timeout, backoff=args.sleep)
        tried_etld = True
        if data is None:
            print(f"Failed fetching crt.sh for parent {etld_domain}; skipping {domain}")
            return

    # If we tried the etld+1, filter certificates to those that actually cover the original domain
    if tried_etld and data:
        filtered = [c for c in data if cert_covers_domain(c, domain)]
        if args.verbose:
            print(f"Parent search returned {len(data)} entries; {len(filtered)} cover {domain}")
        data = filtered

    # Insert certificates and link them back to the original domain_id (and parent domain if used)
    linked_ids = {domain_id}
    if tried_etld:
        # find if etld_domain is present in new_domains and include it in linked ids
        cur = conn.cursor()
        try:
            cur.execute("SELECT id FROM new_domains WHERE domain = %s", (etld_domain,))
            row = cur.fetchone()
            if row:
                linked_ids.add(row[0])
        finally:
            cur.close()

    try:
        inserted = insert_certificates(conn, data, domain_id, linked_domain_ids=linked_ids, dry_run=args.dry_run)
    except Exception as e:
        print(f"DB error inserting certificates for {domain}: {e}")
        return

    # For any existing certs (not just newly inserted), ensure mapping exists
    crtsh_ids = [c.get("id") for c in data if c.get("id")]
    mappings = 0
    try:
        mappings = link_existing_certs_to_domains(conn, crtsh_ids, linked_ids, dry_run=args.dry_run)
    except Exception as e:
        print(f"DB error linking certs for {domain}: {e}")

    try:
        mark_domain_checked(conn, domain_id, dry_run=args.dry_run)
    except Exception as e:
        print(f"DB error marking domain {domain_id} checked: {e}")

    if args.verbose:
        print(f"Finished domain {domain}: inserted {inserted} new cert rows; created {mappings if 'mappings' in locals() else 0} mappings")


def cert_covers_domain(cert: Dict[str, Any], domain: str) -> bool:
    """Return True if the certificate entry (common_name or name_value SANs) covers the given domain.

    Handles exact matches and single-label wildcards like "*.example.com" (which should match "sub.example.com"
    but not "a.b.example.com").
    """
    domain = domain.lower()
    names: Set[str] = set()
    cn = cert.get("common_name")
    if cn:
        names.add(cn.lower())
    nv = cert.get("name_value")
    if nv:
        # name_value may contain multiple names separated by newlines
        for part in nv.splitlines():
            part = part.strip().lower()
            if part:
                names.add(part)

    def wildcard_matches(pattern: str, d: str) -> bool:
        # pattern starts with *., e.g. *.example.com
        base = pattern[2:]
        if not d.endswith(base):
            return False
        # ensure only one extra label: example: base=example.com -> domain must have one more label than base
        base_labels = base.count(".") + 1 if base else 0
        d_labels = d.count(".") + 1
        return d_labels == base_labels + 1

    for name in names:
        if name == domain:
            return True
        if name.startswith("*."):
            if wildcard_matches(name, domain):
                return True
    return False


def main() -> int:
    args = parse_args()
    # fetch the list of domains to process with a short-lived connection
    conn = psycopg2.connect(args.db_url)
    try:
        domains = get_unchecked_domains(conn, args.limit)
    finally:
        conn.close()

    if not domains:
        print("No unchecked domains found")
        return 0

    processed = 0
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def worker(domain_row: Dict[str, Any]) -> bool:
        # Each worker opens its own DB connection to avoid sharing connections between threads
        conn = None
        try:
            conn = psycopg2.connect(args.db_url)
            process_domain(conn, domain_row, args)
            return True
        except Exception as e:
            print(f"Worker error for domain {domain_row.get('domain')}: {e}")
            return False
        finally:
            if conn:
                conn.close()

    # Run workers in a thread pool
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as ex:
        futures = {ex.submit(worker, d): d for d in domains}
        for fut in as_completed(futures):
            try:
                ok = fut.result()
                if ok:
                    processed += 1
            except Exception as e:
                # should be rare since worker returns rather than raising, but guard anyway
                print(f"Unexpected worker exception: {e}")

    print(f"Processed {processed}/{len(domains)} domains")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
