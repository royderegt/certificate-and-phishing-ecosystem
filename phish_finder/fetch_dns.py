#!/usr/bin/env python3
"""
Fetch DNS A and AAAA records over DoH (Cloudflare 1.1.1.1) for domains in `new_domains` and store
one row per query in `dns_responses` (one-to-many over time).

The script:
 - Selects domains from `new_domains` (optionally limited)
 - For each domain performs A and AAAA queries via DoH at https://1.1.1.1/dns-query (Accept: application/dns-json)
 - Records:
    - status (A_status and AAAA_status combined into a single string like "A=NOERROR;AAAA=NXDOMAIN")
    - a_records (text[])
    - aaaa_records (text[])
    - raw_response (JSONB) containing both query JSONs
    - responder ("1.1.1.1")
 - Inserts a new row into dns_responses for each run

Usage:
    python fetch_dns.py --limit 100 --threads 4

Flags:
  --db-url             Postgres connection URL (or set DATABASE_URL)
  --limit              Max number of domains to process (default: 0 = all)
  --threads            Number of worker threads (default: 4)
  --timeout            Per-request timeout in seconds (default: 10)
  --retries            Number of retries for transient errors (default: 3)
  --sleep              Base backoff seconds between retries (default: 1.0)
  --dry-run            Don't write to DB; just print what would be written
  --verbose            Verbose output
"""
from __future__ import annotations
import argparse
import json
import os
import time
from typing import Any, Dict, List, Optional

import requests
import psycopg2
from psycopg2.extras import Json


DOH_URL = "https://1.1.1.1/dns-query"
DOH_HEADERS = {"accept": "application/dns-json", "user-agent": "phish_finder/1.0"}


RCODE_MAP = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Fetch DNS records over DoH and store into DB")
    p.add_argument("--db-url", default=os.environ.get("DATABASE_URL") or "postgresql://postgres:postgres@localhost:5432/phish_finder", help="Postgres connection URL")
    p.add_argument("--limit", type=int, default=0, help="Maximum domains to process (0 = all)")
    p.add_argument("--threads", type=int, default=4, help="Worker threads")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout seconds")
    p.add_argument("--retries", type=int, default=3, help="Retries for transient HTTP errors")
    p.add_argument("--sleep", type=float, default=1.0, help="Base backoff seconds between retries")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--verbose", action="store_true")
    return p.parse_args()


def get_domains(conn, limit: int) -> List[Dict[str, Any]]:
    cur = conn.cursor()
    try:
        if limit and limit > 0:
            cur.execute("SELECT id, domain FROM new_domains ORDER BY id LIMIT %s", (limit,))
        else:
            cur.execute("SELECT id, domain FROM new_domains ORDER BY id")
        rows = cur.fetchall()
        return [{"id": r[0], "domain": r[1]} for r in rows]
    finally:
        cur.close()


def rcode_to_text(code: Optional[int]) -> str:
    if code is None:
        return "UNKNOWN"
    return RCODE_MAP.get(code, f"RCODE_{code}")


def doh_query(name: str, qtype: str, timeout: float, retries: int, backoff: float) -> Optional[Dict[str, Any]]:
    params = {"name": name, "type": qtype}
    for attempt in range(1, retries + 1):
        try:
            r = requests.get(DOH_URL, params=params, headers=DOH_HEADERS, timeout=timeout)
        except requests.RequestException as e:
            if attempt == retries:
                return None
            time.sleep(backoff * attempt)
            continue
        if r.status_code != 200:
            # treat non-200 as transient for some codes
            if r.status_code in (429, 502, 503, 504) and attempt < retries:
                time.sleep(backoff * attempt)
                continue
            # otherwise return raw info
            try:
                return r.json()
            except Exception:
                return {"Status": None, "raw_status_code": r.status_code, "text": r.text}
        try:
            return r.json()
        except Exception:
            # non-json - return raw text wrapped
            return {"Status": None, "text": r.text}
    return None


def extract_answers(resp: Optional[Dict[str, Any]], qtype_str: str) -> List[str]:
    if not resp:
        return []
    answers = resp.get("Answer") or resp.get("answer") or []
    res: List[str] = []
    for a in answers:
        # Answer entries often have 'data' containing IP or rdata
        data = a.get("data") if isinstance(a, dict) else None
        if not data:
            continue
        # For A and AAAA, data is the IP string
        res.append(data)
    return res


def build_status(resp: Optional[Dict[str, Any]]) -> str:
    if not resp:
        return "NO_RESPONSE"
    code = resp.get("Status")
    return rcode_to_text(code)


def insert_dns_response(conn, domain_id: int, status_str: str, a_records: List[str], aaaa_records: List[str], raw: Dict[str, Any], responder: str, dry_run: bool = False) -> None:
    if dry_run:
        print(f"[DRY RUN] Would insert dns_responses for domain_id={domain_id}: status={status_str}, A={a_records}, AAAA={aaaa_records}")
        return
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO dns_responses (domain_id, status, a_records, aaaa_records, raw_response, responder)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (domain_id, status_str, a_records or None, aaaa_records or None, Json(raw), responder),
        )
        conn.commit()
    finally:
        cur.close()


def process_domain(conn, domain_row: Dict[str, Any], args: argparse.Namespace) -> None:
    domain_id = domain_row["id"]
    domain = domain_row["domain"]
    if args.verbose:
        print(f"Querying DNS for {domain} (id={domain_id})")

    a_resp = doh_query(domain, "A", timeout=args.timeout, retries=args.retries, backoff=args.sleep)
    aaaa_resp = doh_query(domain, "AAAA", timeout=args.timeout, retries=args.retries, backoff=args.sleep)

    a_records = extract_answers(a_resp, "A")
    aaaa_records = extract_answers(aaaa_resp, "AAAA")

    status_a = build_status(a_resp)
    status_aaaa = build_status(aaaa_resp)
    status_str = f"A={status_a};AAAA={status_aaaa}"

    raw = {"A": a_resp, "AAAA": aaaa_resp}

    insert_dns_response(conn, domain_id, status_str, a_records, aaaa_records, raw, "1.1.1.1", dry_run=args.dry_run)


def main() -> int:
    args = parse_args()
    # get domains list
    con = psycopg2.connect(args.db_url)
    try:
        domains = get_domains(con, args.limit or 0)
    finally:
        con.close()

    if not domains:
        print("No domains found in new_domains")
        return 0

    # worker function opens its own connection
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def worker(domain_row: Dict[str, Any]) -> bool:
        conn = None
        try:
            conn = psycopg2.connect(args.db_url)
            process_domain(conn, domain_row, args)
            return True
        except Exception as e:
            print(f"Error processing domain {domain_row.get('domain')}: {e}")
            return False
        finally:
            if conn:
                conn.close()

    processed = 0
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as ex:
        futures = {ex.submit(worker, d): d for d in domains}
        for fut in as_completed(futures):
            try:
                ok = fut.result()
                if ok:
                    processed += 1
            except Exception as e:
                print(f"Worker task exception: {e}")

    print(f"DNS queries done: {processed}/{len(domains)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

