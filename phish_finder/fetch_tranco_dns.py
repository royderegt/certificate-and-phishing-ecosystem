#!/usr/bin/env python3
"""
Fetch A and AAAA records over DoH for domains listed in a file and store results in `tranco`.

Behavior:
 - Reads domains (one per line) from a provided file (skips blank lines and comments starting with #)
 - Queries A and AAAA via Cloudflare DoH (https://1.1.1.1/dns-query)
 - Inserts one row per domain into `tranco` with columns: domain_name, ipv4 (INET[]), ipv6 (INET[])
 - If no addresses were found for a type, stores NULL for that column

Usage:
    python fetch_tranco_dns.py --domains-file tranco_list.txt [--db-url ...] [--timeout 10] [--retries 3] [--sleep 1.0] [--dry-run] [--verbose]
"""
from __future__ import annotations
import argparse
import os
import time
from typing import Any, Dict, List, Optional
import ipaddress

import requests
import psycopg2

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
    p = argparse.ArgumentParser(description="Fetch A/AAAA for domains from a file and store into tranco table")
    p.add_argument("--db-url", default=os.environ.get("DATABASE_URL") or "postgresql://postgres:postgres@localhost:5432/phish_finder", help="Postgres connection URL")
    p.add_argument("--domains-file", required=True, help="Path to file containing domains (one per line)")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout seconds")
    p.add_argument("--retries", type=int, default=3, help="Retries for transient HTTP errors")
    p.add_argument("--sleep", type=float, default=1.0, help="Base backoff seconds between retries")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--verbose", action="store_true")
    return p.parse_args()


def read_domains_file(path: str) -> List[str]:
    domains: List[str] = []
    with open(path, "r", encoding="utf-8") as fh:
        for ln in fh:
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            domains.append(s)
    return domains


def rcode_to_text(code: Optional[int]) -> str:
    if code is None:
        return "UNKNOWN"
    return RCODE_MAP.get(code, f"RCODE_{code}")


def doh_query(name: str, qtype: str, timeout: float, retries: int, backoff: float) -> Optional[Dict[str, Any]]:
    params = {"name": name, "type": qtype}
    for attempt in range(1, retries + 1):
        try:
            r = requests.get(DOH_URL, params=params, headers=DOH_HEADERS, timeout=timeout)
        except requests.RequestException:
            if attempt == retries:
                return None
            time.sleep(backoff * attempt)
            continue
        if r.status_code != 200:
            if r.status_code in (429, 502, 503, 504) and attempt < retries:
                time.sleep(backoff * attempt)
                continue
            try:
                return r.json()
            except Exception:
                return {"Status": None, "raw_status_code": r.status_code, "text": r.text}
        try:
            return r.json()
        except Exception:
            return {"Status": None, "text": r.text}
    return None


def extract_answers(resp: Optional[Dict[str, Any]]) -> List[str]:
    if not resp:
        return []
    answers = resp.get("Answer") or resp.get("answer") or []
    res: List[str] = []
    for a in answers:
        if not isinstance(a, dict):
            continue
        data = a.get("data")
        if not data:
            continue
        res.append(data)
    return res


def sanitize_ip_list(candidates: Optional[List[str]]) -> Optional[List[str]]:
    """Return a list of valid IP strings or None if empty/invalid.

    Filters out non-IP answers so we don't try inserting invalid inet values.
    """
    if not candidates:
        return None
    out: List[str] = []
    for c in candidates:
        try:
            # will raise ValueError for invalid IPs
            ip = ipaddress.ip_address(c)
            out.append(str(ip))
        except ValueError:
            # skip non-IP answers (e.g., CNAMEs or weird data)
            continue
    return out if out else None


def insert_tranco_row(conn, domain: str, ipv4: Optional[List[str]], ipv6: Optional[List[str]], dry_run: bool = False) -> bool:
    if dry_run:
        print(f"[DRY RUN] Would insert tranco: domain={domain}, ipv4={ipv4}, ipv6={ipv6}")
        return True
    cur = conn.cursor()
    try:
        # store NULL when list is empty/None by passing None
        cur.execute(
            "INSERT INTO tranco (domain_name, ipv4, ipv6) VALUES (%s, %s::inet[], %s::inet[])",
            (domain, ipv4 if ipv4 else None, ipv6 if ipv6 else None),
        )
        # commit is a no-op when autocommit=True but harmless otherwise
        conn.commit()
        return True
    except Exception as e:
        # Roll back this transaction so subsequent statements are not blocked
        try:
            conn.rollback()
        except Exception:
            pass
        print(f"DB insert error for {domain}: {e}")
        return False
    finally:
        cur.close()


def main() -> int:
    args = parse_args()
    domains = read_domains_file(args.domains_file)
    if not domains:
        print("No domains found in the domains file")
        return 0

    # single connection used for inserts; queries use same connection
    conn = psycopg2.connect(args.db_url)
    # use autocommit so a failed statement doesn't leave the connection in an aborted transaction
    conn.autocommit = True
    try:
        processed = 0
        for d in domains:
            if args.verbose:
                print(f"Querying A/AAAA for {d}")
            a_resp = doh_query(d, "A", timeout=args.timeout, retries=args.retries, backoff=args.sleep)
            aaaa_resp = doh_query(d, "AAAA", timeout=args.timeout, retries=args.retries, backoff=args.sleep)

            a_records = extract_answers(a_resp)
            aaaa_records = extract_answers(aaaa_resp)

            # sanitize IPs; store None when nothing valid
            ipv4 = sanitize_ip_list(a_records)
            ipv6 = sanitize_ip_list(aaaa_records)

            ok = insert_tranco_row(conn, d, ipv4, ipv6, dry_run=args.dry_run)
            if ok:
                processed += 1
            else:
                # already logged inside insert_tranco_row; continue with next domain
                continue

        print(f"Tranco import done: {processed}/{len(domains)}")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
