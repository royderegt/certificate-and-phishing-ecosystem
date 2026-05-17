#!/usr/bin/env python3
"""
Fetch Censys enrichment for primary IPs referenced by rows in the `tranco` table.

Behavior:
 - Reads rows from `tranco` that have ipv4 or ipv6 populated (arrays)
 - For each row, choose a primary IP:
     * If ipv4 present -> take first element
     * Else if ipv6 present -> take first element
     * Else -> skip row
 - Canonicalize the chosen IP using Postgres inet functions
 - Query Censys Platform v3 for the IP and parse selected fields
 - Update the corresponding `tranco` row with selected fields + raw_response + queried_at
 - Skip rows that already have ASN unless --force is given

Usage:
    python fetch_tranco_censys.py --db-url ... [--limit N] [--force] [--dry-run] [--verbose]

Credentials (env vars):
 - CENSYS_ORG_ID
 - CENSYS_API_TOKEN
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
import ipaddress

import requests
import psycopg2
from psycopg2.extras import Json


DEFAULT_DB_URL = "postgresql://postgres:postgres@localhost:5432/phish_finder"
CENSYS_BASE = "https://api.platform.censys.io"
CENSYS_ACCEPT = "application/vnd.censys.api.v3.host.v1+json"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Fetch Censys enrichment for IPs referenced by tranco rows")
    p.add_argument("--db-url", default=os.environ.get("DATABASE_URL") or DEFAULT_DB_URL)
    p.add_argument("--limit", type=int, default=0, help="Max number of tranco rows to process (0 = all)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--retries", type=int, default=4)
    p.add_argument("--sleep", type=float, default=1.0)
    p.add_argument("--force", action="store_true", help="Re-query and update rows even if ASN present")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--debug", action="store_true")
    return p.parse_args()


def censys_headers_from_env() -> Dict[str, str]:
    org_id = os.environ.get("CENSYS_ORG_ID")
    token = os.environ.get("CENSYS_API_TOKEN")
    if not org_id or not token:
        raise RuntimeError("Missing Censys credentials. Set CENSYS_ORG_ID and CENSYS_API_TOKEN.")
    return {
        "X-Organization-ID": org_id,
        "Accept": CENSYS_ACCEPT,
        "Authorization": f"Bearer {token}",
        "User-Agent": "phish_finder/1.0",
    }


def _redact_headers(h: Dict[str, str]) -> Dict[str, str]:
    redacted = dict(h)
    if "Authorization" in redacted:
        redacted["Authorization"] = "Bearer ***REDACTED***"
    return redacted


def fetch_from_censys_v3(
    ip: str,
    *,
    timeout: float,
    retries: int,
    backoff: float,
    headers: Dict[str, str],
    debug: bool = False,
) -> Dict[str, Any]:
    url = f"{CENSYS_BASE}/v3/global/asset/host/{ip}"
    last_err: Optional[str] = None

    for attempt in range(1, max(1, retries) + 1):
        try:
            if debug:
                print(f"[DEBUG] GET {url} (attempt {attempt}/{retries})")
                print(f"[DEBUG] headers={_redact_headers(headers)}")
            r = requests.get(url, headers=headers, timeout=timeout)
            if debug:
                snippet = (r.text or "")[:400]
                print(f"[DEBUG] status={r.status_code}")
                print(f"[DEBUG] resp_content_type={r.headers.get('Content-Type')}")
                print(f"[DEBUG] resp_snippet={snippet!r}")
        except requests.RequestException as e:
            last_err = str(e)
            if attempt < retries:
                time.sleep(backoff * attempt)
                continue
            raise RuntimeError(f"Censys request failed for {ip}: {e}")

        if r.status_code in (429, 502, 503, 504):
            last_err = f"HTTP {r.status_code}: {r.text[:200]}"
            if attempt < retries:
                time.sleep(backoff * attempt)
                continue

        if r.status_code == 404:
            try:
                return {"_meta": {"status": 404, "content_type": r.headers.get("Content-Type"), "url": url}, "error": "not_found", "ip": ip, "body": (r.text or "")[:2000]}
            except Exception:
                return {"_meta": {"status": 404, "url": url}, "error": "not_found", "ip": ip}

        if r.status_code != 200:
            raise RuntimeError(f"Censys HTTP {r.status_code} for {ip}: {r.text[:500]}")

        try:
            return r.json()
        except Exception as e:
            raise RuntimeError(f"Failed to parse JSON from Censys for {ip}: {e}; body={r.text[:500]}")

    raise RuntimeError(f"Censys request failed for {ip}: {last_err or 'unknown error'}")


def parse_selected_fields_from_censys_v3(raw: Dict[str, Any]) -> Dict[str, Any]:
    res = (raw or {}).get("result") or {}
    resource = res.get("resource") or res.get("host") or res.get("asset") or {}

    location = resource.get("location") or {}
    asn_obj = resource.get("autonomous_system") or resource.get("as") or {}
    whois = resource.get("whois") or {}

    whois_org = whois.get("organization") or {}
    whois_net = whois.get("network") or {}

    return {
        "ip": resource.get("ip"),
        "location_continent": location.get("continent"),
        "location_country": location.get("country"),
        "location_city": location.get("city"),
        "asn": asn_obj.get("asn"),
        "as_name": asn_obj.get("name") or asn_obj.get("description"),
        "whois_organization": whois_org.get("name") if isinstance(whois_org, dict) else None,
        "whois_network_name": whois_net.get("name") if isinstance(whois_net, dict) else None,
    }


def _strip_nul(s: str) -> str:
    return s.replace("\x00", "")


def sanitize_for_postgres_json(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        return _strip_nul(value)
    if isinstance(value, list):
        return [sanitize_for_postgres_json(v) for v in value]
    if isinstance(value, tuple):
        return [sanitize_for_postgres_json(v) for v in value]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            out[_strip_nul(str(k))] = sanitize_for_postgres_json(v)
        return out
    return value


def rows_to_process_from_tranco(conn, limit: int) -> List[Tuple[int, str, Optional[List[str]], Optional[List[str]], Optional[int], Optional[dict]]]:
    """Return list of tuples: (id, domain_name, ipv4_list, ipv6_list, asn)

    ipv4_list/ipv6_list will be Python lists when present (psycopg2 handles arrays).
    """
    cur = conn.cursor()
    try:
        sql = "SELECT id, domain_name, ipv4, ipv6, asn, raw_response FROM tranco WHERE (ipv4 IS NOT NULL OR ipv6 IS NOT NULL) ORDER BY id"
        params: Tuple[Any, ...] = ()
        if limit and limit > 0:
            sql += " LIMIT %s"
            params = (limit,)
        cur.execute(sql, params)
        return [(r[0], r[1], r[2], r[3], r[4], r[5]) for r in cur.fetchall()]
    finally:
        cur.close()


def canonicalize_ip(conn, ip: str) -> Optional[str]:
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT
              CASE WHEN family(%s::inet) = 4
                   THEN host(%s::inet)
                   ELSE (%s::inet)::text
              END
            """,
            (ip, ip, ip),
        )
        row = cur.fetchone()
        if not row:
            return None
        return row[0]
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return None
    finally:
        cur.close()


def fetch_tranco_row(conn, tranco_id: int) -> Optional[Tuple[Any, ...]]:
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, domain_name, ipv4, ipv6, asn, as_name, location_country, queried_at FROM tranco WHERE id = %s", (tranco_id,))
        return cur.fetchone()
    finally:
        cur.close()


def update_tranco_row(conn, tranco_id: int, parsed: Dict[str, Any], raw: Any, dry_run: bool = False, verbose: bool = False) -> bool:
    if dry_run:
        if verbose:
            print(f"[DRY RUN] Would update tranco id={tranco_id} with {parsed}")
        return True

    # Build update sets only for non-None parsed values to avoid clobbering
    sets: List[str] = []
    params: List[Any] = []

    def maybe_set(col: str, key: str):
        v = parsed.get(key)
        if v is not None:
            sets.append(f"{col} = %s")
            params.append(v)

    maybe_set("location_continent", "location_continent")
    maybe_set("location_country", "location_country")
    maybe_set("location_city", "location_city")
    maybe_set("asn", "asn")
    maybe_set("as_name", "as_name")
    maybe_set("whois_organization", "whois_organization")
    maybe_set("whois_network_name", "whois_network_name")

    # Always set raw_response and queried_at
    sets.append("raw_response = %s")
    params.append(Json(raw))

    set_clause = ",\n              ".join(sets) if sets else "raw_response = %s"

    sql = f"""
            UPDATE tranco SET
              {set_clause},
              queried_at = now()
            WHERE id = %s
            RETURNING id, domain_name, ipv4, ipv6, asn, as_name, location_country, queried_at
            """

    params.append(tranco_id)

    cur = conn.cursor()
    try:
        cur.execute(sql, tuple(params))
        updated = cur.fetchone()
        conn.commit()
        if verbose:
            if updated:
                print(f"Updated tranco id={tranco_id}; returned row: {updated}")
                print(f"  parsed: asn={parsed.get('asn')}, country={parsed.get('location_country')}")
            else:
                print(f"Warning: UPDATE returned no rows for tranco id={tranco_id}. Are you connected to the expected database?")
        return True
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        print(f"DB update error for tranco id={tranco_id}: {e}")
        return False
    finally:
        cur.close()


def main() -> int:
    args = parse_args()

    try:
        headers = censys_headers_from_env()
    except Exception as e:
        print(str(e), file=sys.stderr)
        return 2

    conn = psycopg2.connect(args.db_url)
    try:
        if args.verbose:
            try:
                dsn = conn.get_dsn_parameters()
                print(f"Connected to DB: dbname={dsn.get('dbname')}, host={dsn.get('host')}, port={dsn.get('port')}, user={dsn.get('user')}")
            except Exception:
                pass
        rows = rows_to_process_from_tranco(conn, args.limit or 0)
        if args.verbose:
            print(f"Found {len(rows)} tranco rows with IPs to consider")

        processed = 0
        skipped_no_ip = 0
        skipped_existing = 0
        errors = 0

        for tranco_id, domain_name, ipv4_list, ipv6_list, asn, raw_response in rows:
            # If ASN already present and not forcing, skip only if we already have raw_response
            if asn is not None and not args.force:
                if raw_response is not None:
                    skipped_existing += 1
                    if args.verbose:
                        print(f"Skipping tranco id={tranco_id} (domain={domain_name}) because asn is present and raw_response already exists: {asn}; use --force to re-query")
                    continue
                else:
                    # ASN exists but no raw_response; proceed to query Censys to populate raw_response
                    if args.verbose:
                        print(f"Processing tranco id={tranco_id} (domain={domain_name}) even though asn is present because raw_response is missing")

            # choose primary IP according to rules
            chosen_ip: Optional[str] = None
            if ipv4_list and len(ipv4_list) > 0:
                chosen_ip = ipv4_list[0]
            elif ipv6_list and len(ipv6_list) > 0:
                chosen_ip = ipv6_list[0]
            else:
                skipped_no_ip += 1
                continue

            # validate IP format
            try:
                ipaddress.ip_address(chosen_ip)
            except Exception:
                if args.verbose:
                    print(f"Invalid IP '{chosen_ip}' for domain {domain_name}; skipping")
                skipped_no_ip += 1
                continue

            # canonicalize via Postgres inet functions
            ip_canon = canonicalize_ip(conn, chosen_ip)
            if not ip_canon:
                if args.verbose:
                    print(f"Failed to canonicalize IP {chosen_ip} for {domain_name}; skipping")
                skipped_no_ip += 1
                continue

            if args.verbose:
                print(f"Processing tranco id={tranco_id}, domain={domain_name}, chosen_ip={chosen_ip}, canon={ip_canon}")
            if args.verbose:
                try:
                    pre = fetch_tranco_row(conn, tranco_id)
                    if pre:
                        print(f"  pre-state: id={pre[0]}, domain={pre[1]}, ipv4={pre[2]}, ipv6={pre[3]}, asn={pre[4]}, as_name={pre[5]}, country={pre[6]}, queried_at={pre[7]}")
                except Exception:
                    pass

            # Query Censys
            try:
                raw = fetch_from_censys_v3(
                    ip_canon,
                    timeout=args.timeout,
                    retries=args.retries,
                    backoff=args.sleep,
                    headers=headers,
                    debug=args.debug,
                )
                if args.verbose:
                    status = (raw or {}).get("_meta", {}).get("status") if isinstance(raw, dict) else None
                    if status:
                        print(f"  Censys returned status={status}")
                    else:
                        # show some keys to confirm content
                        if isinstance(raw, dict):
                            print(f"  Censys keys: {list(raw.keys())[:8]}")
            except Exception as e:
                errors += 1
                if args.verbose:
                    print(f"Censys error for {ip_canon} ({domain_name}): {e}")
                continue

            parsed = parse_selected_fields_from_censys_v3(raw)
            parsed_ip = parsed.get("ip") or ip_canon

            raw_sanitized = sanitize_for_postgres_json(raw)

            if args.verbose:
                print(f"  parsed: {parsed}")
                if isinstance(raw_sanitized, dict):
                    print(f"  raw_sanitized keys: {list(raw_sanitized.keys())[:8]} (top-level), size={len(str(raw_sanitized))} chars")
                else:
                    print(f"  raw_sanitized type: {type(raw_sanitized)}")

            ok = update_tranco_row(conn, tranco_id, parsed, raw_sanitized, dry_run=args.dry_run, verbose=args.verbose)
            if ok:
                processed += 1
            else:
                errors += 1

        print(
            "Done. "
            f"processed={processed}, errors={errors}, skipped_existing={skipped_existing}, skipped_no_ip={skipped_no_ip}, total_considered={len(rows)}"
        )
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
