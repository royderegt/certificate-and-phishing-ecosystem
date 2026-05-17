#!/usr/bin/env python3
"""fetch_censys.py

Collect unique IPv4/IPv6 hosts observed in DNS results and query Censys Platform v3 for enrichment.

Behavior:
- Reads all unique IPs from:
    - domains_and_ipv4_hosts.ipv4
    - domains_and_ipv6_hosts.ipv6
- For each IP (up to --limit), queries:
    GET https://api.platform.censys.io/v3/global/asset/host/{ip}
- Stores results in `censys_queries` (hybrid: selected fields + raw JSONB).

Selected fields stored in `censys_queries`:
- ip (INET)
- location_continent, location_country, location_city
- asn, as_name
- whois_organization, whois_network_name
- raw_response (JSON)

Credentials via env vars:
- CENSYS_ORG_ID: UUID string for X-Organization-ID header
- CENSYS_API_TOKEN: Bearer token for Authorization header

Usage:
    python fetch_censys.py --limit 100

DB connection:
- --db-url or DATABASE_URL env var
- default: postgresql://postgres:postgres@localhost:5432/phish_finder

Notes:
- Idempotent by default: skips IPs that already exist in censys_queries.
- Use --force to re-query and update existing rows.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import psycopg2
from psycopg2.extras import Json
import requests


DEFAULT_DB_URL = "postgresql://postgres:postgres@localhost:5432/phish_finder"
CENSYS_BASE = "https://api.platform.censys.io"
CENSYS_ACCEPT = "application/vnd.censys.api.v3.host.v1+json"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Fetch IP enrichment from Censys Platform v3 and store into DB")
    p.add_argument(
        "--db-url",
        default=os.environ.get("DATABASE_URL") or DEFAULT_DB_URL,
        help="Postgres connection URL (or set DATABASE_URL)",
    )
    p.add_argument("--limit", type=int, default=0, help="Max number of IPs to process (0 = all)")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds")
    p.add_argument("--retries", type=int, default=4, help="Retries for transient HTTP errors")
    p.add_argument("--sleep", type=float, default=1.0, help="Base backoff seconds between retries")
    p.add_argument("--force", action="store_true", help="Re-query and update rows even if IP already exists")
    p.add_argument("--dry-run", action="store_true", help="Don't write to DB")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--debug", action="store_true", help="Print HTTP debug info (never prints the bearer token)")
    return p.parse_args()


def iter_unique_ips(conn) -> List[str]:
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT ip
            FROM (
                SELECT DISTINCT ipv4::text AS ip FROM domains_and_ipv4_hosts WHERE ipv4 IS NOT NULL
                UNION
                SELECT DISTINCT ipv6::text AS ip FROM domains_and_ipv6_hosts WHERE ipv6 IS NOT NULL
            ) t
            ORDER BY ip
            """
        )
        return [r[0] for r in cur.fetchall() if r and r[0]]
    finally:
        cur.close()


def canonical_ip_str(ip: str) -> str:
    """Return a canonical string form of an IP using Postgres inet casting.

    This helps avoid mismatches like '001.002.003.004' vs '1.2.3.4' or IPv6 formatting.

    NOTE: This function used to open a new DB connection and is intentionally unused.
    We canonicalize using the existing connection in main() instead.
    """
    raise NotImplementedError("Use inet casting via an existing psycopg2 connection")


def iter_ips_to_process(conn, force: bool, limit: int) -> List[str]:
    """Return canonical IP strings observed in host tables that are not yet present in censys_queries.

    Important: For IPv4 we canonicalize using host(ip::inet) to avoid generating CIDR strings like '1.1.1.1/32'.
    For IPv6, ::inet::text is already a plain address string.
    """
    cur = conn.cursor()
    try:
        sql = """
            WITH all_ips AS (
              SELECT DISTINCT host(ipv4::inet) AS ip
              FROM domains_and_ipv4_hosts
              WHERE ipv4 IS NOT NULL
                AND ipv4 ~ '^\\d{1,3}(\\.\\d{1,3}){3}$'

              UNION

              SELECT DISTINCT (ipv6::inet)::text AS ip
              FROM domains_and_ipv6_hosts
              WHERE ipv6 IS NOT NULL
                AND ipv6 ~ '^[0-9A-Fa-f:]+$'
                AND position(':' in ipv6) > 0
            )
            SELECT a.ip
            FROM all_ips a
            WHERE (%s = TRUE)
               OR NOT EXISTS (
                    SELECT 1
                    FROM censys_queries cq
                    WHERE cq.ip = a.ip::inet
               )
            ORDER BY a.ip
        """
        params: Tuple[Any, ...] = (force,)
        if limit and limit > 0:
            sql += " LIMIT %s"
            params = (force, limit)
        cur.execute(sql, params)
        return [r[0] for r in cur.fetchall() if r and r[0]]
    finally:
        cur.close()


def ip_already_in_censys_queries(conn, ip: str) -> bool:
    """Per-IP existence check using INET comparison (canonical-safe)."""
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1 FROM censys_queries WHERE ip = %s::inet LIMIT 1", (ip,))
        return cur.fetchone() is not None
    finally:
        cur.close()


def parse_selected_fields_from_censys_v3(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Extract selected fields from a Censys Platform v3 host response.

    The example you shared looks like:
      {"result": {"resource": {"ip": ..., "location": {...}, "autonomous_system": {...}, "whois": {...}}}}

    This function is defensive; missing keys result in None.
    """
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


def censys_headers_from_env() -> Dict[str, str]:
    org_id = os.environ.get("CENSYS_ORG_ID")
    token = os.environ.get("CENSYS_API_TOKEN")
    if not org_id or not token:
        raise RuntimeError(
            "Missing Censys credentials. Please set env vars CENSYS_ORG_ID and CENSYS_API_TOKEN."
        )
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

        # Transient errors
        if r.status_code in (429, 502, 503, 504):
            last_err = f"HTTP {r.status_code}: {r.text[:200]}"
            if attempt < retries:
                time.sleep(backoff * attempt)
                continue

        # 404 can mean either: (a) host not found OR (b) endpoint/Accept mismatch.
        # We keep the body so you can see which it is.
        if r.status_code == 404:
            try:
                return {
                    "_meta": {
                        "status": 404,
                        "content_type": r.headers.get("Content-Type"),
                        "url": url,
                    },
                    "error": "not_found",
                    "ip": ip,
                    "body": (r.text or "")[:2000],
                }
            except Exception:
                return {"_meta": {"status": 404, "url": url}, "error": "not_found", "ip": ip}

        if r.status_code != 200:
            raise RuntimeError(f"Censys HTTP {r.status_code} for {ip}: {r.text[:500]}")

        try:
            return r.json()
        except Exception as e:
            raise RuntimeError(f"Failed to parse JSON from Censys for {ip}: {e}; body={r.text[:500]}")

    raise RuntimeError(f"Censys request failed for {ip}: {last_err or 'unknown error'}")


def upsert_censys_row(conn, row: Tuple[Any, ...], dry_run: bool) -> None:
    """Insert or update a single censys row by ip."""
    if dry_run:
        return
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO censys_queries (
                ip,
                location_continent,
                location_country,
                location_city,
                asn,
                as_name,
                whois_organization,
                whois_network_name,
                raw_response,
                queried_at
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s, now())
            ON CONFLICT (ip) DO UPDATE SET
                location_continent = EXCLUDED.location_continent,
                location_country = EXCLUDED.location_country,
                location_city = EXCLUDED.location_city,
                asn = EXCLUDED.asn,
                as_name = EXCLUDED.as_name,
                whois_organization = EXCLUDED.whois_organization,
                whois_network_name = EXCLUDED.whois_network_name,
                raw_response = EXCLUDED.raw_response,
                queried_at = EXCLUDED.queried_at
            """,
            row,
        )
        conn.commit()
    finally:
        cur.close()


def _strip_nul(s: str) -> str:
    # PostgreSQL text/jsonb cannot contain NUL characters.
    return s.replace("\x00", "")


def sanitize_for_postgres_json(value: Any) -> Any:
    """Recursively remove NUL characters from any strings in a JSON-like structure."""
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
            # keys should be strings; sanitize anyway
            out[_strip_nul(str(k))] = sanitize_for_postgres_json(v)
        return out
    return value


def main() -> int:
    args = parse_args()

    try:
        headers = censys_headers_from_env()
    except Exception as e:
        print(str(e), file=sys.stderr)
        return 2

    conn = psycopg2.connect(args.db_url)
    try:
        to_process = iter_ips_to_process(conn, force=args.force, limit=args.limit or 0)

        if args.verbose:
            total_ips = len(iter_unique_ips(conn))
            print(f"Found {total_ips} unique IPs (v4+v6)")
            print(f"To process (skipping already stored unless --force): {len(to_process)}")

        if not to_process:
            print("No new IPs to query (everything already in censys_queries).")
            return 0

        processed = 0
        skipped_bad_ip = 0
        errors = 0
        skipped_existing = 0

        for ip in to_process:
            # Validate/canonicalize before *any* HTTP. If invalid, skip.
            # For IPv4: use host(...), otherwise you'll get '1.2.3.4/32'.
            try:
                cur = conn.cursor()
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
                ip_canon = cur.fetchone()[0]
                cur.close()
            except Exception:
                skipped_bad_ip += 1
                conn.rollback()
                continue

            # Ultimate safety net: never waste tokens if already present.
            if not args.force and ip_already_in_censys_queries(conn, ip_canon):
                skipped_existing += 1
                continue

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
            except Exception as e:
                errors += 1
                if args.verbose:
                    print(f"Censys error for {ip_canon}: {e}")
                continue

            parsed = parse_selected_fields_from_censys_v3(raw)
            parsed_ip = parsed.get("ip") or ip_canon

            # Ensure JSONB insert won't fail due to NULs in banners, etc.
            raw_sanitized = sanitize_for_postgres_json(raw)

            row = (
                parsed_ip,
                parsed.get("location_continent"),
                parsed.get("location_country"),
                parsed.get("location_city"),
                parsed.get("asn"),
                parsed.get("as_name"),
                parsed.get("whois_organization"),
                parsed.get("whois_network_name"),
                Json(raw_sanitized),
            )

            # Store
            try:
                if args.dry_run:
                    if args.verbose:
                        print(f"[DRY RUN] Would upsert censys row for {parsed_ip}")
                else:
                    upsert_censys_row(conn, row, dry_run=False)
                processed += 1
            except psycopg2.Error as e:
                # If we still fail because of unexpected encoding issues, retry with a safe minimal payload.
                msg = str(e)
                if "unsupported Unicode escape sequence" in msg or "\\u0000" in msg:
                    conn.rollback()
                    safe_raw = {
                        "_meta": {"note": "sanitized_insert_failed"},
                        "ip": parsed_ip,
                        "error": "json_contains_invalid_characters",
                    }
                    try:
                        safe_row = (
                            parsed_ip,
                            parsed.get("location_continent"),
                            parsed.get("location_country"),
                            parsed.get("location_city"),
                            parsed.get("asn"),
                            parsed.get("as_name"),
                            parsed.get("whois_organization"),
                            parsed.get("whois_network_name"),
                            Json(safe_raw),
                        )
                        if not args.dry_run:
                            upsert_censys_row(conn, safe_row, dry_run=False)
                            processed += 1
                        else:
                            if args.verbose:
                                print(f"[DRY RUN] Would upsert SAFE censys row for {parsed_ip}")
                    except psycopg2.Error:
                        skipped_bad_ip += 1
                        conn.rollback()
                        if args.verbose:
                            print(f"DB error (even after sanitize) for {ip_canon}: {e}")
                    continue

                skipped_bad_ip += 1
                conn.rollback()
                if args.verbose:
                    print(f"DB error for {ip_canon}: {e}")

        print(
            "Done. "
            f"processed={processed}, errors={errors}, skipped_existing={skipped_existing}, "
            f"skipped_bad_ip={skipped_bad_ip}, total_considered={len(to_process)}"
        )
        return 0
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
