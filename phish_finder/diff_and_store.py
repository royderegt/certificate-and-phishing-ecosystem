#!/usr/bin/env python3
"""
Compute the diff between blocklist files and store newly added domains into the PostgreSQL table `new_domains`.

Directory mode: the script scans a directory (default `input/phishing_army`), finds files with
YYYY-MM-DD in their filename, sorts them by date and processes every consecutive pair that are exactly one day
apart (e.g. 2026-01-14 -> 2026-01-15, 2026-01-15 -> 2026-01-16, ...).

Usage:
    python diff_and_store.py --dir input/phishing_army [--db-url ...] [--dry-run]

If --db-url is not provided, the script will try to connect to database `phish_finder` on localhost using
user `postgres` and password `postgres`. You can also set DATABASE_URL environment variable or provide --db-url.
"""
from __future__ import annotations
import argparse
import os
import re
from datetime import datetime, timedelta
from typing import Set, List, Tuple

import psycopg2
from psycopg2.extras import execute_values


DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Diff blocklist files and insert newly added domains into Postgres")
    p.add_argument("--dir", default="input", help="Directory to scan for blocklist files (default: input/phishing_army)")
    p.add_argument("--db-url", default=os.environ.get("DATABASE_URL"), help="Postgres connection URL")
    p.add_argument("--dry-run", action="store_true", help="Don't insert into DB, just print what would be inserted")
    p.add_argument("--verbose", action="store_true", help="Verbose output")
    return p.parse_args()


def read_domains(path: str) -> Set[str]:
    domains: Set[str] = set()
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            if line.startswith("#"):
                continue
            # basic normalization
            domains.add(line.lower())
    return domains


def extract_date_from_filename(path: str) -> datetime.date:
    m = DATE_RE.search(os.path.basename(path))
    if not m:
        raise ValueError(f"Could not find YYYY-MM-DD in filename: {path}")
    return datetime.strptime(m.group(1), "%Y-%m-%d").date()


def insert_new_domains(db_url: str, domains: Set[str], added_date) -> int:
    if not domains:
        return 0
    conn = psycopg2.connect(db_url)
    cur = conn.cursor()
    try:
        values = [(d, added_date) for d in domains]
        sql = "INSERT INTO new_domains (domain, added_date) VALUES %s ON CONFLICT DO NOTHING"
        execute_values(cur, sql, values)
        # rowcount can be -1 depending on driver; fall back to number of values
        inserted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else len(values)
        conn.commit()
    finally:
        cur.close()
        conn.close()
    return inserted


def list_dated_files(directory: str) -> List[Tuple[datetime.date, str]]:
    items: List[Tuple[datetime.date, str]] = []
    if not os.path.isdir(directory):
        raise FileNotFoundError(f"Directory not found: {directory}")
    for name in os.listdir(directory):
        m = DATE_RE.search(name)
        if not m:
            continue
        try:
            d = datetime.strptime(m.group(1), "%Y-%m-%d").date()
        except Exception:
            continue
        items.append((d, os.path.join(directory, name)))
    # sort by date
    items.sort(key=lambda x: x[0])
    return items


def process_pair(db_url: str, older_path: str, newer_path: str, dry_run: bool = False, verbose: bool = False) -> Tuple[int, int]:
    """Process a single pair of files. Returns (num_added, num_inserted)."""
    older = read_domains(older_path)
    newer = read_domains(newer_path)
    added = newer - older
    try:
        added_date = extract_date_from_filename(newer_path)
    except ValueError as e:
        if verbose:
            print(f"Skipping pair due to date parse error: {e}")
        return 0, 0

    if not added:
        if verbose:
            print(f"No new domains between {os.path.basename(older_path)} -> {os.path.basename(newer_path)}")
        return 0, 0

    if dry_run:
        print(f"[DRY RUN] {len(added)} new domains on {added_date} (from {os.path.basename(newer_path)})")
        return len(added), 0

    inserted = insert_new_domains(db_url, added, added_date)
    if verbose:
        print(f"Processed {os.path.basename(older_path)} -> {os.path.basename(newer_path)}: new={len(added)}, inserted={inserted}")
    return len(added), inserted


def main() -> int:
    args = parse_args()
    db_url = args.db_url or "postgresql://postgres:postgres@localhost:5432/phish_finder"

    # Directory scan mode only
    try:
        items = list_dated_files(args.dir)
    except Exception as e:
        print(e)
        return 2

    if len(items) < 2:
        print(f"Not enough dated files found in directory: {args.dir}")
        return 2

    total_new = 0
    total_inserted = 0
    for i in range(1, len(items)):
        prev_date, prev_path = items[i - 1]
        cur_date, cur_path = items[i]
        if (cur_date - prev_date) == timedelta(days=1):
            try:
                added, inserted = process_pair(db_url, prev_path, cur_path, dry_run=args.dry_run, verbose=args.verbose)
                total_new += added
                total_inserted += inserted
            except Exception as e:
                print(f"Error processing {prev_path} -> {cur_path}:", e)
                # continue processing remaining pairs
        else:
            if args.verbose:
                print(f"Skipping non-consecutive files: {os.path.basename(prev_path)} -> {os.path.basename(cur_path)}")

    print(f"Summary: total new domains found across pairs: {total_new}. Total inserted: {total_inserted}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
