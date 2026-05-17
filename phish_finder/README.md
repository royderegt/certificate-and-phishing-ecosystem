# phish_finder

Small utilities to fetch phishing-related data and compute diffs between blocklist snapshots. The primary script `diff_and_store.py` computes which domains were newly added between consecutive dated snapshots and stores them in a PostgreSQL table `new_domains`.

## Requirements

- Python 3.8+
- pip
- PostgreSQL (server + psql client)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Database setup

Use the provided `create_db.py` script to create the database and ensure the required tables and columns exist.

Basic usage (creates a database named `phish_finder` on localhost using default user `postgres`):

```bash
python create_db.py --password postgres
```

```bash
export DATABASE_URL="postgresql://postgres:postgres@localhost:5432/phish_finder"
```

## Input data format

Place your blocklist snapshot files in a directory (default `input` in the repository). Filenames must contain a date in the form `YYYY-MM-DD` (for example `phishing_army_2026-05-12.txt`). Files are plain text lists of domains (one domain per line). Lines starting with `#` and blank lines are ignored.

```bash
python diff_and_store.py
```

## `diff_and_store.py` 

- Scans the input directory for files with `YYYY-MM-DD` in the filename.
- Sorts snapshots by date and processes every adjacent pair whose dates are exactly one day apart (e.g. 2026-05-12 -> 2026-05-13).
- Computes the set difference (newer - older) to find newly added domains.
- Inserts new domains into the `new_domains` table.




## Other scripts in this folder

- `create_db.py` — helper to create or initialise database objects (if present in this folder it may create tables or perform initial setup). Check the file for exact behaviour before running.
- `fetch_dns.py`, `fetch_certificates.py`, `fetch_censys.py` and the `fetch_tranco_*` variants — helper scripts that fetch data from external sources (DNS, crt.sh, Censys). Each script logs or writes fetched artifacts to disk; read the top comment of each script for usage and any required API keys or additional dependencies.
Run those with appropriate arguments and environment variables as documented in the script header comments.
