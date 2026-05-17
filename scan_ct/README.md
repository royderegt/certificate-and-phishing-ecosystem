# scan_ct

Simple tools to fetch and parse Certificate Transparency (CT) log entries and store parsed metadata in a DuckDB file.

## Requirements

- Python 3.8+
- pip

## Quick setup

1. Create and activate a virtual environment:
   - `python3 -m venv .venv`
   - `source .venv/bin/activate`

2. Install dependencies:
   - `pip install -r requirements.txt`

## Running

Run the main script to fetch entries, parse, and store metadata:

Basic example (fetch indices 0 until 99 and write to `sample.db`):
- `python main.py --log-url https://ct.googleapis.com/logs/us1/argon2026h1 --db sample.db --start 0 --end 99`


Example with parallel workers:
- `python main.py --log-url https://ct.googleapis.com/logs/us1/argon2026h1 --db sample.db --start 0 --end 9999 --request-size 64 --workers 4 --parse-workers 4 --log-file scan.log`

## EV root policies (optional)

To enable EV classification, provide Mozilla's Included Root Certificate Report CSV at:
- `input/IncludedRootCertificateReport.csv`

If that file is present, `scan_ct/parser.py` will load EV root OIDs and use them to classify certificates as DV/OV/EV.

## Output

- Parsed metadata is written to a table `ct_entries` in the DuckDB database.

