import argparse
import time
import logging
import threading
import os
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor

import requests

from db import CTEntryStore
from parser import CTEntryParser, parse_entry_for_worker


def get_sth_size(log_url: str) -> int:
    resp = requests.get(f"{log_url}/ct/v1/get-sth", timeout=30)
    resp.raise_for_status()
    j = resp.json()
    if "tree_size" in j:
        return int(j["tree_size"])
    if "size" in j:
        return int(j["size"])
    raise RuntimeError("STH response missing tree_size")


def fetch_entries_batch(log_url: str, start: int, end: int, timeout: int = 60):
    url = f"{log_url}/ct/v1/get-entries"
    params = {"start": start, "end": end}
    resp = requests.get(url, params=params, timeout=timeout)
    resp.raise_for_status()
    return resp.json().get("entries", [])



def main():
    p = argparse.ArgumentParser(description="Fetch CT log entries into DuckDB")
    p.add_argument("--log-url", required=True, help="Base URL of CT log, e.g., https://ct.googleapis.com/logs/argon2023")
    p.add_argument("--db", required=True, help="Path to DuckDB database file")
    p.add_argument("--start", type=int, default=0, help="First index to fetch (inclusive)")
    p.add_argument("--end", type=int, default=None, help="Last index to fetch (inclusive). If omitted, uses STH size - 1")
    p.add_argument("--request-size", type=int, default=32, help="Entries per get-entries request")
    p.add_argument("--log-file", required=False, default=None, help="Path to a file to write logs to (default: stderr)")
    p.add_argument("--workers", type=int, default=1, help="Number of worker threads to fetch/process batches")
    p.add_argument("--parse-workers", type=int, default=None, help="Number of process workers for parsing (defaults to number of CPU cores)")
    args = p.parse_args()

    # configure logging based on CLI arg
    handlers = [logging.StreamHandler()]
    if args.log_file:
        handlers = [logging.FileHandler(args.log_file)]
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s", handlers=handlers)
    logger = logging.getLogger("scan_ct")

    log_url = args.log_url.rstrip("/")
    db_path = args.db
    start = args.start
    request_size = max(1, args.request_size)

    # determine end
    if args.end is None:
        tree_size = get_sth_size(log_url)
        if tree_size <= 0:
            logger.error("Tree size is zero")
            return
        end = tree_size - 1
    else:
        end = args.end

    if start > end:
        logger.error("start > end, nothing to do")
        return

    # use the new store class
    store = CTEntryStore(db_path)
    # keep a local parser for quick checks (not used for heavy parsing)
    local_parser = CTEntryParser()

    total = end - start + 1

    # counters and locks for threading / progress reporting
    processed_count = 0
    processed_lock = threading.Lock()
    db_lock = threading.Lock()
    start_time = time.monotonic()
    stop_event = threading.Event()

    # determine number of parse workers
    parse_workers = args.parse_workers or (os.cpu_count() or 1)
    logger.info("Using %d parse workers (processes) and %d batch workers (threads)", parse_workers, args.workers)

    # progress logger thread — logs every 10 seconds until stop_event set
    def progress_logger():
        while not stop_event.wait(10):
            with processed_lock:
                done = processed_count
            elapsed = time.monotonic() - start_time
            rate = done / elapsed if elapsed > 0 else 0.0
            pct = (done / total * 100.0) if total > 0 else 0.0
            logger.info("Progress: %d/%d (%.1f%%) — %.1f certs/s", done, total, pct, rate)

    prog_thread = threading.Thread(target=progress_logger, daemon=True)
    prog_thread.start()

    # build list of batch ranges up front so we can submit them to the executor
    batch_ranges = []
    cur = start
    while cur <= end:
        be = min(cur + request_size - 1, end)
        batch_ranges.append((cur, be))
        cur = be + 1

    # create a shared ProcessPoolExecutor for CPU-bound parsing
    parse_pool = ProcessPoolExecutor(max_workers=parse_workers)

    # submit batch tasks and let workers fetch/process in parallel
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        futures = []

        def process_batch(batch_start: int, batch_end: int) -> int:
            """Fetch the batch, parse entries with the process pool, write them to DB (under db_lock), return number inserted."""
            # small retry loop for fetching batches (network hiccups)
            max_retries = 3
            delay = 1.0
            entries = None
            # use a Session to benefit from HTTP keep-alive
            session = requests.Session()
            try:
                for attempt in range(1, max_retries + 1):
                    try:
                        resp = session.get(f"{log_url}/ct/v1/get-entries", params={"start": batch_start, "end": batch_end}, timeout=60)
                        resp.raise_for_status()
                        entries = resp.json().get("entries", [])
                        break
                    except Exception as e:
                        logger.warning("Batch fetch failed %d-%d attempt %d/%d: %s", batch_start, batch_end, attempt, max_retries, e)
                        time.sleep(delay)
                        delay *= 2
            finally:
                try:
                    session.close()
                except Exception:
                    pass
            if entries is None:
                logger.error("Giving up fetching batch %d-%d after %d attempts", batch_start, batch_end, max_retries)
                return 0

            # parse entries in parallel across processes
            metas = []
            try:
                # map returns iterator of (meta, cert_dicts) tuples
                for meta, certs in parse_pool.map(parse_entry_for_worker, entries):
                    metas.append(meta)
            except Exception as e:
                logger.warning("Parse pool failed for batch %d-%d: %s", batch_start, batch_end, e)
                # fall back to local parsing one-by-one
                metas = []
                for entry in entries:
                    try:
                        m, _, _, _ = local_parser.parse_entry(entry)
                    except Exception:
                        m = {}
                    metas.append(m)

            # prepare rows to insert
            rows_to_insert = []
            for i, meta in enumerate(metas):
                idx = batch_start + i
                rows_to_insert.append((idx, meta))

            # write batch to DB with single lock acquisition using bulk insert
            inserted = 0
            try:
                with db_lock:
                    inserted = store.insert_entries(rows_to_insert)
            except Exception as e:
                logger.error("DB write failed for batch %d-%d: %s", batch_start, batch_end, e)
                return 0

            # update global processed count
            nonlocal processed_count
            with processed_lock:
                processed_count += inserted
            return inserted

        for bstart, bend in batch_ranges:
            futures.append(ex.submit(process_batch, bstart, bend))

        # wait for tasks to complete and optionally log per-batch results
        for f in futures:
            try:
                inserted = f.result()
                logger.debug("Batch completed, inserted %d entries", inserted)
            except Exception as e:
                logger.error("Batch task raised: %s", e)

    # shutdown parse pool
    parse_pool.shutdown(wait=True)

    # stop progress thread and close DB
    stop_event.set()
    prog_thread.join(timeout=1.0)

    store.close()
    elapsed_total = time.monotonic() - start_time
    final_rate = processed_count / elapsed_total if elapsed_total > 0 else 0.0
    logger.info("Done. Processed %d entries in %.1f seconds (%.1f certs/s)", processed_count, elapsed_total, final_rate)


if __name__ == "__main__":
    main()