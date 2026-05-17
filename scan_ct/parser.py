"""Parsing helpers for CT log entries.

Provides CTEntryParser which can extract X.509 certificates from raw
CT entry bytes (leaf_input and extra_data) and return structured
metadata for each certificate.

The parser uses the 'cryptography' library to decode DER certificates.
It attempts several heuristics to locate DER-encoded certificates inside
opaque blobs by scanning for ASN.1 SEQUENCE (0x30) starts and trying
increasing slice lengths until a certificate parses.

This is intentionally permissive — it will return any certificates it
finds. For large blobs this is O(n^2) in the worst case, but in practice
CT entry blobs are small.
"""
from typing import List, Dict, Any, Tuple
import base64
import re
import os
import csv
import logging
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID, ExtensionOID
import struct
import datetime
import hashlib
from threading import Lock


# module logger
logger = logging.getLogger("scan_ct.parser")


# Load Mozilla Included Root Certificate Report once at import time.
# Build mapping: root_fingerprint (uppercase hex, no spaces) -> set(ev_policy_oid strings)
EV_ROOT_POLICIES: Dict[str, set] = {}

def _load_ev_root_policies() -> Dict[str, set]:
    # locate CSV relative to this file (project root /input/IncludedRootCertificateReport.csv)
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "input"))
    csv_path = os.path.join(base, "IncludedRootCertificateReport.csv")
    if not os.path.exists(csv_path):
        logger.info("EV roots CSV not found at %s, EV classification disabled", csv_path)
        return {}

    mapping: Dict[str, set] = {}
    try:
        with open(csv_path, newline="", encoding="utf-8") as fh:
            rdr = csv.DictReader(fh)
            for row in rdr:
                fp = (row.get("SHA-256 Fingerprint") or "").strip().upper()
                trust_bits = (row.get("Trust Bits") or "").lower()
                ev_field = (row.get("EV Policy OID(s)") or "").strip()
                if not fp:
                    continue
                # include only roots that are trusted for TLS/websites and have EV policy OIDs defined
                if "websites" not in trust_bits:
                    continue
                if not ev_field or ev_field.lower() in ("not ev", "n/a", "na"):
                    continue
                # split by comma or semicolon
                oids = [s.strip() for s in re.split(r"[;,]", ev_field) if s.strip()]
                if not oids:
                    continue
                mapping[fp] = set(oids)
    except Exception as e:
        logger.warning("Failed to load EV roots CSV: %s", e)

    logger.info("Loaded %d EV-capable roots from %s", len(mapping), csv_path)
    return mapping


# populate at import
try:
    EV_ROOT_POLICIES = _load_ev_root_policies()
except Exception:
    EV_ROOT_POLICIES = {}


# In-memory cache for DER-encoded certificates and their parsed objects.
# Keyed by SHA-256 hash of the DER bytes (hex string).
_cert_der_cache: Dict[str, Dict[str, Any]] = {}
_cert_der_cache_lock = Lock()


class CTEntryParser:
    """Parse bytes from CT get-entries responses and extract certificates.

    Public methods:
    - parse_certs_from_bytes(data) -> List[x509.Certificate]
    - cert_to_dict(cert) -> Dict[str, Any]
    - extract_cert_dicts(leaf_input_bytes, extra_data_bytes=None) -> List[Dict]
    - parse_entry(entry_dict) -> Tuple[Dict, List[Dict], bytes, bytes]
    """

    def __init__(self, max_cert_size: int = 16 * 1024) -> None:
        # Maximum certificate size we'll attempt to parse (prevents pathological O(n^2) scans)
        self.max_cert_size = max_cert_size

    def parse_certs_from_bytes(self, data: bytes) -> List[x509.Certificate]:
        """Scan `data` for DER-encoded X.509 certificates and return them.

        The routine scans for ASN.1 SEQUENCE tag bytes (0x30) and then tries
        progressively larger slices (bounded by `max_cert_size`) until
        cryptography successfully parses a certificate.
        """
        if not data:
            return []

        certs: List[x509.Certificate] = []
        n = len(data)
        i = 0
        while i < n:
            # look for potential ASN.1 SEQUENCE start
            if data[i] != 0x30:
                i += 1
                continue

            found = False
            # try increasing slice lengths but keep an upper bound
            max_end = min(n, i + self.max_cert_size)
            # minimum plausible DER cert length is small (use i+3 as lower bound)
            for j in range(i + 3, max_end + 1):
                try:
                    candidate = data[i:j]
                    # check cache first (avoid expensive parse if we've seen these exact DER bytes)
                    try:
                        der_hash = hashlib.sha256(candidate).hexdigest()
                    except Exception:
                        der_hash = None

                    if der_hash is not None:
                        with _cert_der_cache_lock:
                            cached = _cert_der_cache.get(der_hash)
                        if cached is not None:
                            certs.append(cached.get("cert"))
                            i = j
                            found = True
                            break

                    cert = x509.load_der_x509_certificate(candidate)
                    certs.append(cert)
                    # advance i past this certificate and continue scanning
                    i = j
                    found = True
                    # cache parsed certificate
                    try:
                        der_bytes = candidate
                        der_hash2 = hashlib.sha256(der_bytes).hexdigest()
                        with _cert_der_cache_lock:
                            if der_hash2 not in _cert_der_cache:
                                _cert_der_cache[der_hash2] = {"cert": cert, "dict": self.cert_to_dict(cert)}
                    except Exception:
                        pass
                    break
                except Exception:
                    # not a cert at this slice, try a longer slice
                    continue

            if not found:
                # advance one byte and keep scanning
                i += 1

        return certs

    def cert_to_dict(self, cert: x509.Certificate) -> Dict[str, Any]:
        """Convert a cryptography.x509.Certificate into a JSON-serializable dict.

        Includes common fields: subject, issuer, serial, validity, signature algorithm
        and SHA-256 fingerprint.
        """
        pubkey_bytes = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial_number": int(cert.serial_number),
            "not_valid_before": cert.not_valid_before_utc,
            "not_valid_after": cert.not_valid_after_utc,
            "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "public_key_der": pubkey_bytes,
        }

    def extract_cert_dicts(self, leaf_input_bytes: bytes, extra_data_bytes: bytes | None = None) -> List[Dict[str, Any]]:
        """Extract certificates from the provided leaf/extra blobs and return dicts.

        The function first parses any certificates present in `leaf_input_bytes`,
        then any found in `extra_data_bytes` (if provided). The returned list
        preserves the order found.
        """
        parsed: List[Dict[str, Any]] = []

        leaf_certs = self.parse_certs_from_bytes(leaf_input_bytes) or []
        for c in leaf_certs:
            parsed.append(self.cert_to_dict(c))

        if extra_data_bytes:
            extra_certs = self.parse_certs_from_bytes(extra_data_bytes) or []
            for c in extra_certs:
                parsed.append(self.cert_to_dict(c))

        return parsed

    def parse_entry(self, entry_dict: dict) -> Tuple[Dict[str, Any], List[Dict[str, Any]], bytes, bytes]:
        """Accept a CT log `entry` JSON object, decode its base64 fields, parse certs.

        Returns a tuple: (meta_dict, list of cert dicts, decoded leaf_input bytes, decoded extra_data bytes).
        meta_dict contains: leaf_timestamp (datetime UTC), entry_type (int code: 0=cert,1=precert, other codes possible),
        and first_cert_fields {...} if available.
        """
        leaf_b64 = entry_dict.get("leaf_input") or ""
        extra_b64 = entry_dict.get("extra_data") or ""

        try:
            leaf_bytes = base64.b64decode(leaf_b64) if leaf_b64 else b""
        except Exception:
            leaf_bytes = b""

        try:
            extra_bytes = base64.b64decode(extra_b64) if extra_b64 else b""
        except Exception:
            extra_bytes = b""

        # parse certificate objects from leaf and extra bytes (best-effort)
        cert_objs: List[x509.Certificate] = []
        try:
            cert_objs = (self.parse_certs_from_bytes(leaf_bytes) or []) + (self.parse_certs_from_bytes(extra_bytes) or [])
        except Exception:
            cert_objs = []

        # convert to dicts for compatibility with existing helpers
        cert_dicts: List[Dict[str, Any]] = [self.cert_to_dict(c) for c in cert_objs]

        meta: Dict[str, Any] = {
            "leaf_timestamp": None,
            "entry_type": "unknown",
            "first_cert": None,
        }

        # try to parse MerkleTreeLeaf header to get timestamp and entry type
        try:
            if len(leaf_bytes) >= 12:
                # version (1), leaf_type (1), timestamp (8), entry_type (2)
                # timestamp is uint64 big-endian, entry_type uint16 big-endian
                timestamp = struct.unpack(
                    ">Q", leaf_bytes[2:10]
                )[0]
                entry_type_code = struct.unpack(
                    ">H", leaf_bytes[10:12]
                )[0]

                # timestamp in STH/MerkleTreeLeaf is milliseconds since epoch
                try:
                    meta["leaf_timestamp"] = datetime.datetime.fromtimestamp(
                        timestamp / 1000.0, tz=datetime.timezone.utc
                    )
                except Exception:
                    meta["leaf_timestamp"] = None

                # store numeric entry type code (0 = cert, 1 = precert)
                try:
                    meta["entry_type"] = int(entry_type_code)
                except Exception:
                    meta["entry_type"] = None

                # For X.509 entries there is an embedded cert length field; try to extract
                offset = 12
                if entry_type_code == 0 and len(leaf_bytes) >= offset + 3:
                    cert_len = int.from_bytes(leaf_bytes[offset : offset + 3], "big")
                    offset += 3
                    if len(leaf_bytes) >= offset + cert_len:
                        cert_der = leaf_bytes[offset : offset + cert_len]
                        # Try to use cache first for this exact DER
                        cert = None
                        try:
                            der_hash = hashlib.sha256(cert_der).hexdigest()
                        except Exception:
                            der_hash = None
                        if der_hash is not None:
                            with _cert_der_cache_lock:
                                cached = _cert_der_cache.get(der_hash)
                            if cached is not None:
                                cert = cached.get("cert")
                        if cert is None:
                            try:
                                cert = x509.load_der_x509_certificate(cert_der)
                                # cache it
                                try:
                                    if der_hash is None:
                                        der_hash = hashlib.sha256(cert_der).hexdigest()
                                    with _cert_der_cache_lock:
                                        if der_hash not in _cert_der_cache:
                                            _cert_der_cache[der_hash] = {"cert": cert, "dict": self.cert_to_dict(cert)}
                                except Exception:
                                    pass
                            except Exception:
                                cert = None

                        if cert is not None:
                            meta_first: Dict[str, Any] = {
                                "subject_cn": None,
                                "subject_organization": None,
                                "subject_alternative_names": [],
                                "issuer": None,
                                "not_before": cert.not_valid_before_utc,
                                "not_after": cert.not_valid_after_utc,
                                "serial_number": int(cert.serial_number),
                                "certificatePolicies": None,
                            }

                            # CN
                            try:
                                cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                                if cn_attrs:
                                    meta_first["subject_cn"] = cn_attrs[0].value
                            except Exception:
                                pass

                            # Organization
                            try:
                                org_attrs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                                if org_attrs:
                                    meta_first["subject_organization"] = org_attrs[0].value
                            except Exception:
                                pass

                            # SANs
                            try:
                                san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                                sans: List[str] = []
                                for name in san_ext.value:
                                    try:
                                        # name.value may be an ipaddress.IPv4Address/IPv6Address or other object;
                                        # coerce to string so it's JSON-serializable
                                        sans.append(str(name.value))
                                    except Exception:
                                        try:
                                            sans.append(str(name))
                                        except Exception:
                                            pass
                                meta_first["subject_alternative_names"] = sans
                            except Exception:
                                meta_first["subject_alternative_names"] = []

                            # issuer O
                            try:
                                issuer_org = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                                if issuer_org:
                                    meta_first["issuer"] = issuer_org[0].value
                            except Exception:
                                pass

                            # certificatePolicies
                            try:
                                cp_ext = cert.extensions.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES)
                                oids: List[str] = []
                                for pi in cp_ext.value:
                                    try:
                                        oids.append(pi.policy_identifier.dotted_string)
                                    except Exception:
                                        continue
                                meta_first["certificatePolicies"] = oids or None
                            except Exception:
                                meta_first["certificatePolicies"] = None

                            meta["first_cert"] = meta_first

        except Exception:
            # leave meta mostly empty on parse failures
            pass

        # If we still don't have a first_cert, try best-effort from parsed cert_objs / cert_dicts
        if meta.get("first_cert") is None and cert_objs:
            try:
                cobj = cert_objs[0]
                p_first: Dict[str, Any] = {
                    "subject_cn": None,
                    "subject_organization": None,
                    "subject_alternative_names": [],
                    "issuer": None,
                    "not_before": cobj.not_valid_before_utc,
                    "not_after": cobj.not_valid_after_utc,
                    "serial_number": int(cobj.serial_number),
                    "certificatePolicies": None,
                }
                try:
                    cn_attrs = cobj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                    if cn_attrs:
                        p_first["subject_cn"] = cn_attrs[0].value
                except Exception:
                    pass
                try:
                    org_attrs = cobj.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                    if org_attrs:
                        p_first["subject_organization"] = org_attrs[0].value
                except Exception:
                    pass
                try:
                    issuer_org = cobj.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                    if issuer_org:
                        p_first["issuer"] = issuer_org[0].value
                except Exception:
                    pass
                try:
                    san_ext = cobj.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    sans = []
                    for name in san_ext.value:
                        try:
                            sans.append(str(name.value))
                        except Exception:
                            try:
                                sans.append(str(name))
                            except Exception:
                                pass
                    p_first["subject_alternative_names"] = sans
                except Exception:
                    p_first["subject_alternative_names"] = []
                try:
                    cp_ext = cobj.extensions.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES)
                    oids = []
                    for pi in cp_ext.value:
                        try:
                            oids.append(pi.policy_identifier.dotted_string)
                        except Exception:
                            continue
                    p_first["certificatePolicies"] = oids or None
                except Exception:
                    p_first["certificatePolicies"] = None

                meta["first_cert"] = p_first
                # refresh cert_dicts from cert_objs in case earlier function used a different method
                cert_dicts = [self.cert_to_dict(c) for c in cert_objs]
            except Exception:
                pass

        # If we only have dicts (older code paths) and no first_cert, try extracting CN from subject string
        if meta.get("first_cert") is None and cert_dicts:
            try:
                c = cert_dicts[0]
                subj_str = c.get("subject") or ""
                subj_cn = None
                try:
                    m = re.search(r"(?:^|,)\s*CN=([^,]+)", subj_str)
                    if m:
                        subj_cn = m.group(1)
                except Exception:
                    subj_cn = None
                meta["first_cert"] = {
                    "subject_cn": subj_cn,
                    "subject_organization": None,
                    "subject_alternative_names": [],
                    "issuer": None,
                    "not_before": c.get("not_valid_before"),
                    "not_after": c.get("not_valid_after"),
                    "serial_number": c.get("serial_number"),
                    "certificatePolicies": None,
                }
            except Exception:
                pass

        # classify certificate as DV/OV/EV based on parsed fields and root policies
        try:
            first_cert = meta.get("first_cert") or {}
            subject_org = first_cert.get("subject_organization")

            # fingerprint of the root certificate (upper hex, no spaces)
            root_fp = ""
            if cert_objs:
                root_cert_obj = None
                for co in cert_objs:
                    try:
                        if co.issuer.rfc4514_string() == co.subject.rfc4514_string():
                            root_cert_obj = co
                            break
                    except Exception:
                        continue
                if root_cert_obj is None:
                    root_cert_obj = cert_objs[-1]
                try:
                    root_fp = root_cert_obj.fingerprint(hashes.SHA256()).hex().upper()
                except Exception:
                    root_fp = ""

            # classification rules
            if not subject_org:
                meta["cert_type"] = "DV"
            else:
                policies = first_cert.get("certificatePolicies") or []
                if not policies:
                    meta["cert_type"] = "OV"
                else:
                    root_policies = EV_ROOT_POLICIES.get(root_fp) or set()
                    intersect = root_policies.intersection(set(policies))
                    if intersect:
                        meta["cert_type"] = "EV"
                    else:
                        meta["cert_type"] = "OV"

            meta["root_fingerprint"] = root_fp
        except Exception:
            pass

        return meta, cert_dicts, leaf_bytes, extra_bytes


def parse_entry_for_worker(entry_dict: dict):
    """Picklable helper used by worker processes to parse a single CT entry.

    Returns a tuple (meta_dict, cert_dicts) where both elements are plain
    Python serializable structures. Keeps the parser local to the worker
    process to avoid pickling parser instances.
    """
    try:
        p = CTEntryParser()
        meta, cert_dicts, _, _ = p.parse_entry(entry_dict)
        return meta, cert_dicts
    except Exception:
        return {}, []
