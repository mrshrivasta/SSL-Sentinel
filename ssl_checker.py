#!/usr/bin/env python3
"""
SSL/TLS Certificate Checker
Author  : Karanam Shrivasta
GitHub  : https://github.com/mrshrivasta
LinkedIn: https://linkedin.com/in/karanam-shrivasta

All data is REAL — fetched live from the target host.
No fake data. No mocked responses. No API keys required.

Usage:
    pip install flask cryptography
    python ssl_checker.py                    # web UI → http://127.0.0.1:5000
    python ssl_checker.py --port 8080
    python ssl_checker.py --cli google.com   # CLI single check
"""

import os, sys, ssl, csv, io, json, math, socket, hashlib
import sqlite3, secrets, datetime, argparse, threading, time
from flask import (Flask, render_template_string, request, redirect,
                   url_for, flash, make_response, jsonify, Response,
                   stream_with_context)

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509.oid import ExtensionOID, NameOID
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
    CRYPTO_OK = True
except ImportError:
    CRYPTO_OK = False

VERSION  = "1.0.0"
AUTHOR   = "Karanam Shrivasta"
GITHUB   = "https://github.com/mrshrivasta"
LINKEDIN = "https://linkedin.com/in/karanam-shrivasta"
DB_FILE  = "ssl_checker.db"
TIMEOUT  = 8

# ─────────────────────────────────────────────────────────────────────────────
# CERT ANALYSER  — all real, live data
# ─────────────────────────────────────────────────────────────────────────────

def analyse_cert(hostname: str, port: int = 443) -> dict:
    """
    Connect to hostname:port, fetch the TLS certificate, and return a
    comprehensive dict with parsed fields, security checks, and grade.
    Every field is real data from the live connection.
    """
    result = {
        "hostname": hostname.strip(), "port": port,
        "ts": datetime.datetime.now().isoformat(timespec="seconds"),
        "reachable": False, "valid": False,
        "tls_version": "", "cipher_suite": "", "cipher_bits": 0,
        "subject_cn": "", "subject_o": "", "subject_c": "",
        "issuer_cn":  "", "issuer_o":  "", "issuer_c":  "",
        "not_before": "", "not_after":  "", "days_left": 0,
        "key_type": "", "key_bits": 0, "ec_curve": "",
        "sig_hash": "", "serial": "",
        "fp_sha256": "", "fp_sha1": "", "fp_md5": "",
        "sans": [], "ocsp_url": "", "ca_issuer_url": "",
        "crl_urls": [], "is_ca": False,
        "key_usage": [], "ext_key_usage": [],
        "ct_logs": False, "must_staple": False,
        "score": 0, "grade": "F",
        "errors": [], "warnings": [], "info": [],
    }

    if not CRYPTO_OK:
        result["errors"].append("cryptography library not installed: pip install cryptography")
        return result

    # ── connect & fetch ───────────────────────────────────────────────────────
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode    = ssl.CERT_REQUIRED

        with socket.create_connection((hostname, port), timeout=TIMEOUT) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                proto    = ssock.version()
                ciph     = ssock.cipher()

        result["reachable"]    = True
        result["tls_version"]  = proto or ""
        result["cipher_suite"] = ciph[0] if ciph else ""
        result["cipher_bits"]  = ciph[2] if ciph else 0

    except ssl.SSLCertVerificationError as e:
        result["errors"].append(f"Certificate verification failed: {e.reason}")
        result["reachable"] = True   # host is up, cert is bad
        # still try to get the cert without verification for analysis
        try:
            bad_ctx = ssl.create_default_context()
            bad_ctx.check_hostname = False
            bad_ctx.verify_mode    = ssl.CERT_NONE
            with socket.create_connection((hostname, port), timeout=TIMEOUT) as s:
                with bad_ctx.wrap_socket(s, server_hostname=hostname) as ss:
                    der_cert = ss.getpeercert(binary_form=True)
                    proto    = ss.version()
                    ciph     = ss.cipher()
            result["tls_version"]  = proto or ""
            result["cipher_suite"] = ciph[0] if ciph else ""
            result["cipher_bits"]  = ciph[2] if ciph else 0
        except Exception:
            return result
    except socket.timeout:
        result["errors"].append(f"Connection timed out after {TIMEOUT}s")
        return result
    except ConnectionRefusedError:
        result["errors"].append(f"Connection refused on port {port}")
        return result
    except socket.gaierror as e:
        result["errors"].append(f"DNS resolution failed: {e}")
        return result
    except Exception as e:
        result["errors"].append(f"Connection error: {e}")
        return result

    # ── parse cert ────────────────────────────────────────────────────────────
    try:
        cert = x509.load_der_x509_certificate(der_cert, default_backend())
        now  = datetime.datetime.now(datetime.timezone.utc)

        # subject / issuer helpers
        def _get(name_obj, oid, fallback=""):
            attrs = name_obj.get_attributes_for_oid(oid)
            return attrs[0].value if attrs else fallback

        result["subject_cn"] = _get(cert.subject, NameOID.COMMON_NAME)
        result["subject_o"]  = _get(cert.subject, NameOID.ORGANIZATION_NAME)
        result["subject_c"]  = _get(cert.subject, NameOID.COUNTRY_NAME)
        result["issuer_cn"]  = _get(cert.issuer,  NameOID.COMMON_NAME)
        result["issuer_o"]   = _get(cert.issuer,  NameOID.ORGANIZATION_NAME)
        result["issuer_c"]   = _get(cert.issuer,  NameOID.COUNTRY_NAME)
        result["serial"]     = hex(cert.serial_number)

        # validity
        nb = cert.not_valid_before_utc
        na = cert.not_valid_after_utc
        result["not_before"] = nb.isoformat()
        result["not_after"]  = na.isoformat()
        result["days_left"]  = (na - now).days

        # signature
        result["sig_hash"] = (cert.signature_hash_algorithm.name
                              if cert.signature_hash_algorithm else "unknown")

        # fingerprints
        fp256 = hashlib.sha256(der_cert).hexdigest()
        fp1   = hashlib.sha1(der_cert).hexdigest()
        fpm   = hashlib.md5(der_cert).hexdigest()
        result["fp_sha256"] = ":".join(fp256[i:i+2] for i in range(0, len(fp256), 2))
        result["fp_sha1"]   = ":".join(fp1[i:i+2]   for i in range(0, len(fp1),   2))
        result["fp_md5"]    = ":".join(fpm[i:i+2]   for i in range(0, len(fpm),   2))

        # public key
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            result["key_type"] = "RSA"
            result["key_bits"] = pub.key_size
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            result["key_type"] = "EC"
            result["key_bits"] = pub.key_size
            result["ec_curve"] = pub.curve.name
        elif isinstance(pub, dsa.DSAPublicKey):
            result["key_type"] = "DSA"
            result["key_bits"] = pub.key_size
        else:
            result["key_type"] = type(pub).__name__
            result["key_bits"] = 0

        # ── extensions ───────────────────────────────────────────────────────

        # SANs
        try:
            san_ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            result["sans"] = san_ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass

        # basic constraints
        try:
            bc = cert.extensions.get_extension_for_oid(
                ExtensionOID.BASIC_CONSTRAINTS)
            result["is_ca"] = bc.value.ca
        except x509.ExtensionNotFound:
            pass

        # key usage
        try:
            ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
            usages = []
            for attr in ["digital_signature","content_commitment","key_encipherment",
                         "data_encipherment","key_agreement","key_cert_sign","crl_sign"]:
                try:
                    if getattr(ku.value, attr):
                        usages.append(attr.replace("_", " ").title())
                except Exception:
                    pass
            result["key_usage"] = usages
        except x509.ExtensionNotFound:
            pass

        # extended key usage
        try:
            eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
            eku_names = {
                "1.3.6.1.5.5.7.3.1":  "TLS Server Auth",
                "1.3.6.1.5.5.7.3.2":  "TLS Client Auth",
                "1.3.6.1.5.5.7.3.3":  "Code Signing",
                "1.3.6.1.5.5.7.3.4":  "Email Protection",
                "1.3.6.1.5.5.7.3.8":  "Timestamping",
                "1.3.6.1.5.5.7.3.9":  "OCSP Signing",
            }
            result["ext_key_usage"] = [
                eku_names.get(u.dotted_string, u.dotted_string)
                for u in eku.value
            ]
        except x509.ExtensionNotFound:
            pass

        # AIA (OCSP + CA Issuers)
        try:
            aia = cert.extensions.get_extension_for_oid(
                ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
            for access in aia.value:
                oid_str = access.access_method.dotted_string
                if "48.1" in oid_str:   # OCSP
                    result["ocsp_url"] = access.access_location.value
                if "48.2" in oid_str:   # CA Issuers
                    result["ca_issuer_url"] = access.access_location.value
        except x509.ExtensionNotFound:
            pass

        # CRL distribution points
        try:
            crl_ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.CRL_DISTRIBUTION_POINTS)
            for dp in crl_ext.value:
                if dp.full_name:
                    result["crl_urls"].append(dp.full_name[0].value)
        except x509.ExtensionNotFound:
            pass

        # SCT / CT logs (presence of SCT list extension)
        try:
            cert.extensions.get_extension_for_oid(
                x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2"))
            result["ct_logs"] = True
        except Exception:
            pass

        # TLS Feature (must-staple)
        try:
            feat = cert.extensions.get_extension_for_oid(
                x509.ObjectIdentifier("1.3.6.1.5.5.7.1.24"))
            result["must_staple"] = True
        except Exception:
            pass

    except Exception as e:
        result["errors"].append(f"Certificate parse error: {e}")
        return result

    # ── security checks & scoring ─────────────────────────────────────────────
    score = 100

    # Expiry
    if result["days_left"] < 0:
        result["errors"].append(
            f"Certificate EXPIRED {abs(result['days_left'])} days ago")
        score -= 50
    elif result["days_left"] < 7:
        result["errors"].append(
            f"CRITICAL: expires in {result['days_left']} days")
        score -= 30
    elif result["days_left"] < 30:
        result["warnings"].append(
            f"Expires soon: {result['days_left']} days remaining")
        score -= 10
    elif result["days_left"] < 60:
        result["info"].append(
            f"Expires in {result['days_left']} days — plan renewal")

    # TLS version
    if result["tls_version"] in ("SSLv2", "SSLv3"):
        result["errors"].append(f"Severely deprecated protocol: {result['tls_version']}")
        score -= 40
    elif result["tls_version"] in ("TLSv1", "TLSv1.1"):
        result["errors"].append(
            f"Deprecated TLS version: {result['tls_version']} (RFC 8996)")
        score -= 20
    elif result["tls_version"] == "TLSv1.2":
        result["warnings"].append(
            "TLS 1.2 is acceptable but TLS 1.3 is preferred")
        score -= 5
    elif result["tls_version"] == "TLSv1.3":
        result["info"].append("TLS 1.3 — excellent")

    # Cipher strength
    if result["cipher_bits"] < 128:
        result["errors"].append(
            f"Weak cipher: {result['cipher_bits']} bits")
        score -= 20
    elif result["cipher_bits"] < 256:
        result["info"].append(
            f"Cipher strength: {result['cipher_bits']} bits (acceptable)")

    # Key size
    if result["key_type"] == "RSA":
        if result["key_bits"] < 1024:
            result["errors"].append(
                f"Critically weak RSA key: {result['key_bits']} bits")
            score -= 40
        elif result["key_bits"] < 2048:
            result["errors"].append(
                f"Weak RSA key: {result['key_bits']} bits (minimum 2048)")
            score -= 20
        elif result["key_bits"] == 2048:
            result["info"].append("RSA 2048-bit key (acceptable)")
        else:
            result["info"].append(f"RSA {result['key_bits']}-bit key (strong)")
    elif result["key_type"] == "EC":
        if result["key_bits"] < 224:
            result["warnings"].append(
                f"Small EC key: {result['key_bits']} bits")
            score -= 10
        else:
            result["info"].append(
                f"EC {result['key_bits']}-bit key ({result['ec_curve']}) — strong")
    elif result["key_type"] == "DSA":
        result["warnings"].append("DSA keys are deprecated")
        score -= 10

    # Signature hash
    if result["sig_hash"] == "md5":
        result["errors"].append("MD5 signature hash is cryptographically broken")
        score -= 30
    elif result["sig_hash"] == "sha1":
        result["errors"].append(
            "SHA-1 signature hash is deprecated (RFC 9155)")
        score -= 15
    elif result["sig_hash"] in ("sha256", "sha384", "sha512"):
        result["info"].append(f"Signature hash: {result['sig_hash']} (good)")

    # Hostname validation
    sans = result["sans"]
    subject_cn = result["subject_cn"]
    hostname_lower = hostname.lower()

    def match(pattern, host):
        if pattern.startswith("*."):
            suffix = pattern[1:]          # e.g. ".example.com"
            return (host.endswith(suffix)
                    and "." in host[:len(host)-len(suffix)])
        return pattern.lower() == host

    hostname_matched = (
        any(match(s.lower(), hostname_lower) for s in sans)
        or match(subject_cn.lower(), hostname_lower)
    )
    if not hostname_matched and sans:
        result["errors"].append(
            f"Hostname '{hostname}' does not match any SAN")
        score -= 25
    elif not hostname_matched:
        result["warnings"].append(
            "No SANs found; hostname matched against CN only (deprecated)")
        score -= 5

    # CA check
    if result["is_ca"]:
        result["warnings"].append(
            "This is a CA certificate, not an end-entity cert")

    # Self-signed detection
    if result["subject_cn"] and result["issuer_cn"]:
        if result["subject_cn"] == result["issuer_cn"]:
            result["warnings"].append(
                "Certificate appears to be self-signed")
            score -= 10

    # CT logs
    if not result["ct_logs"]:
        result["info"].append(
            "No embedded SCT found (Certificate Transparency)")

    # Must-staple
    if result["must_staple"]:
        result["info"].append("TLS Feature: must-staple (OCSP stapling required)")

    # Finalize
    score = max(0, min(100, score))
    result["score"] = score
    result["valid"] = len(result["errors"]) == 0

    if score >= 90:   result["grade"] = "A+"
    elif score >= 80: result["grade"] = "A"
    elif score >= 70: result["grade"] = "B"
    elif score >= 55: result["grade"] = "C"
    elif score >= 40: result["grade"] = "D"
    else:             result["grade"] = "F"

    return result


# ─────────────────────────────────────────────────────────────────────────────
# DATABASE
# ─────────────────────────────────────────────────────────────────────────────

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT, hostname TEXT, port INTEGER,
    reachable INTEGER, valid INTEGER,
    tls_version TEXT, cipher_suite TEXT, cipher_bits INTEGER,
    subject_cn TEXT, subject_o TEXT, subject_c TEXT,
    issuer_cn TEXT,  issuer_o TEXT,  issuer_c TEXT,
    not_before TEXT, not_after TEXT, days_left INTEGER,
    key_type TEXT, key_bits INTEGER, ec_curve TEXT,
    sig_hash TEXT, serial TEXT,
    fp_sha256 TEXT, fp_sha1 TEXT, fp_md5 TEXT,
    sans TEXT, ocsp_url TEXT, ca_issuer_url TEXT,
    crl_urls TEXT, is_ca INTEGER,
    key_usage TEXT, ext_key_usage TEXT,
    ct_logs INTEGER, must_staple INTEGER,
    score INTEGER, grade TEXT,
    errors TEXT, warnings TEXT, info TEXT
);
CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT UNIQUE NOT NULL,
    port INTEGER DEFAULT 443,
    warn_days INTEGER DEFAULT 30,
    note TEXT, added_ts TEXT
);
CREATE TABLE IF NOT EXISTS bulk_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT, hosts TEXT,
    total INTEGER DEFAULT 0,
    done  INTEGER DEFAULT 0,
    status TEXT DEFAULT 'pending'
);
"""

_db_lock = threading.Lock()

def get_db(path=DB_FILE):
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn

def db_save(conn, r: dict):
    with _db_lock:
        conn.execute("""
            INSERT INTO scans(
                ts,hostname,port,reachable,valid,
                tls_version,cipher_suite,cipher_bits,
                subject_cn,subject_o,subject_c,
                issuer_cn,issuer_o,issuer_c,
                not_before,not_after,days_left,
                key_type,key_bits,ec_curve,
                sig_hash,serial,fp_sha256,fp_sha1,fp_md5,
                sans,ocsp_url,ca_issuer_url,crl_urls,is_ca,
                key_usage,ext_key_usage,ct_logs,must_staple,
                score,grade,errors,warnings,info
            ) VALUES (
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?
            )""", (
            r["ts"], r["hostname"], r["port"],
            int(r["reachable"]), int(r["valid"]),
            r["tls_version"], r["cipher_suite"], r["cipher_bits"],
            r["subject_cn"], r["subject_o"], r["subject_c"],
            r["issuer_cn"],  r["issuer_o"],  r["issuer_c"],
            r["not_before"], r["not_after"],  r["days_left"],
            r["key_type"], r["key_bits"], r["ec_curve"],
            r["sig_hash"], r["serial"],
            r["fp_sha256"], r["fp_sha1"], r["fp_md5"],
            json.dumps(r["sans"]),
            r["ocsp_url"], r["ca_issuer_url"],
            json.dumps(r["crl_urls"]),
            int(r["is_ca"]),
            json.dumps(r["key_usage"]),
            json.dumps(r["ext_key_usage"]),
            int(r["ct_logs"]), int(r["must_staple"]),
            r["score"], r["grade"],
            json.dumps(r["errors"]),
            json.dumps(r["warnings"]),
            json.dumps(r["info"]),
        ))
        conn.commit()

def _row_to_dict(row) -> dict:
    d = dict(row)
    for key in ("sans","crl_urls","key_usage","ext_key_usage",
                "errors","warnings","info"):
        if isinstance(d.get(key), str):
            try:
                d[key] = json.loads(d[key])
            except Exception:
                d[key] = []
    return d

def now():
    return datetime.datetime.now().isoformat(timespec="seconds")


# ─────────────────────────────────────────────────────────────────────────────
# HTML / CSS
# ─────────────────────────────────────────────────────────────────────────────

CSS = """
:root{
  --bg:#0d1117;--card:#161b22;--b:#21262d;--acc:#58a6ff;
  --g:#3fb950;--r:#f85149;--w:#e3a817;--t:#c9d1d9;--m:#8b949e;
  --f:system-ui,-apple-system,'Segoe UI',sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0}
html{font-size:14px;scroll-behavior:smooth}
body{background:var(--bg);color:var(--t);font-family:var(--f);min-height:100vh}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
nav{
  background:var(--card);border-bottom:1px solid var(--b);
  display:flex;align-items:center;flex-wrap:wrap;
  padding:0 1.5rem;min-height:50px;position:sticky;top:0;z-index:100;
}
.brand{font-weight:700;font-size:.95rem;color:var(--acc);
       margin-right:1.5rem;padding:.6rem 0;white-space:nowrap}
.nl{color:var(--m);font-size:.78rem;padding:0 .7rem;line-height:50px;
    border-bottom:2px solid transparent;text-transform:uppercase;
    letter-spacing:.05em;white-space:nowrap}
.nl:hover,.nl.on{color:var(--t);border-bottom-color:var(--acc);text-decoration:none}
main{max-width:1080px;margin:0 auto;padding:1.8rem 1.2rem}
h1{font-size:1.3rem;font-weight:700;margin-bottom:.25rem}
.sub{color:var(--m);font-size:.82rem;margin-bottom:1.2rem}
.card{background:var(--card);border:1px solid var(--b);border-radius:8px;padding:1.2rem}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:1rem}
.g3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:.8rem}
.g4{display:grid;grid-template-columns:repeat(4,1fr);gap:.8rem}
label{font-size:.73rem;color:var(--m);display:block;margin-bottom:4px;
      text-transform:uppercase;letter-spacing:.07em}
input[type=text],input[type=number],input[type=url],
select,textarea{
  background:#1c2128;border:1px solid var(--b);color:var(--t);
  font-family:var(--f);font-size:.85rem;
  padding:8px 10px;border-radius:5px;width:100%;
}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--acc)}
textarea{resize:vertical;min-height:80px}
.fg{margin-bottom:.9rem}
.btn{display:inline-flex;align-items:center;gap:6px;padding:7px 16px;
     border-radius:5px;font-family:var(--f);font-size:.82rem;font-weight:600;
     cursor:pointer;border:none;transition:opacity .15s;
     text-decoration:none;white-space:nowrap}
.btn:hover{opacity:.82;text-decoration:none}
.bp{background:var(--acc);color:#0d1117}
.bg_{background:rgba(63,185,80,.15);color:var(--g);border:1px solid rgba(63,185,80,.3)}
.bw{background:rgba(227,168,23,.15);color:var(--w);border:1px solid rgba(227,168,23,.3)}
.bd{background:rgba(248,81,73,.12);color:var(--r);border:1px solid rgba(248,81,73,.3)}
.bh{background:transparent;color:var(--m);border:1px solid var(--b)}
.bs{padding:4px 11px;font-size:.75rem}
.pill{display:inline-flex;align-items:center;padding:2px 9px;
      border-radius:10px;font-size:.7rem;font-weight:600;white-space:nowrap}
.pg{background:rgba(63,185,80,.12);color:var(--g)}
.pa{background:rgba(88,166,255,.12);color:var(--acc)}
.pw{background:rgba(227,168,23,.12);color:var(--w)}
.pr{background:rgba(248,81,73,.12);color:var(--r)}
.pm{background:rgba(107,114,128,.15);color:var(--m)}
.kpi{background:var(--card);border:1px solid var(--b);border-radius:8px;
     padding:1rem;text-align:center}
.kpi-n{font-size:1.8rem;font-weight:700;line-height:1}
.kpi-l{font-size:.7rem;color:var(--m);text-transform:uppercase;
       letter-spacing:.07em;margin-top:.25rem}
.alert-box{padding:.65rem .9rem;border-radius:5px;margin-bottom:.7rem;font-size:.82rem}
.aok{background:rgba(63,185,80,.1);border:1px solid rgba(63,185,80,.25);color:var(--g)}
.aerr{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.25);color:var(--r)}
table{width:100%;border-collapse:collapse;font-size:.8rem}
th{padding:7px 10px;text-align:left;font-size:.68rem;color:var(--m);
   text-transform:uppercase;letter-spacing:.06em;border-bottom:1px solid var(--b)}
td{padding:7px 10px;border-bottom:1px solid var(--b);vertical-align:middle}
tr:last-child td{border-bottom:none}
tr:hover td{background:rgba(255,255,255,.025)}
.mono{font-family:monospace;font-size:.78rem;word-break:break-all}
.fl{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
.fle{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem}
.empty{text-align:center;padding:2.5rem;color:var(--m)}
.grade{display:inline-flex;align-items:center;justify-content:center;
       width:52px;height:52px;border-radius:50%;font-size:1.3rem;
       font-weight:800;border:3px solid}
.progress{height:8px;background:var(--b);border-radius:4px;overflow:hidden;margin-top:4px}
.progress-fill{height:100%;border-radius:4px;transition:width .4s}
.check-item{display:flex;align-items:flex-start;gap:8px;
            padding:6px 0;border-bottom:1px solid var(--b);font-size:.82rem}
.check-item:last-child{border-bottom:none}
.check-icon{flex-shrink:0;margin-top:1px}
footer{text-align:center;padding:1.6rem;font-size:.7rem;color:var(--m);
       border-top:1px solid var(--b);margin-top:2rem}
footer a{color:var(--acc)}
@media(max-width:640px){.g2,.g3,.g4{grid-template-columns:1fr}main{padding:1rem}}
"""

NAV_T = """
<nav>
  <span class="brand">🔒 SSL Checker</span>
  <a href="/"          class="nl {{ 'on' if pg=='home'    }}">Check</a>
  <a href="/history"   class="nl {{ 'on' if pg=='hist'    }}">History</a>
  <a href="/bulk"      class="nl {{ 'on' if pg=='bulk'    }}">Bulk Scan</a>
  <a href="/watchlist" class="nl {{ 'on' if pg=='watch'   }}">Watchlist</a>
  <a href="/compare"   class="nl {{ 'on' if pg=='compare' }}">Compare</a>
</nav>"""

BASE_T = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} — SSL Checker</title>
<style>{{ css }}</style>
</head>
<body>""" + NAV_T + """
<main>
{% with msgs=get_flashed_messages(with_categories=true) %}
{% for cat,msg in msgs %}
<div class="alert-box {{ 'aok' if cat=='ok' else 'aerr' }}">{{ msg }}</div>
{% endfor %}{% endwith %}
{{ content }}
</main>
<footer>
  SSL Checker v{{ ver }} &nbsp;·&nbsp;
  <a href="{{ github }}" target="_blank">github.com/mrshrivasta</a> &nbsp;·&nbsp;
  <a href="{{ linkedin }}" target="_blank">{{ author }}</a><br>
  All data fetched live — no API keys — no fake data
</footer>
</body></html>"""

# ── grade helpers ─────────────────────────────────────────────────────────────

def grade_color(g):
    return {
        "A+": "var(--g)", "A": "var(--g)", "B": "#58a6ff",
        "C": "var(--w)",  "D": "#e3a817",  "F": "var(--r)",
    }.get(g, "var(--m)")

def grade_pill(g):
    m = {"A+":"pg","A":"pg","B":"pa","C":"pw","D":"bw","F":"pr"}
    return m.get(g, "pm")

def days_color(d):
    if d < 0:   return "var(--r)"
    if d < 7:   return "var(--r)"
    if d < 30:  return "var(--w)"
    return "var(--g)"

def proto_pill(p):
    if p in ("SSLv2","SSLv3","TLSv1","TLSv1.1"): return "pr"
    if p == "TLSv1.2": return "pw"
    if p == "TLSv1.3": return "pg"
    return "pa"


# ── page templates ────────────────────────────────────────────────────────────

HOME_T = """
<h1>SSL / TLS Certificate Checker</h1>
<p class="sub">Live certificate analysis — real data fetched directly from the server. No API keys.</p>

<div class="g2" style="margin-bottom:1rem">
  <div class="card">
    <form method="post" action="/check">
      <div class="fg">
        <label>Hostname or IP</label>
        <input type="text" name="hostname" autofocus required
               value="{{ last_host or '' }}"
               placeholder="e.g. google.com, python.org, 192.168.1.1">
      </div>
      <div class="fg">
        <label>Port</label>
        <input type="number" name="port" value="{{ last_port or 443 }}"
               min="1" max="65535" style="width:120px">
      </div>
      <button class="btn bp" type="submit">🔍 Check Certificate</button>
    </form>
  </div>

  <div class="card">
    <strong style="font-size:.85rem;display:block;margin-bottom:.6rem">Quick checks</strong>
    <div class="fl" style="gap:.4rem;flex-wrap:wrap">
      {% for host in ['google.com','github.com','python.org','cloudflare.com','mozilla.org'] %}
      <form method="post" action="/check" style="margin:0">
        <input type="hidden" name="hostname" value="{{ host }}">
        <input type="hidden" name="port" value="443">
        <button class="btn bh bs" type="submit">{{ host }}</button>
      </form>
      {% endfor %}
    </div>
    <div style="margin-top:.8rem;font-size:.78rem;color:var(--m)">
      Common ports: 443 (HTTPS) · 8443 (alt HTTPS) · 465 (SMTPS) ·
      993 (IMAPS) · 995 (POP3S) · 636 (LDAPS)
    </div>
  </div>
</div>

{% if result %}
{% set r = result %}
{% set gc = grade_color(r.grade) %}

<div class="card" style="margin-bottom:1rem;border-color:{{ gc }}">
  <div class="fle" style="margin-bottom:1rem">
    <div>
      <h2 style="font-size:1.1rem;font-weight:700">
        {{ r.hostname }}:{{ r.port }}
      </h2>
      <div style="font-size:.8rem;color:var(--m);margin-top:2px">
        Scanned {{ r.ts }}
      </div>
    </div>
    <div style="display:flex;align-items:center;gap:1rem">
      <div>
        <div style="font-size:.65rem;color:var(--m);text-transform:uppercase;
                    letter-spacing:.08em;margin-bottom:3px">Score</div>
        <div style="font-size:1.6rem;font-weight:800;color:{{ gc }}">
          {{ r.score }}/100
        </div>
      </div>
      <div class="grade" style="color:{{ gc }};border-color:{{ gc }}">
        {{ r.grade }}
      </div>
      {% if r.valid %}
      <span class="pill pg" style="font-size:.82rem">✓ Valid</span>
      {% else %}
      <span class="pill pr" style="font-size:.82rem">✗ Invalid</span>
      {% endif %}
    </div>
  </div>

  <div class="progress" style="margin-bottom:1rem">
    <div class="progress-fill"
         style="width:{{ r.score }}%;background:{{ gc }}"></div>
  </div>

  <div class="g3" style="margin-bottom:1rem">
    <div>
      <div style="font-size:.68rem;color:var(--m);text-transform:uppercase;
                  letter-spacing:.08em;margin-bottom:3px">TLS Version</div>
      <span class="pill {{ proto_pill(r.tls_version) }}">
        {{ r.tls_version or 'N/A' }}
      </span>
    </div>
    <div>
      <div style="font-size:.68rem;color:var(--m);text-transform:uppercase;
                  letter-spacing:.08em;margin-bottom:3px">Expires</div>
      <strong style="color:{{ days_color(r.days_left) }}">
        {% if r.days_left < 0 %}EXPIRED {{ r.days_left|abs }} days ago
        {% else %}{{ r.days_left }} days{% endif %}
      </strong>
    </div>
    <div>
      <div style="font-size:.68rem;color:var(--m);text-transform:uppercase;
                  letter-spacing:.08em;margin-bottom:3px">Key</div>
      <strong>{{ r.key_type }} {{ r.key_bits }}{% if r.ec_curve %} ({{ r.ec_curve }}){% endif %}</strong>
    </div>
  </div>

  <!-- Checks -->
  {% if r.errors %}
  {% for e in r.errors %}
  <div class="check-item">
    <span class="check-icon" style="color:var(--r)">✗</span>
    <span style="color:var(--r)">{{ e }}</span>
  </div>
  {% endfor %}
  {% endif %}
  {% for w in r.warnings %}
  <div class="check-item">
    <span class="check-icon" style="color:var(--w)">⚠</span>
    <span style="color:var(--w)">{{ w }}</span>
  </div>
  {% endfor %}
  {% for i in r.info %}
  <div class="check-item">
    <span class="check-icon" style="color:var(--g)">✓</span>
    <span style="color:var(--m)">{{ i }}</span>
  </div>
  {% endfor %}
  {% if not r.errors and not r.warnings %}
  <div class="check-item">
    <span class="check-icon" style="color:var(--g)">✓</span>
    <span style="color:var(--g)">No issues found</span>
  </div>
  {% endif %}
</div>

<div class="g2" style="margin-bottom:1rem">
  <!-- Subject / Issuer -->
  <div class="card">
    <strong style="display:block;margin-bottom:.7rem;font-size:.88rem">
      Certificate Details
    </strong>
    <table>
      <tr><td style="color:var(--m);width:130px">Subject CN</td>
          <td>{{ r.subject_cn or '—' }}</td></tr>
      <tr><td style="color:var(--m)">Organization</td>
          <td>{{ r.subject_o or '—' }}</td></tr>
      <tr><td style="color:var(--m)">Country</td>
          <td>{{ r.subject_c or '—' }}</td></tr>
      <tr><td style="color:var(--m)">Issuer CN</td>
          <td>{{ r.issuer_cn or '—' }}</td></tr>
      <tr><td style="color:var(--m)">Issuer Org</td>
          <td>{{ r.issuer_o or '—' }}</td></tr>
      <tr><td style="color:var(--m)">Valid From</td>
          <td class="mono">{{ r.not_before[:10] if r.not_before else '—' }}</td></tr>
      <tr><td style="color:var(--m)">Valid Until</td>
          <td class="mono" style="color:{{ days_color(r.days_left) }}">
            {{ r.not_after[:10] if r.not_after else '—' }}</td></tr>
      <tr><td style="color:var(--m)">Serial</td>
          <td class="mono" style="font-size:.72rem">{{ r.serial[:40] if r.serial else '—' }}</td></tr>
      <tr><td style="color:var(--m)">Sig Hash</td>
          <td><span class="pill {{ 'pr' if r.sig_hash in ('md5','sha1') else 'pg' }}">
            {{ r.sig_hash }}</span></td></tr>
    </table>
  </div>

  <!-- Technical -->
  <div class="card">
    <strong style="display:block;margin-bottom:.7rem;font-size:.88rem">
      Technical Details
    </strong>
    <table>
      <tr><td style="color:var(--m);width:130px">Cipher Suite</td>
          <td class="mono" style="font-size:.72rem">{{ r.cipher_suite or '—' }}</td></tr>
      <tr><td style="color:var(--m)">Cipher Bits</td>
          <td>{{ r.cipher_bits }} bits</td></tr>
      <tr><td style="color:var(--m)">Key Usage</td>
          <td style="font-size:.78rem">{{ r.key_usage|join(', ') or '—' }}</td></tr>
      <tr><td style="color:var(--m)">Ext. Key Usage</td>
          <td style="font-size:.78rem">{{ r.ext_key_usage|join(', ') or '—' }}</td></tr>
      <tr><td style="color:var(--m)">CT Logs</td>
          <td><span class="pill {{ 'pg' if r.ct_logs else 'pm' }}">
            {{ 'Yes' if r.ct_logs else 'No' }}</span></td></tr>
      <tr><td style="color:var(--m)">Must Staple</td>
          <td><span class="pill {{ 'pg' if r.must_staple else 'pm' }}">
            {{ 'Yes' if r.must_staple else 'No' }}</span></td></tr>
      <tr><td style="color:var(--m)">Is CA</td>
          <td><span class="pill {{ 'pw' if r.is_ca else 'pm' }}">
            {{ 'Yes' if r.is_ca else 'No' }}</span></td></tr>
      {% if r.ocsp_url %}
      <tr><td style="color:var(--m)">OCSP</td>
          <td class="mono" style="font-size:.72rem">{{ r.ocsp_url[:60] }}</td></tr>
      {% endif %}
    </table>
  </div>
</div>

<!-- SANs + Fingerprints -->
<div class="g2" style="margin-bottom:1rem">
  <div class="card">
    <strong style="display:block;margin-bottom:.7rem;font-size:.88rem">
      Subject Alternative Names ({{ r.sans|length }})
    </strong>
    {% if r.sans %}
    <div style="display:flex;flex-wrap:wrap;gap:5px">
      {% for san in r.sans %}
      <span class="pill {{ 'pw' if san.startswith('*.') else 'pa' }}">
        {{ san }}
      </span>
      {% endfor %}
    </div>
    {% else %}
    <p style="color:var(--m);font-size:.82rem">No SANs found</p>
    {% endif %}
  </div>

  <div class="card">
    <strong style="display:block;margin-bottom:.7rem;font-size:.88rem">
      Fingerprints
    </strong>
    <div style="margin-bottom:.5rem">
      <div style="font-size:.68rem;color:var(--m);margin-bottom:2px">SHA-256</div>
      <div class="mono" style="font-size:.7rem;color:var(--acc)">{{ r.fp_sha256 }}</div>
    </div>
    <div style="margin-bottom:.5rem">
      <div style="font-size:.68rem;color:var(--m);margin-bottom:2px">SHA-1</div>
      <div class="mono" style="font-size:.7rem;color:var(--m)">{{ r.fp_sha1 }}</div>
    </div>
    <div>
      <div style="font-size:.68rem;color:var(--m);margin-bottom:2px">MD5</div>
      <div class="mono" style="font-size:.7rem;color:var(--m)">{{ r.fp_md5 }}</div>
    </div>
  </div>
</div>

<!-- Export row -->
<div class="fl">
  <a href="/export/json?id={{ scan_id }}" class="btn bh bs">⬇ JSON</a>
  <a href="/export/csv?id={{ scan_id }}"  class="btn bh bs">⬇ CSV</a>
  <a href="/export/txt?id={{ scan_id }}"  class="btn bh bs">⬇ TXT</a>
  <form method="post" action="/watchlist/add" style="margin:0">
    <input type="hidden" name="hostname" value="{{ r.hostname }}">
    <input type="hidden" name="port"     value="{{ r.port }}">
    <button class="btn bg_ bs">+ Watchlist</button>
  </form>
</div>
{% endif %}"""

HISTORY_T = """
<div class="fle" style="margin-bottom:.8rem">
  <div>
    <h1>Scan History</h1>
    <p class="sub">All previously checked certificates stored locally in SQLite.</p>
  </div>
  <div class="fl">
    <a href="/history/export/csv"  class="btn bh bs">⬇ CSV</a>
    <a href="/history/export/json" class="btn bh bs">⬇ JSON</a>
    <form method="post" action="/history/clear"
          onsubmit="return confirm('Clear all history?')">
      <button class="btn bd bs">🗑 Clear</button>
    </form>
  </div>
</div>

<div class="g4" style="margin-bottom:1rem">
  <div class="kpi"><div class="kpi-n" style="color:var(--acc)">{{ total }}</div>
    <div class="kpi-l">Total Scans</div></div>
  <div class="kpi"><div class="kpi-n" style="color:var(--g)">{{ valid }}</div>
    <div class="kpi-l">Valid Certs</div></div>
  <div class="kpi"><div class="kpi-n" style="color:var(--r)">{{ invalid }}</div>
    <div class="kpi-l">Invalid Certs</div></div>
  <div class="kpi"><div class="kpi-n" style="color:var(--w)">{{ expiring }}</div>
    <div class="kpi-l">Expiring &lt;30d</div></div>
</div>

{% if rows %}
<div class="card" style="padding:0;overflow-x:auto">
<table>
  <tr>
    <th>#</th><th>Hostname</th><th>Port</th><th>Grade</th>
    <th>TLS</th><th>Days Left</th><th>Key</th>
    <th>Issuer</th><th>Errors</th><th>Scanned</th><th></th>
  </tr>
  {% for r in rows %}
  <tr>
    <td class="mono" style="color:var(--m)">{{ r.id }}</td>
    <td><strong>{{ r.hostname }}</strong></td>
    <td class="mono" style="color:var(--m)">{{ r.port }}</td>
    <td>
      <span class="pill {{ grade_pill(r.grade) }}">{{ r.grade }}</span>
    </td>
    <td>
      <span class="pill {{ proto_pill(r.tls_version) }}">
        {{ r.tls_version or '?' }}
      </span>
    </td>
    <td style="color:{{ days_color(r.days_left) }};font-weight:600">
      {% if r.days_left < 0 %}EXPIRED
      {% else %}{{ r.days_left }}d{% endif %}
    </td>
    <td style="color:var(--m)">{{ r.key_type }} {{ r.key_bits }}</td>
    <td style="color:var(--m);font-size:.75rem">
      {{ r.issuer_cn[:30] if r.issuer_cn else '—' }}
    </td>
    <td>
      {% if r.errors and r.errors != '[]' %}
      <span class="pill pr">{{ r.errors|fromjson|length }} error(s)</span>
      {% else %}
      <span class="pill pg">clean</span>
      {% endif %}
    </td>
    <td style="color:var(--m);font-size:.75rem;white-space:nowrap">
      {{ r.ts[:16] if r.ts else '—' }}
    </td>
    <td>
      <a href="/detail/{{ r.id }}" class="btn bh bs">View</a>
    </td>
  </tr>
  {% endfor %}
</table>
</div>
<p style="font-size:.72rem;color:var(--m);margin-top:.4rem">
  {{ rows|length }} scan(s) shown
</p>
{% else %}
<div class="card"><p class="empty">No scans yet. Check a certificate to get started.</p></div>
{% endif %}"""

BULK_T = """
<h1>Bulk Scan</h1>
<p class="sub">Scan multiple hosts at once — runs in parallel threads.</p>

<div class="g2">
  <div class="card">
    <form method="post" action="/bulk/run">
      <div class="fg">
        <label>Hostnames (one per line)</label>
        <textarea name="hosts" rows="10"
          placeholder="google.com&#10;github.com&#10;python.org&#10;cloudflare.com"></textarea>
      </div>
      <div class="fg">
        <label>Port (applied to all)</label>
        <input type="number" name="port" value="443"
               min="1" max="65535" style="width:120px">
      </div>
      <button class="btn bp" type="submit">▶ Start Bulk Scan</button>
    </form>
  </div>

  <div>
    {% if bulk_results %}
    <div class="card" style="padding:0;overflow:hidden">
    <table>
      <tr>
        <th>Hostname</th><th>Grade</th><th>TLS</th>
        <th>Days</th><th>Status</th>
      </tr>
      {% for r in bulk_results %}
      <tr>
        <td><strong>{{ r.hostname }}</strong></td>
        <td><span class="pill {{ grade_pill(r.grade) }}">{{ r.grade }}</span></td>
        <td><span class="pill {{ proto_pill(r.tls_version) }}">
          {{ r.tls_version or '?' }}</span></td>
        <td style="color:{{ days_color(r.days_left) }};font-weight:600">
          {% if not r.reachable %}—
          {% elif r.days_left < 0 %}EXP
          {% else %}{{ r.days_left }}d{% endif %}
        </td>
        <td>
          {% if not r.reachable %}
          <span class="pill pr">unreachable</span>
          {% elif r.valid %}
          <span class="pill pg">valid</span>
          {% else %}
          <span class="pill pr">{{ r.errors|length }} error(s)</span>
          {% endif %}
        </td>
      </tr>
      {% endfor %}
    </table>
    </div>
    <div class="fl" style="margin-top:.6rem">
      <a href="/bulk/export/csv"  class="btn bh bs">⬇ CSV</a>
      <a href="/bulk/export/json" class="btn bh bs">⬇ JSON</a>
    </div>
    {% else %}
    <div class="card">
      <p style="color:var(--m);font-size:.82rem;line-height:1.8">
        Enter hostnames on the left and click <strong>Start Bulk Scan</strong>.
        Each host is scanned in a separate thread for speed.
        Results are saved to history automatically.
      </p>
    </div>
    {% endif %}
  </div>
</div>"""

WATCH_T = """
<div class="fle" style="margin-bottom:.8rem">
  <div>
    <h1>Watchlist</h1>
    <p class="sub">Monitor specific hosts — re-scan any time to check expiry.</p>
  </div>
</div>

<div class="card" style="margin-bottom:1rem">
  <strong style="font-size:.88rem;display:block;margin-bottom:.7rem">
    Add Host to Watchlist
  </strong>
  <form method="post" action="/watchlist/add"
        style="display:flex;gap:.6rem;flex-wrap:wrap">
    <div style="flex:2;min-width:150px">
      <label>Hostname</label>
      <input type="text" name="hostname" placeholder="example.com" required>
    </div>
    <div style="width:90px">
      <label>Port</label>
      <input type="number" name="port" value="443" min="1" max="65535">
    </div>
    <div style="width:100px">
      <label>Warn at (days)</label>
      <input type="number" name="warn_days" value="30" min="1" max="365">
    </div>
    <div style="flex:2;min-width:150px">
      <label>Note</label>
      <input type="text" name="note" placeholder="optional note">
    </div>
    <div style="display:flex;align-items:flex-end">
      <button class="btn bp" type="submit">+ Add</button>
    </div>
  </form>
</div>

{% if watchlist %}
<div class="card" style="padding:0;overflow:hidden">
<table>
  <tr>
    <th>Hostname</th><th>Port</th><th>Warn Days</th>
    <th>Note</th><th>Added</th><th></th>
  </tr>
  {% for w in watchlist %}
  <tr>
    <td><strong>{{ w.hostname }}</strong></td>
    <td class="mono" style="color:var(--m)">{{ w.port }}</td>
    <td style="color:var(--w)">{{ w.warn_days }}d</td>
    <td style="color:var(--m)">{{ w.note or '—' }}</td>
    <td style="color:var(--m);font-size:.75rem">
      {{ w.added_ts[:10] if w.added_ts else '—' }}
    </td>
    <td>
      <div class="fl">
        <form method="post" action="/check" style="margin:0">
          <input type="hidden" name="hostname" value="{{ w.hostname }}">
          <input type="hidden" name="port"     value="{{ w.port }}">
          <button class="btn bp bs">🔍 Scan</button>
        </form>
        <form method="post" action="/watchlist/remove" style="margin:0">
          <input type="hidden" name="id" value="{{ w.id }}">
          <button class="btn bd bs">Remove</button>
        </form>
      </div>
    </td>
  </tr>
  {% endfor %}
</table>
</div>
{% else %}
<div class="card">
  <p class="empty">No hosts in watchlist. Add one above.</p>
</div>
{% endif %}"""

COMPARE_T = """
<h1>Compare Certificates</h1>
<p class="sub">Side-by-side comparison of two scanned certificates from history.</p>

<div class="card" style="margin-bottom:1rem">
  <form method="get" action="/compare" class="fl">
    <div style="flex:1;min-width:120px">
      <label>Scan ID #1</label>
      <input type="number" name="id1" value="{{ id1 or '' }}" min="1"
             placeholder="e.g. 1">
    </div>
    <div style="flex:1;min-width:120px">
      <label>Scan ID #2</label>
      <input type="number" name="id2" value="{{ id2 or '' }}" min="1"
             placeholder="e.g. 2">
    </div>
    <div style="display:flex;align-items:flex-end">
      <button class="btn bp">Compare</button>
    </div>
  </form>
</div>

{% if r1 and r2 %}
<div class="g2">
  {% for r in [r1, r2] %}
  <div class="card">
    <div class="fle" style="margin-bottom:.8rem">
      <strong>{{ r.hostname }}:{{ r.port }}</strong>
      <span class="pill {{ grade_pill(r.grade) }}">{{ r.grade }}</span>
    </div>
    <table>
      <tr><td style="color:var(--m)">TLS Version</td>
          <td><span class="pill {{ proto_pill(r.tls_version) }}">
            {{ r.tls_version }}</span></td></tr>
      <tr><td style="color:var(--m)">Days Left</td>
          <td style="color:{{ days_color(r.days_left) }};font-weight:600">
            {{ r.days_left }}d</td></tr>
      <tr><td style="color:var(--m)">Key</td>
          <td>{{ r.key_type }} {{ r.key_bits }}b</td></tr>
      <tr><td style="color:var(--m)">Sig Hash</td>
          <td><span class="pill {{ 'pr' if r.sig_hash in ('md5','sha1') else 'pg' }}">
            {{ r.sig_hash }}</span></td></tr>
      <tr><td style="color:var(--m)">Issuer</td>
          <td style="font-size:.78rem">{{ r.issuer_cn[:30] }}</td></tr>
      <tr><td style="color:var(--m)">Subject</td>
          <td style="font-size:.78rem">{{ r.subject_cn[:30] }}</td></tr>
      <tr><td style="color:var(--m)">Score</td>
          <td><strong>{{ r.score }}/100</strong></td></tr>
      <tr><td style="color:var(--m)">Cipher</td>
          <td class="mono" style="font-size:.7rem">{{ r.cipher_suite[:30] }}</td></tr>
      <tr><td style="color:var(--m)">SANs</td>
          <td>{{ r.sans|length }} name(s)</td></tr>
      <tr><td style="color:var(--m)">CT Logs</td>
          <td><span class="pill {{ 'pg' if r.ct_logs else 'pm' }}">
            {{ 'Yes' if r.ct_logs else 'No' }}</span></td></tr>
      <tr><td style="color:var(--m)">Errors</td>
          <td>
            {% if r.errors %}
            <span class="pill pr">{{ r.errors|length }}</span>
            {% else %}
            <span class="pill pg">none</span>
            {% endif %}
          </td></tr>
    </table>
  </div>
  {% endfor %}
</div>
{% elif id1 or id2 %}
<div class="alert-box aerr">One or both scan IDs not found in history.</div>
{% endif %}"""


# ─────────────────────────────────────────────────────────────────────────────
# FLASK APP
# ─────────────────────────────────────────────────────────────────────────────

def create_app(db_path=DB_FILE):
    app = Flask(__name__)
    app.secret_key = secrets.token_hex(24)
    conn = get_db(db_path)

    # Jinja filters
    app.jinja_env.globals["grade_color"]  = grade_color
    app.jinja_env.globals["grade_pill"]   = grade_pill
    app.jinja_env.globals["days_color"]   = days_color
    app.jinja_env.globals["proto_pill"]   = proto_pill
    app.jinja_env.filters["fromjson"]     = lambda s: (
        json.loads(s) if isinstance(s, str) else (s or []))

    # Bulk results cache (in-memory, per process)
    _bulk_cache = {}

    def render(template, pg, title, **kw):
        kw.update(css=CSS, ver=VERSION, github=GITHUB,
                  linkedin=LINKEDIN, author=AUTHOR, pg=pg, title=title)
        return render_template_string(
            BASE_T.replace("{{ content }}", template), **kw)

    # ── home / check ──────────────────────────────────────────────────────────
    @app.route("/")
    def home():
        return render(HOME_T, "home", "SSL Checker")

    @app.route("/check", methods=["POST"])
    def check():
        hostname = request.form.get("hostname", "").strip().lower()
        port     = int(request.form.get("port", 443))

        if not hostname:
            flash("Hostname is required.", "err")
            return redirect(url_for("home"))

        # strip protocol prefix
        for prefix in ("https://", "http://", "//"):
            if hostname.startswith(prefix):
                hostname = hostname[len(prefix):]
        hostname = hostname.rstrip("/").split("/")[0]

        result = analyse_cert(hostname, port)
        db_save(conn, result)

        # get the ID of the row we just inserted
        scan_id = conn.execute(
            "SELECT id FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()["id"]

        return render(HOME_T, "home", f"Result: {hostname}",
                      result=result, scan_id=scan_id,
                      last_host=hostname, last_port=port)

    # ── detail view ───────────────────────────────────────────────────────────
    @app.route("/detail/<int:scan_id>")
    def detail(scan_id):
        row = conn.execute(
            "SELECT * FROM scans WHERE id=?", (scan_id,)
        ).fetchone()
        if not row:
            flash("Scan not found.", "err")
            return redirect(url_for("history"))
        r = _row_to_dict(row)
        return render(HOME_T, "home", f"Detail: {r['hostname']}",
                      result=r, scan_id=scan_id,
                      last_host=r["hostname"], last_port=r["port"])

    # ── history ───────────────────────────────────────────────────────────────
    @app.route("/history")
    def history():
        rows    = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 500"
        ).fetchall()
        total   = len(rows)
        valid   = sum(1 for r in rows if r["valid"])
        invalid = total - valid
        expiring = sum(1 for r in rows if 0 <= r["days_left"] < 30)
        return render(HISTORY_T, "hist", "History",
                      rows=rows, total=total, valid=valid,
                      invalid=invalid, expiring=expiring)

    @app.route("/history/clear", methods=["POST"])
    def history_clear():
        conn.execute("DELETE FROM scans")
        conn.commit()
        flash("History cleared.", "ok")
        return redirect(url_for("history"))

    @app.route("/history/export/csv")
    def history_csv():
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()
        out = io.StringIO()
        w   = csv.writer(out)
        w.writerow(["id","ts","hostname","port","grade","score","valid",
                    "tls_version","cipher_suite","cipher_bits",
                    "subject_cn","issuer_cn","not_after","days_left",
                    "key_type","key_bits","sig_hash","errors","warnings"])
        for r in rows:
            w.writerow([r["id"],r["ts"],r["hostname"],r["port"],
                        r["grade"],r["score"],r["valid"],
                        r["tls_version"],r["cipher_suite"],r["cipher_bits"],
                        r["subject_cn"],r["issuer_cn"],r["not_after"],
                        r["days_left"],r["key_type"],r["key_bits"],
                        r["sig_hash"],r["errors"],r["warnings"]])
        resp = make_response(out.getvalue())
        resp.headers["Content-Type"]        = "text/csv"
        resp.headers["Content-Disposition"] = "attachment; filename=ssl_history.csv"
        return resp

    @app.route("/history/export/json")
    def history_json():
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()
        data = [_row_to_dict(r) for r in rows]
        resp = make_response(json.dumps(data, indent=2))
        resp.headers["Content-Type"]        = "application/json"
        resp.headers["Content-Disposition"] = "attachment; filename=ssl_history.json"
        return resp

    # ── per-scan export ───────────────────────────────────────────────────────
    @app.route("/export/json")
    def export_json():
        sid = request.args.get("id", type=int)
        row = conn.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
        if not row:
            return "Not found", 404
        resp = make_response(json.dumps(_row_to_dict(row), indent=2))
        resp.headers["Content-Type"]        = "application/json"
        resp.headers["Content-Disposition"] = f"attachment; filename=cert_{row['hostname']}.json"
        return resp

    @app.route("/export/csv")
    def export_csv():
        sid = request.args.get("id", type=int)
        row = conn.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
        if not row:
            return "Not found", 404
        d   = _row_to_dict(row)
        out = io.StringIO()
        w   = csv.writer(out)
        for k, v in d.items():
            w.writerow([k, json.dumps(v) if isinstance(v, list) else v])
        resp = make_response(out.getvalue())
        resp.headers["Content-Type"]        = "text/csv"
        resp.headers["Content-Disposition"] = f"attachment; filename=cert_{row['hostname']}.csv"
        return resp

    @app.route("/export/txt")
    def export_txt():
        sid = request.args.get("id", type=int)
        row = conn.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
        if not row:
            return "Not found", 404
        d   = _row_to_dict(row)
        lines = [
            "=" * 60,
            f"SSL/TLS CERTIFICATE REPORT",
            f"Generated : {now()}",
            f"Host      : {d['hostname']}:{d['port']}",
            f"Grade     : {d['grade']}  Score: {d['score']}/100",
            "=" * 60,
            f"Subject   : {d['subject_cn']} / {d['subject_o']}",
            f"Issuer    : {d['issuer_cn']} / {d['issuer_o']}",
            f"Valid From: {d['not_before']}",
            f"Valid Until:{d['not_after']} ({d['days_left']} days left)",
            f"Serial    : {d['serial']}",
            f"Key       : {d['key_type']} {d['key_bits']} bits",
            f"Sig Hash  : {d['sig_hash']}",
            f"TLS       : {d['tls_version']}",
            f"Cipher    : {d['cipher_suite']} ({d['cipher_bits']} bits)",
            "",
            f"SHA-256   : {d['fp_sha256']}",
            f"SHA-1     : {d['fp_sha1']}",
            "",
            f"SANs      : {', '.join(d['sans'])}",
            "",
        ]
        if d["errors"]:
            lines += ["ERRORS:"] + [f"  ✗ {e}" for e in d["errors"]] + [""]
        if d["warnings"]:
            lines += ["WARNINGS:"] + [f"  ⚠ {w}" for w in d["warnings"]] + [""]
        if d["info"]:
            lines += ["INFO:"] + [f"  ✓ {i}" for i in d["info"]] + [""]
        lines += ["=" * 60, f"Generated by SSL Checker — {GITHUB}"]
        resp = make_response("\n".join(lines))
        resp.headers["Content-Type"]        = "text/plain"
        resp.headers["Content-Disposition"] = f"attachment; filename=cert_{d['hostname']}.txt"
        return resp

    # ── bulk scan ─────────────────────────────────────────────────────────────
    @app.route("/bulk")
    def bulk():
        return render(BULK_T, "bulk", "Bulk Scan")

    @app.route("/bulk/run", methods=["POST"])
    def bulk_run():
        raw   = request.form.get("hosts", "")
        port  = int(request.form.get("port", 443))
        hosts = [h.strip().lower() for h in raw.splitlines()
                 if h.strip() and not h.strip().startswith("#")][:50]

        if not hosts:
            flash("No hostnames provided.", "err")
            return redirect(url_for("bulk"))

        results = [None] * len(hosts)
        lock    = threading.Lock()

        def worker(idx, host):
            r = analyse_cert(host, port)
            db_save(conn, r)
            with lock:
                results[idx] = r

        threads = [
            threading.Thread(target=worker, args=(i, h), daemon=True)
            for i, h in enumerate(hosts)
        ]
        for t in threads: t.start()
        for t in threads: t.join(timeout=30)

        final = [r for r in results if r is not None]
        _bulk_cache["last"] = final
        return render(BULK_T, "bulk", "Bulk Scan Results",
                      bulk_results=final)

    @app.route("/bulk/export/csv")
    def bulk_csv():
        results = _bulk_cache.get("last", [])
        out = io.StringIO()
        w   = csv.writer(out)
        w.writerow(["hostname","port","grade","score","tls_version",
                    "days_left","key_type","key_bits","issuer_cn",
                    "valid","errors"])
        for r in results:
            w.writerow([r["hostname"], r["port"], r["grade"], r["score"],
                        r["tls_version"], r["days_left"],
                        r["key_type"], r["key_bits"], r["issuer_cn"],
                        r["valid"], "; ".join(r["errors"])])
        resp = make_response(out.getvalue())
        resp.headers["Content-Type"]        = "text/csv"
        resp.headers["Content-Disposition"] = "attachment; filename=bulk_scan.csv"
        return resp

    @app.route("/bulk/export/json")
    def bulk_json():
        results = _bulk_cache.get("last", [])
        resp = make_response(json.dumps(results, indent=2))
        resp.headers["Content-Type"]        = "application/json"
        resp.headers["Content-Disposition"] = "attachment; filename=bulk_scan.json"
        return resp

    # ── watchlist ─────────────────────────────────────────────────────────────
    @app.route("/watchlist")
    def watchlist():
        wl = conn.execute(
            "SELECT * FROM watchlist ORDER BY id DESC"
        ).fetchall()
        return render(WATCH_T, "watch", "Watchlist", watchlist=wl)

    @app.route("/watchlist/add", methods=["POST"])
    def watchlist_add():
        hostname  = request.form.get("hostname", "").strip().lower()
        port      = int(request.form.get("port", 443))
        warn_days = int(request.form.get("warn_days", 30))
        note      = request.form.get("note", "").strip()
        if not hostname:
            flash("Hostname is required.", "err")
            return redirect(request.referrer or url_for("watchlist"))
        try:
            conn.execute(
                "INSERT OR IGNORE INTO watchlist"
                "(hostname,port,warn_days,note,added_ts)"
                " VALUES(?,?,?,?,?)",
                (hostname, port, warn_days, note, now())
            )
            conn.commit()
            flash(f"Added {hostname} to watchlist.", "ok")
        except Exception as e:
            flash(f"Error: {e}", "err")
        return redirect(request.referrer or url_for("watchlist"))

    @app.route("/watchlist/remove", methods=["POST"])
    def watchlist_remove():
        wid = request.form.get("id", type=int)
        conn.execute("DELETE FROM watchlist WHERE id=?", (wid,))
        conn.commit()
        flash("Removed from watchlist.", "ok")
        return redirect(url_for("watchlist"))

    # ── compare ───────────────────────────────────────────────────────────────
    @app.route("/compare")
    def compare():
        id1 = request.args.get("id1", type=int)
        id2 = request.args.get("id2", type=int)
        r1 = r2 = None
        if id1:
            row = conn.execute("SELECT * FROM scans WHERE id=?", (id1,)).fetchone()
            if row: r1 = _row_to_dict(row)
        if id2:
            row = conn.execute("SELECT * FROM scans WHERE id=?", (id2,)).fetchone()
            if row: r2 = _row_to_dict(row)
        return render(COMPARE_T, "compare", "Compare",
                      r1=r1, r2=r2, id1=id1, id2=id2)

    # ── JSON API ──────────────────────────────────────────────────────────────
    @app.route("/api/check")
    def api_check():
        hostname = request.args.get("host", "").strip()
        port     = int(request.args.get("port", 443))
        if not hostname:
            return jsonify({"error": "host parameter required"}), 400
        r = analyse_cert(hostname, port)
        db_save(conn, r)
        return jsonify(r)

    @app.route("/api/history")
    def api_history():
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 100"
        ).fetchall()
        return jsonify([_row_to_dict(r) for r in rows])

    return app


# ─────────────────────────────────────────────────────────────────────────────
# CLI MODE
# ─────────────────────────────────────────────────────────────────────────────

def cli_check(hostname, port=443):
    if not CRYPTO_OK:
        print("ERROR: pip install cryptography")
        sys.exit(1)
    print(f"\nChecking {hostname}:{port} …")
    r = analyse_cert(hostname, port)
    gc = {"A+":"32","A":"32","B":"34","C":"33","D":"33","F":"31"}.get(r["grade"],"37")
    print(f"\n\033[1m{hostname}:{port}\033[0m")
    print(f"  Grade    : \033[{gc}m{r['grade']}\033[0m  Score: {r['score']}/100")
    print(f"  Valid    : {'✓ Yes' if r['valid'] else '✗ No'}")
    print(f"  TLS      : {r['tls_version']}")
    print(f"  Cipher   : {r['cipher_suite']} ({r['cipher_bits']} bits)")
    print(f"  Days left: {r['days_left']}")
    print(f"  Key      : {r['key_type']} {r['key_bits']} bits")
    print(f"  Sig hash : {r['sig_hash']}")
    print(f"  Subject  : {r['subject_cn']} / {r['subject_o']}")
    print(f"  Issuer   : {r['issuer_cn']}")
    print(f"  Not after: {r['not_after'][:10]}")
    print(f"  SANs     : {', '.join(r['sans'][:5])}")
    print(f"  SHA-256  : {r['fp_sha256'][:47]}…")
    if r["errors"]:
        print(f"\n  \033[31mErrors:\033[0m")
        for e in r["errors"]: print(f"    ✗ {e}")
    if r["warnings"]:
        print(f"\n  \033[33mWarnings:\033[0m")
        for w in r["warnings"]: print(f"    ⚠ {w}")
    if r["info"]:
        print(f"\n  \033[32mInfo:\033[0m")
        for i in r["info"]: print(f"    ✓ {i}")
    print()


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(description="SSL/TLS Certificate Checker")
    p.add_argument("--host",   default="127.0.0.1")
    p.add_argument("--port",   type=int, default=5000)
    p.add_argument("--db",     default=DB_FILE)
    p.add_argument("--debug",  action="store_true")
    p.add_argument("--cli",    metavar="HOSTNAME",
                   help="CLI mode: check a single hostname and exit")
    p.add_argument("--cli-port", type=int, default=443,
                   metavar="PORT", help="Port for CLI mode (default 443)")
    args = p.parse_args()

    if not CRYPTO_OK:
        print("ERROR: cryptography library not installed.")
        print("       Run: pip install cryptography")
        sys.exit(1)

    if args.cli:
        cli_check(args.cli, args.cli_port)
        return

    print(f"""
  SSL/TLS Certificate Checker v{VERSION}
  {AUTHOR} · {GITHUB}

  Web UI  → http://{args.host}:{args.port}
  DB      → {os.path.abspath(args.db)}

  All data fetched live — no API keys — no fake responses.
    """)
    app = create_app(db_path=args.db)
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
