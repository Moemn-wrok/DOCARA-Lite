#!/usr/bin/env python3
"""
DOCARA ZTE Config Tool — Unified ZTE Router Config Decryptor, Inspector & Telnet Enabler
Part of DOCARA-Lite (https://github.com/DrAhmedReda/DOCARA-Lite)
Copyright (c) 2026 Dr. Ahmed Reda Abdella — Licensed under GNU GPLv3.
Uses the open-source ZTE framing engine from mkst/zte-config-utility (MIT).
"""

import argparse
import hashlib
import os
import re
import struct
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

try:
    import zcu
    from zcu.known_keys import KNOWN_KEYS, mac_to_str
    from zcu.xcryptors import CBCXcryptor, Xcryptor
except ImportError as exc:
    raise SystemExit(
        f"Missing dependency ({exc}). Install requirements first:\n"
        "  pip install -r requirements.txt"
    )

# Known Egyptian & Global ZTE Static Key/IV Profiles (AES-256-CBC Type 3/4/5/6)
EGYPT_AND_GLOBAL_KEYPAIRS: List[Tuple[str, str, str]] = [
    ("jrJ4F5h3cQcaqjHu9NhU6tXeESJZuYuU", "ytbyDPZfjzqy92a3PjgT08FhZcKyH%AU", "ZTE H1601P V9 (Vodafone Egypt)"),
    ("Tq3pFm7R9rFk2cVpPHn5bBx7xDj9TPt2", "Lm5tQn3sKp7bRt2fGb9VHf4xJx6pVq1Y", "ZTE H1601P V9 (Etisalat Egypt)"),
    ("H188AKey02710001", "H188AIv02710001", "ZTE H188A V2.0 (UserCfg)"),
    ("8cc72b05705d5c46f412af8cbed55aad", "667b02a85c61c786def4521b060265e8", "ZTE H267A / H298A / TagParam"),
    ("8dc79b15726d5c46d412af8cbed65aad", "678b02a85c63c786def4523b061265e8", "ZTE Generic Type 4"),
    ("L04&Product@5A238dc79b15726d5c06", "ZTE%FN$GponNJ025678b02a85c63c706", "ZTE F670 Static"),
    ("f680v9.0", "ZTE%FN$GponNJ025", "ZTE F6600P / F680 V9"),
    ("H267AV1_CZkey", "H267AV1_CZIV", "ZTE H267A CZ"),
    ("E2631Key0238002E", "E2631Iv0238002E", "ZTE E2631"),
    ("pV5cC6nJ7aY0iO9lL0zN1iI1rP7eT9iC", "sE4iI0hR7fN4lT9yX6tC9hZ9rW6vP7hB", "ZTE H3601P V9"),
    ("K7jR4K8n6pL2Q1dM5vT9W3sA4zX7yB1u", "B3k7Q4r9L1t6M8v5N2p0S7x9z6A1w8D5", "ZTE H199A V9"),
    ("e896f2c0b5a6d57f61d0e683200143ff", "60d2f98e4c2b70a9f61d0e683200143f", "ZTE H5745 V11"),
    ("SR7410Key80748010", "SR7410Iv80748010", "ZTE SR7410 / BE7200"),
    ("SR7110Key80718010", "SR7110Iv80718010", "ZTE SR7110 / BE5100"),
]

SIGNATURE_SUFFIXES: List[Tuple[str, str]] = [
    ("", ""),
    ("key", "IV"),
    ("Key02660004", "Iv02660004"),
    ("Key02670001", "Iv02670001"),
    ("Key02710001", "Iv02710001"),
    ("Key02710010", "Iv02710010"),
    ("Key02721401", "Iv02721401"),
]

SERIAL_PREFIXES: List[Tuple[str, str]] = [
    ("8cc72b05705d5c46", "667b02a85c61c786"),
    ("8dc79b15726d5c46", "678b02a85c63c786"),
]


@dataclass
class ZTEConfigMetadata:
    source_path: str
    has_128b_header: bool = False
    little_endian_header: bool = False
    header_version: int = 2
    signature: bytes = b""
    payload_type: int = 0
    include_unencrypted_length: bool = False
    chunk_size: int = 65536
    key_str: str = ""
    iv_str: Optional[str] = None
    matched_profile: str = ""
    xml_text: str = ""
    tables: Dict[str, List[Dict[str, str]]] = field(default_factory=dict)


def _detect_header_and_meta(raw: bytes) -> Tuple[int, bool, bool, int, bytes, int, bool]:
    """Read exact ZTE header, endianness, version, signature, payload_type & flags."""
    bio = BytesIO(raw)
    has_128b = False
    little_endian = False
    header_version = 2

    if len(raw) >= 16 and struct.unpack(">4I", raw[:16]) == zcu.constants.ZTE_MAGIC:
        has_128b = True
        hdr_be = struct.unpack(">28I", raw[16:128])
        if hdr_be[2] == 0x04000000:
            little_endian = True
            hdr_vals = struct.unpack("<28I", raw[16:128])
        else:
            hdr_vals = hdr_be
        header_version = hdr_vals[12] if hdr_vals[12] in (1, 2) else 2
        bio.seek(128)
    else:
        bio.seek(0)

    signature = zcu.zte.read_signature(bio)
    payload_offset = bio.tell()
    payload_hdr = zcu.zte.read_payload(bio, raise_on_error=True)
    payload_type = payload_hdr[1]
    include_unenc_len = payload_hdr[2] != 0
    return payload_offset, has_128b, little_endian, header_version, signature, payload_type, include_unenc_len


def _build_candidate_keys(
    payload_type: int,
    signature: bytes,
    serial: str = "",
    mac: str = "",
    custom_key: str = "",
    custom_iv: str = "",
) -> List[Tuple[str, Optional[str], str]]:
    cands: List[Tuple[str, Optional[str], str]] = []
    seen = set()

    def add(k: str, iv: Optional[str], label: str) -> None:
        sig_key = (k, iv)
        if k and sig_key not in seen:
            seen.add(sig_key)
            cands.append((k, iv, label))

    if custom_key:
        add(custom_key, custom_iv if custom_iv else (None if payload_type == 2 else custom_key), "Custom Key/IV")

    if payload_type == 2:
        for k, models in KNOWN_KEYS.items():
            add(k, None, f"Type2 Known ({', '.join(models)})")
        if mac:
            try:
                mhex = mac_to_str(mac, separator="")[6:]
                md5k = hashlib.md5((mhex + "Wj%2$CjM").encode("utf-8")).hexdigest()[:16]
                add(md5k, None, "Type2 MAC+Wj%2$CjM")
            except Exception:
                pass
        return cands

    # Payload Type 3 / 4 / 5 / 6 (AES-256-CBC)
    for k, iv, label in EGYPT_AND_GLOBAL_KEYPAIRS:
        add(k, iv, label)

    sig_str = signature.decode("utf-8", errors="ignore").strip()
    if sig_str:
        for s_var in (sig_str, sig_str.replace(" ", "")):
            for ks, ivs in SIGNATURE_SUFFIXES:
                add(s_var + ks, s_var + ivs, f"Signature ({s_var}{ks})")

    serial = serial.strip()
    mac = mac.strip()
    if serial:
        for kp, ivp in SERIAL_PREFIXES:
            add(kp + serial, ivp + serial, f"Serial Prefix ({kp[:6]}...)")

    if serial and mac:
        iv_gpon = "ZTE%FN$GponNJ025"
        try:
            m_plain = mac_to_str(mac, reverse=False, separator="")
            m_rev = mac_to_str(mac, reverse=True, separator="")
            m_col = mac_to_str(mac, reverse=False, separator=":")
            m_rcol = mac_to_str(mac, reverse=True, separator=":")
            s_variants = [serial]
            if len(serial) > 4:
                s_variants.append(serial[4:])
            if len(serial) >= 8:
                s_variants.extend([serial[-8:], serial[:8]])
            for sv in s_variants:
                for mv in (m_plain, m_rev, m_col, m_rcol):
                    add(sv + mv, iv_gpon, "GPON Serial+MAC (Type 5/6)")
        except Exception:
            pass

    return cands


def _try_decrypt_with(raw: bytes, payload_offset: int, payload_type: int, key_str: str, iv_str: Optional[str]) -> Optional[Tuple[bytes, int]]:
    bio = BytesIO(raw)
    bio.seek(payload_offset)
    hdr = zcu.zte.read_payload(bio, raise_on_error=False)
    if hdr is None:
        return None
    try:
        if payload_type == 0:
            chunk_sz = hdr[4] or 65536
            res, _crc = zcu.compression.decompress(bio)
            data = res.read()
        else:
            if payload_type == 2:
                xc = Xcryptor(aes_key=key_str.encode("utf-8"))
            else:
                iv_b = iv_str.encode("utf-8") if iv_str is not None else key_str.encode("utf-8")
                xc = CBCXcryptor(aes_key=key_str.encode("utf-8"), payload_type=payload_type)
                xc.set_key(key_str.encode("utf-8"), iv_b)
            dec_stream = xc.decrypt(bio)
            inner_hdr = zcu.zte.read_payload(dec_stream, raise_on_error=False)
            if inner_hdr is None or inner_hdr[1] != 0:
                return None
            chunk_sz = inner_hdr[4] or 65536
            res, _crc = zcu.compression.decompress(dec_stream)
            data = res.read()
        if b"<DB" in data[:1024] or b"<Tbl" in data[:4096]:
            return data, chunk_sz
    except Exception:
        return None
    return None


def decode_zte_config(
    file_path: str,
    serial: str = "",
    mac: str = "",
    custom_key: str = "",
    custom_iv: str = "",
) -> ZTEConfigMetadata:
    raw = Path(file_path).read_bytes()

    # Plain XML input support
    if raw.lstrip().startswith(b"<") and (b"<DB" in raw[:1024] or b"<Tbl" in raw[:4096]):
        xml_text = raw.decode("utf-8", errors="replace")
        return ZTEConfigMetadata(
            source_path=str(file_path),
            payload_type=0,
            matched_profile="Plain Unencrypted XML",
            xml_text=xml_text,
            tables=parse_zte_tables(xml_text),
        )

    payload_offset, has_128b, little_endian, hdr_ver, signature, payload_type, inc_unenc = _detect_header_and_meta(raw)
    meta = ZTEConfigMetadata(
        source_path=str(file_path),
        has_128b_header=has_128b,
        little_endian_header=little_endian,
        header_version=hdr_ver,
        signature=signature,
        payload_type=payload_type,
        include_unencrypted_length=inc_unenc,
    )

    if payload_type == 0:
        out = _try_decrypt_with(raw, payload_offset, 0, "", None)
        if out is None:
            raise ValueError("Failed decompressing Type 0 ZLIB payload.")
        xml_bytes, chunk_sz = out
        meta.chunk_size = chunk_sz
        meta.matched_profile = "Type 0 (ZLIB Compressed Only)"
        meta.xml_text = xml_bytes.decode("utf-8", errors="replace")
        meta.tables = parse_zte_tables(meta.xml_text)
        return meta

    cands = _build_candidate_keys(payload_type, signature, serial, mac, custom_key, custom_iv)
    for k, iv, label in cands:
        out = _try_decrypt_with(raw, payload_offset, payload_type, k, iv)
        if out is not None:
            xml_bytes, chunk_sz = out
            meta.key_str = k
            meta.iv_str = iv
            meta.matched_profile = label
            meta.chunk_size = chunk_sz
            meta.xml_text = xml_bytes.decode("utf-8", errors="replace")
            meta.tables = parse_zte_tables(meta.xml_text)
            return meta

    raise ValueError(
        f"Could not decrypt '{Path(file_path).name}' (Payload Type {payload_type}, Signature='{signature.decode('utf-8', 'ignore')}').\n"
        "If this is a GPON router (e.g. WE F670L Type 6), enter the router Serial Number & MAC Address and try again."
    )


def encode_zte_config(meta: ZTEConfigMetadata, xml_text: str) -> bytes:
    """Re-encode XML using authentic zcu framing + automatic Self Round-Trip Verification."""
    xml_bytes = xml_text.encode("utf-8")
    # 1. Verify well-formed XML before encoding
    ET.fromstring(xml_bytes)

    # 2. Compress with ZTE 60-byte inner header + CRC32 + 12-byte chunk headers
    comp_stream = zcu.compression.compress(BytesIO(xml_bytes), meta.chunk_size or 65536)

    # 3. Encrypt with exact original payload_type & flags
    if meta.payload_type == 0:
        enc_stream = comp_stream
    elif meta.payload_type == 2:
        xc = Xcryptor(
            aes_key=meta.key_str.encode("utf-8"),
            include_unencrypted_length=meta.include_unencrypted_length,
        )
        enc_stream = xc.encrypt(comp_stream)
    else:
        xc = CBCXcryptor(
            aes_key=meta.key_str.encode("utf-8"),
            include_unencrypted_length=meta.include_unencrypted_length,
            payload_type=meta.payload_type,
        )
        iv_b = (meta.iv_str if meta.iv_str is not None else meta.key_str).encode("utf-8")
        xc.set_key(meta.key_str.encode("utf-8"), iv_b)
        enc_stream = xc.encrypt(comp_stream)

    # 4. Wrap with exact original 128-byte header & signature
    final_bio = zcu.zte.add_header(
        enc_stream,
        meta.signature,
        meta.header_version or 2,
        include_header=meta.has_128b_header,
        little_endian=meta.little_endian_header,
    )
    out_bytes = final_bio.read()

    # 5. Mandatory Self Round-Trip Verification (decrypt in memory & verify XML matches)
    poff, _, _, _, _, ptype, _ = _detect_header_and_meta(out_bytes)
    verify = _try_decrypt_with(out_bytes, poff, ptype, meta.key_str, meta.iv_str)
    if verify is None or verify[0] != xml_bytes:
        raise RuntimeError("Self Round-Trip Verification FAILED! Generated file was aborted for safety.")

    return out_bytes


# --- XML Table Parsing & Targeted Safe Patching ---

def parse_zte_tables(xml_text: str) -> Dict[str, List[Dict[str, str]]]:
    tables: Dict[str, List[Dict[str, str]]] = {}
    for tm in re.finditer(r'<Tbl\s+name="([^"]+)"[^>]*>(.*?)</Tbl>', xml_text, re.S):
        tname, tbody = tm.group(1), tm.group(2)
        rows = []
        for rm in re.finditer(r'<Row\s+No="(\d+)"[^>]*>(.*?)</Row>', tbody, re.S):
            row_dict = {"_RowNo": rm.group(1)}
            for dm in re.finditer(r'<DM\b([^>]*)>', rm.group(2)):
                attrs = dm.group(1)
                nm = re.search(r'\bname="([^"]*)"', attrs)
                vl = re.search(r'\bval="([^"]*)"', attrs)
                if nm:
                    row_dict[nm.group(1)] = vl.group(1) if vl else ""
            rows.append(row_dict)
        tables[tname] = rows
    return tables


def update_dm_in_xml(xml_text: str, table_name: str, row_no: str, dm_name: str, new_val: str) -> Tuple[str, bool]:
    """Surgically updates <DM name="..." val="..."/> preserving exact original XML structure."""
    safe_val = (
        new_val.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    tbl_pat = re.compile(rf'(<Tbl\s+name="{re.escape(table_name)}"[^>]*>)(.*?)(</Tbl>)', re.S)
    changed = False

    def _tbl_sub(tm: re.Match) -> str:
        nonlocal changed
        row_pat = re.compile(rf'(<Row\s+No="{re.escape(str(row_no))}"[^>]*>)(.*?)(</Row>)', re.S)

        def _row_sub(rm: re.Match) -> str:
            nonlocal changed
            dm_pat = re.compile(rf'(<DM\b[^>]*\bname="{re.escape(dm_name)}"[^>]*\bval=")([^"]*)("[^>]*/>)')

            def _dm_sub(dm: re.Match) -> str:
                nonlocal changed
                changed = True
                return f"{dm.group(1)}{safe_val}{dm.group(3)}"

            new_rbody, cnt = dm_pat.subn(_dm_sub, rm.group(2), count=1)
            if cnt == 0:
                return rm.group(0)
            return f"{rm.group(1)}{new_rbody}{rm.group(3)}"

        new_tbody = row_pat.sub(_row_sub, tm.group(2), count=1)
        return f"{tm.group(1)}{new_tbody}{tm.group(3)}"

    out = tbl_pat.sub(_tbl_sub, xml_text, count=1)
    return out, changed


def apply_docara_patches(
    xml_text: str,
    enable_telnet: bool = True,
    telnet_user: str = "",
    telnet_pass: str = "",
    disable_tr069: bool = False,
) -> Tuple[str, List[str]]:
    log_msgs: List[str] = []
    cur = xml_text

    if enable_telnet:
        for k, v in (("TS_Enable", "1"), ("Lan_Enable", "1"), ("Wan_Enable", "0")):
            cur, ok = update_dm_in_xml(cur, "TelnetCfg", "0", k, v)
            if ok:
                log_msgs.append(f"TelnetCfg[0].{k} = {v}")

    if telnet_user.strip():
        cur, ok1 = update_dm_in_xml(cur, "TelnetCfg", "0", "TS_UName", telnet_user.strip())
        cur, ok2 = update_dm_in_xml(cur, "DevAuthInfo", "0", "User", telnet_user.strip())
        if ok1:
            log_msgs.append(f"TelnetCfg[0].TS_UName = {telnet_user.strip()}")
        if ok2:
            log_msgs.append(f"DevAuthInfo[0].User = {telnet_user.strip()}")

    if telnet_pass:
        cur, ok1 = update_dm_in_xml(cur, "TelnetCfg", "0", "TS_UPwd", telnet_pass)
        cur, ok2 = update_dm_in_xml(cur, "DevAuthInfo", "0", "Pass", telnet_pass)
        if ok1:
            log_msgs.append("TelnetCfg[0].TS_UPwd = (updated)")
        if ok2:
            log_msgs.append("DevAuthInfo[0].Pass = (updated)")

    if disable_tr069:
        for k, v in (("Tr069Enable", "0"), ("PeriodicInformEnable", "0")):
            cur, ok = update_dm_in_xml(cur, "MgtServer", "0", k, v)
            if ok:
                log_msgs.append(f"MgtServer[0].{k} = {v}")

    return cur, log_msgs


def extract_summary_items(meta: ZTEConfigMetadata) -> Tuple[Dict[str, str], List[Tuple[str, str, str]]]:
    t = meta.tables
    dev = t.get("DevInfo", [{}])[0] if t.get("DevInfo") else {}
    tel = t.get("TelnetCfg", [{}])[0] if t.get("TelnetCfg") else {}
    mgt = t.get("MgtServer", [{}])[0] if t.get("MgtServer") else {}

    overview = {
        "Model": dev.get("ModelName") or dev.get("ProductClass") or "Unknown",
        "Manufacturer": dev.get("ManuFacturer") or "ZTE",
        "Hardware Ver": dev.get("HardwareVer") or "-",
        "Software Ver": dev.get("SoftwareVer") or "-",
        "Serial Number": dev.get("SerialNumber") or "-",
        "Signature": meta.signature.decode("utf-8", errors="ignore") or "(none)",
        "Payload Type": f"Type {meta.payload_type} ({'128B Header' if meta.has_128b_header else 'No 128B Header'})",
        "Matched Profile": meta.matched_profile,
        "Telnet LAN": "ENABLED" if (tel.get("TS_Enable") == "1" and tel.get("Lan_Enable") == "1") else "DISABLED",
        "Telnet WAN": "OPEN (UNSAFE!)" if tel.get("Wan_Enable") == "1" else "CLOSED (SAFE)",
        "TR-069": "ENABLED" if mgt.get("Tr069Enable") == "1" else "DISABLED (SAFE)",
    }

    creds: List[Tuple[str, str, str]] = []
    for r in t.get("DevAuthInfo", []):
        u = r.get("User", "")
        pw = r.get("Pass", "")
        if u or pw:
            creds.append((f"Web/Admin Row {r.get('_RowNo')} (Lvl {r.get('Level','-')})", f"User: {u}", f"Pass: {pw}"))

    if tel:
        creds.append((
            "TelnetCfg Row 0",
            f"TS_Enable={tel.get('TS_Enable','-')} | Lan={tel.get('Lan_Enable','-')} | Wan={tel.get('Wan_Enable','-')} | Port={tel.get('TS_Port','23')}",
            f"TS_UName={tel.get('TS_UName','-')} | TS_UPwd={tel.get('TS_UPwd','-')}",
        ))

    psk_map = {}
    for r in t.get("WLANPSK", []):
        vn = r.get("WLANViewName", "")
        pw = r.get("KeyPassphrase") or r.get("PreSharedKey") or ""
        if vn:
            psk_map[vn] = pw
    for r in t.get("WLANCfg", []):
        if r.get("Enable") == "1" or r.get("ESSID"):
            vn = r.get("ViewName", "")
            creds.append((
                f"Wi-Fi ({r.get('IfName', vn)})",
                f"SSID: {r.get('ESSID','')} (Enable={r.get('Enable','0')})",
                f"Pass: {psk_map.get(vn, '-')}",
            ))

    for r in t.get("PPPIF", []):
        if r.get("Username"):
            creds.append((f"PPPoE ({r.get('Name', r.get('_RowNo'))})", f"User: {r.get('Username')}", f"Pass: {r.get('Password','')}"))

    return overview, creds


# --- Tkinter GUI ---

def launch_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    root = tk.Tk()
    root.title("DOCARA ZTE Config Tool — Decrypt, Inspect & Enable Telnet (GPLv3)")
    root.geometry("980x740")
    root.configure(bg="#061022")

    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("TFrame", background="#061022")
    style.configure("TLabelframe", background="#0c1c36", foreground="#38bdf8")
    style.configure("TLabelframe.Label", background="#0c1c36", foreground="#38bdf8", font=("Segoe UI", 10, "bold"))
    style.configure("TLabel", background="#0c1c36", foreground="#e2e8f0", font=("Segoe UI", 9))
    style.configure("Header.TLabel", background="#061022", foreground="#00d2ff", font=("Segoe UI", 13, "bold"))
    style.configure("Sub.TLabel", background="#061022", foreground="#94a3b8", font=("Segoe UI", 9))
    style.configure("TButton", font=("Segoe UI", 9, "bold"), padding=6)
    style.configure("Treeview", background="#091529", foreground="#e2e8f0", fieldbackground="#091529", rowheight=24)
    style.configure("Treeview.Heading", background="#102545", foreground="#7dd3fc", font=("Segoe UI", 9, "bold"))

    state: Dict[str, Optional[ZTEConfigMetadata]] = {"meta": None}

    top = ttk.Frame(root, padding=10)
    top.pack(fill="x")
    ttk.Label(top, text="DOCARA ZTE Config Tool — فك تشفير الكونفيج وتفعيل التلنت تلقائياً", style="Header.TLabel").pack(anchor="w")
    ttk.Label(
        top,
        text="Created by Dr. Ahmed Reda Abdella • DOCARA-Lite Project (GNU GPLv3) • Authentic zcu Framing + Self Round-Trip Verification",
        style="Sub.TLabel",
    ).pack(anchor="w")

    # File & Optional Keys Box
    fbox = ttk.LabelFrame(root, text="1. اختيار ملف الكونفيج (config.bin / db_user_cfg.xml)", padding=10)
    fbox.pack(fill="x", padx=10, pady=4)

    file_var = tk.StringVar()
    serial_var = tk.StringVar()
    mac_var = tk.StringVar()
    ckey_var = tk.StringVar()
    civ_var = tk.StringVar()

    r1 = ttk.Frame(fbox)
    r1.pack(fill="x", pady=2)
    ttk.Entry(r1, textvariable=file_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    def browse_file() -> None:
        p = filedialog.askopenfilename(title="Select ZTE config.bin or XML", filetypes=[("ZTE Config", "*.bin *.xml"), ("All files", "*.*")])
        if p:
            file_var.set(p)
            do_decode()

    ttk.Button(r1, text="📂 اختيار ملف الكونفيج", command=browse_file).pack(side="left", padx=2)

    r2 = ttk.Frame(fbox)
    r2.pack(fill="x", pady=(6, 0))
    ttk.Label(r2, text="Serial (اختياري لـ F670L):").pack(side="left")
    ttk.Entry(r2, textvariable=serial_var, width=18).pack(side="left", padx=(4, 10))
    ttk.Label(r2, text="MAC (اختياري):").pack(side="left")
    ttk.Entry(r2, textvariable=mac_var, width=18).pack(side="left", padx=(4, 10))
    ttk.Label(r2, text="Key:").pack(side="left")
    ttk.Entry(r2, textvariable=ckey_var, width=16).pack(side="left", padx=(4, 8))
    ttk.Label(r2, text="IV:").pack(side="left")
    ttk.Entry(r2, textvariable=civ_var, width=16).pack(side="left", padx=(4, 0))

    # Tabs
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=10, pady=6)

    tab_info = ttk.Frame(nb, padding=8)
    tab_patch = ttk.Frame(nb, padding=10)
    tab_xml = ttk.Frame(nb, padding=8)
    nb.add(tab_info, text="📊 بيانات الراوتر وكلمات المرور")
    nb.add(tab_patch, text="⚡ تفعيل التلنت وتوليد الملف المشفر")
    nb.add(tab_xml, text="📄 عرض XML الخام")

    # Tab 1: Overview + Credentials Tree
    info_txt = scrolledtext.ScrolledText(tab_info, height=8, bg="#091529", fg="#7dd3fc", font=("Consolas", 10))
    info_txt.pack(fill="x", pady=(0, 8))

    tree = ttk.Treeview(tab_info, columns=("col1", "col2", "col3"), show="headings")
    tree.heading("col1", text="القسم / الحساب")
    tree.heading("col2", text="اسم المستخدم / الحالة")
    tree.heading("col3", text="كلمة المرور / التفاصيل")
    tree.column("col1", width=230)
    tree.column("col2", width=320)
    tree.column("col3", width=340)
    tree.pack(fill="both", expand=True)

    t1_btns = ttk.Frame(tab_info)
    t1_btns.pack(fill="x", pady=(6, 0))

    def copy_selected() -> None:
        sel = tree.selection()
        if not sel:
            return
        vals = tree.item(sel[0], "values")
        root.clipboard_clear()
        root.clipboard_append(" | ".join(str(v) for v in vals))
        messagebox.showinfo("تم النسخ", "تم نسخ الصف المحدد إلى الحافظة.")

    def export_report() -> None:
        meta = state["meta"]
        if not meta:
            messagebox.showwarning("تنبيه", "افتح وفك تشفير ملف الكونفيج أولاً.")
            return
        outp = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="router_config_summary.txt")
        if not outp:
            return
        ov, cr = extract_summary_items(meta)
        lines = ["=== DOCARA ZTE Config Summary ==="]
        for k, v in ov.items():
            lines.append(f"{k:18s}: {v}")
        lines.append("\n=== Accounts & Credentials ===")
        for a, b, c in cr:
            lines.append(f"- [{a}] {b} | {c}")
        Path(outp).write_text("\n".join(lines) + "\n", encoding="utf-8")
        messagebox.showinfo("تم الحفظ", f"تم حفظ التقرير بنجاح:\n{outp}")

    ttk.Button(t1_btns, text="📋 نسخ الصف المحدد", command=copy_selected).pack(side="left", padx=4)
    ttk.Button(t1_btns, text="💾 حفظ كل البيانات والباسوردات في ملف TXT", command=export_report).pack(side="left", padx=4)

    # Tab 2: One-Click Telnet Patcher & Re-Encryptor
    en_telnet_var = tk.BooleanVar(value=True)
    dis_tr069_var = tk.BooleanVar(value=False)
    new_user_var = tk.StringVar()
    new_pass_var = tk.StringVar()

    pbox = ttk.LabelFrame(tab_patch, text="خيارات التعديل الآمن قبل إعادة التشفير", padding=12)
    pbox.pack(fill="x", pady=6)

    ttk.Checkbutton(
        pbox,
        text="✅ تفعيل Telnet على الشبكة المحلية فقط (TS_Enable=1, Lan_Enable=1, Wan_Enable=0)",
        variable=en_telnet_var,
    ).pack(anchor="w", pady=4)
    ttk.Checkbutton(
        pbox,
        text="🛡️ تعطيل TR-069 Remote Management (Tr069Enable=0, PeriodicInformEnable=0)",
        variable=dis_tr069_var,
    ).pack(anchor="w", pady=4)

    pr = ttk.Frame(pbox)
    pr.pack(fill="x", pady=(10, 4))
    ttk.Label(pr, text="اسم مستخدم جديد (اختياري):").pack(side="left")
    ttk.Entry(pr, textvariable=new_user_var, width=22).pack(side="left", padx=(6, 14))
    ttk.Label(pr, text="كلمة مرور جديدة (اختياري):").pack(side="left")
    ttk.Entry(pr, textvariable=new_pass_var, width=22).pack(side="left", padx=(6, 0))

    patch_log = scrolledtext.ScrolledText(tab_patch, height=12, bg="#091529", fg="#34d399", font=("Consolas", 10))
    patch_log.pack(fill="both", expand=True, pady=8)

    # Tab 3: XML Viewer
    xml_view = scrolledtext.ScrolledText(tab_xml, bg="#091529", fg="#e2e8f0", font=("Consolas", 9))
    xml_view.pack(fill="both", expand=True)

    def do_decode() -> None:
        p = file_var.get().strip()
        if not p:
            messagebox.showwarning("تنبيه", "اختر ملف config.bin أولاً.")
            return
        try:
            meta = decode_zte_config(
                p,
                serial=serial_var.get(),
                mac=mac_var.get(),
                custom_key=ckey_var.get().strip(),
                custom_iv=civ_var.get().strip(),
            )
            state["meta"] = meta
            ov, cr = extract_summary_items(meta)

            info_txt.delete("1.0", "end")
            for k, v in ov.items():
                info_txt.insert("end", f"{k:18s}: {v}\n")

            for item in tree.get_children():
                tree.delete(item)
            for row in cr:
                tree.insert("", "end", values=row)

            xml_view.delete("1.0", "end")
            xml_view.insert("1.0", meta.xml_text)

            patch_log.delete("1.0", "end")
            patch_log.insert("end", f"[OK] Decoded successfully using profile: {meta.matched_profile}\n")
            patch_log.insert("end", f"[INFO] Payload Type={meta.payload_type}, Header128B={meta.has_128b_header}, Signature={ov['Signature']}\n")
            messagebox.showinfo("نجح فك التشفير", f"تم فك تشفير الملف بنجاح!\nالموديل: {ov['Model']}\nالمفتاح: {meta.matched_profile}")
        except Exception as exc:
            messagebox.showerror("فشل فك التشفير", str(exc))

    def do_patch_and_encode() -> None:
        meta = state["meta"]
        if not meta:
            messagebox.showwarning("تنبيه", "قم بفك تشفير ملف الكونفيج أولاً.")
            return
        if meta.payload_type == 0 and meta.matched_profile == "Plain Unencrypted XML":
            messagebox.showerror("تنبيه", "أنت فتحت ملف XML خام بدون ترويسة الراوتر الأصلية.\nيرجى فتح ملف config.bin الأصلي حتى نعيد تشفيره بنفس ترويسة الراوتر.")
            return

        patched_xml, logs = apply_docara_patches(
            meta.xml_text,
            enable_telnet=en_telnet_var.get(),
            telnet_user=new_user_var.get(),
            telnet_pass=new_pass_var.get(),
            disable_tr069=dis_tr069_var.get(),
        )
        try:
            out_bytes = encode_zte_config(meta, patched_xml)
        except Exception as exc:
            messagebox.showerror("خطأ في التشفير أو التحقق", str(exc))
            return

        default_name = Path(meta.source_path).stem + "_telnet_ready.bin"
        out_path = filedialog.asksaveasfilename(
            title="Save Encrypted Router Config",
            defaultextension=".bin",
            initialfile=default_name,
            filetypes=[("ZTE Binary Config", "*.bin")],
        )
        if not out_path:
            return
        Path(out_path).write_bytes(out_bytes)
        patch_log.insert("end", "\n--- Applied Patches ---\n" + ("\n".join(logs) if logs else "(No XML fields changed)") + "\n")
        patch_log.insert("end", f"[PASS] Self Round-Trip Verification PASSED!\n[SAVED] {out_path} ({len(out_bytes)} bytes)\n")
        messagebox.showinfo(
            "جاهز للرفع على الراوتر ✓",
            f"تم تعديل وتشفير الملف بنفس ترويسة الراوتر بنجاح واجتاز اختبار التحقق الذاتي!\n\nالمسار:\n{out_path}",
        )

    ttk.Button(r1, text="🔓 فك التشفير والفحص", command=do_decode).pack(side="left", padx=2)
    ttk.Button(pbox, text="🚀 تفعيل التلنت وتوليد ملف الكونفيج المشفّر (مع التحقق الذاتي)", command=do_patch_and_encode).pack(fill="x", pady=(10, 2))

    root.mainloop()


# --- CLI Entrypoint ---

def main() -> None:
    parser = argparse.ArgumentParser(description="DOCARA ZTE Config Tool (GUI by default, or CLI flags)")
    parser.add_argument("infile", nargs="?", help="Input ZTE config.bin or XML file")
    parser.add_argument("--decode", metavar="OUT_XML", help="Decode config.bin to plain XML")
    parser.add_argument("--patch-telnet", metavar="OUT_BIN", help="Enable LAN Telnet and re-encrypt to OUT_BIN")
    parser.add_argument("--disable-tr069", action="store_true", help="Also disable TR-069 when using --patch-telnet")
    parser.add_argument("--user", default="", help="Optional new admin/telnet username")
    parser.add_argument("--password", default="", help="Optional new admin/telnet password")
    parser.add_argument("--serial", default="", help="Optional router serial (for Type 6 GPON configs)")
    parser.add_argument("--mac", default="", help="Optional router MAC (for Type 6 GPON configs)")
    parser.add_argument("--key", default="", help="Optional custom AES key")
    parser.add_argument("--iv", default="", help="Optional custom AES IV")
    parser.add_argument("--info", action="store_true", help="Print router summary and credentials")
    args = parser.parse_args()

    if not args.infile:
        launch_gui()
        return

    meta = decode_zte_config(args.infile, serial=args.serial, mac=args.mac, custom_key=args.key, custom_iv=args.iv)
    ov, cr = extract_summary_items(meta)
    print("=== Router Overview ===")
    for k, v in ov.items():
        print(f"  {k:16s}: {v}")

    if args.info or (not args.decode and not args.patch_telnet):
        print("\n=== Accounts & Credentials ===")
        for a, b, c in cr:
            print(f"  [{a}] {b} | {c}")

    if args.decode:
        Path(args.decode).write_text(meta.xml_text, encoding="utf-8")
        print(f"\n[OK] Decoded XML saved to: {args.decode}")

    if args.patch_telnet:
        patched, logs = apply_docara_patches(
            meta.xml_text,
            enable_telnet=True,
            telnet_user=args.user,
            telnet_pass=args.password,
            disable_tr069=args.disable_tr069,
        )
        out_bytes = encode_zte_config(meta, patched)
        Path(args.patch_telnet).write_bytes(out_bytes)
        print("\n[OK] Applied patches:", ", ".join(logs))
        print(f"[PASS] Self Round-Trip Verification PASSED -> {args.patch_telnet} ({len(out_bytes)} bytes)")


if __name__ == "__main__":
    main()
