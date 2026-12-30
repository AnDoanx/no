import asyncio
import base64
import hashlib
import hmac
import json
import os
import random
import re
import shutil
import socket
import ssl
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import aiohttp
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

try:
    from aiohttp_socks import ProxyConnector
    _HAS_SOCKS = True
except Exception:
    ProxyConnector = None
    _HAS_SOCKS = False

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(CURRENT_DIR, "accounts.json")
ACCOUNTS_TXT_FILE = os.path.join(CURRENT_DIR, "accounts.txt")
ACCOUNT_BD_TXT_FILE = os.path.join(CURRENT_DIR, "Account_bd.txt")
ACCOUNT_IND_TXT_FILE = os.path.join(CURRENT_DIR, "Account_ind.txt")
DEVICES_FILE = os.path.join(CURRENT_DIR, "devices.json")
PROXIES_FILE = os.path.join(CURRENT_DIR, "proxy.txt")
PROXIES_ALT_FILE = os.path.join(CURRENT_DIR, "proxies.txt")

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
IP_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b")

GEN_UVER = "2018.4.12f1"
GEN_UA_UNITY = f"UnityPlayer/{GEN_UVER} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
GEN_RELEASE_VER = "OB56"
GEN_APP_VER = "1.135.3"
GEN_APP_VER_CODE = "2019121489"
GEN_MAX_CONCURRENCY = 2
ACTIVE_PROXY_SLOTS = 4
REQ_PER_PROXY = 1
GLORY_MAX_ACCOUNTS = 4

GEN_HKEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
GEN_AKEY = GEN_HKEY.encode("utf-8")

OB56_AES_KEY = base64.b64decode("ND4hP0RNRio0VSs6VCQuNA==")
OB56_AES_IV = base64.b64decode("dHJ1MSplTiF0SUMuYn1qfg==")
OB56_F102 = base64.b64decode("SlIXF1haXwhIUw4XDlgRDRc6XQUIVFxzCRQHahUHUltDa1oBYg==")
OB56_F108 = base64.b64decode(
    "R0dSRQEBAQB0AgAAocAy2pc5/KnUJnWzauLYux62I2Pbnpqs9eMbabukKfGWryqNB/xhMkFxj3thQQn6Otc3907QfYECcZYGq+Sgi5U1tO3ryCDzKnG17GwTaRuV/ybcP8BMe1aWF0O6OYWAzIL+ZTAF9BegWBT02ackpLDIiVTBQcdl3n7kgzz3LbVstlsEFED7yFy5AetqjDkZiWReGCM9QOtIhBHXHNqa8Ce5dG0FqNTq+nN9ud1Kh27ujMtafXaumsPHhqLmAbwOvVBpajSzsODmunS0YIzXOzpROs2p7dwF0j2tdLSEDZnhx6u32IDBUZgGEkumOu2kKlZY5FtzEdWn0OHR4XyVu4PJ8jxtX/oy7yqhMUCEcn//lXBPUZTi95zQLF3VQHox+t5l9TJG1/HyZy662Oy9XO8vVTWPIDB7gGQvK2lLs0u1Gj7r9hX54NyBV/Fa3qT7EYfa6vERQcX0KZvf6/XagC/8qi0sHc2g7Loq8vuVoDqTpgGJUI8dVaPodZ/BLxWJpAvndvlBJQEno6TFDPs8UnIgEYHGFaR5/3OyafTQrUJ+yVef7HFM5Ggh2xKF86psSsCMGNIJ3R22ZcSX8kkm+2P/wpkja8EriwqO7HsC+hvSoNFjtSUgcGqWrtpbcVFErW9DdgrBuOZNVRPE6wp7648fxFrMkqj3zud/7j40EalPuBkhqzR6YShNIDGJlneg7+EaT6QKRuU/89nh4zPeIV7qqxbY8WiFxF8aEc8o1P49CPWNNKCjJrubxDdPxevz+N94FjCwTRBnkTl8JqN/iRrrFyK3LDwheJ8HU9Y9UIsnBdYqS1Zxrvro6QLAQd6gS9v3FSOoW7uzeY4WITMBfUdRZlzR9vOVndXUjXhzVBuMCt5XMelLgXf2sIk="
)
OB56_MR_GGRE = bytes.fromhex("47475245010101006d020000b260ee08e1f86b4c57f9c70f86bba26ed5d1436bcf52e142db3249d905eded757764991ca31a8373cdd26eab91b80f3f1f6f262f4f10b895d7b6937ddba30a27197453890e9da49373f736c679b8254e2f8e1623e91084a5fdd5374fe478ff99e010834553fddeb0bec4018d142e49df9bb236675b67e852f92a43586f7a7d4d0d7a197a1d4da32714dab4d069ad53214e2c33b3877420a12459738c4c619cbd815fa878bbd104776bb3e1ac7818d5397b04a666ac57f682763ff2df31bc2f846ddc7904f3dce1bda0c4b01f9698e9166f98c84f92640abe3f6317834a42e5c12573b46842c1a6ea8fe6ca9c006dca48a2087e1f983dfb5692771e4a0b15b337ad669b1d08b40862b176bace5331b49a767375b1a8469012aa70a67b55fe71b72478201d0b3ac7269c064c960361e92ee7ba8a42cc6b582bf9b965fb388fa9172ad44c4b073ac23c02080a6bcd106b691ffdf4c7cf71e42f2063fcf196e9bddc5e85be1fe5048eb1b31b460efbb46d76195eef9904c4cba326f2e17ff51fec17dd965aa06dadd4ab07d6966e4a7c38e8afd66dfde56c872bb87516a8f7313c797e4d80e5ad4a5f7afad95c1e0449254adae052e71a3fb98399f93ab30848e0d23252dd45e6fd41bc5fa7303dfb846a8fd713a0032a0b0ae96dfba1bbe41d20abd8099e2cb7fccc329d25bd153029139ef05d090a5093ea557693c0a8d491395b8a23ca844b3887dd5dfc29ac06f4b9be87883a793211b973465e2644c4f5de02b8ab01571401203fc2740423826858cc6da0194c195d27aac4ec4b9d23d506c1501d06440aca3fc180926d75d4a004d3dff21eb4ea1e8c86e6c9627248eff953e1d192d5c8efc006a7e512388ef2ebdb72ee3ad42d719f28e8f994e12ebf4c79f2ffe3abd7408ccd2236a7b89b2606247a732c10c4")
OB56_GLD_F108 = base64.b64decode(
    "R0dSRQEBAQB0AgAACvxSrSjJYjIPwJpQPAIP9BlZKx/1fJSGGGpB9FDYIenNhi2evkYRUcPiM4EU+nE/SJwDPJEUy2c3V5oOOYTZ5T0y7nPaOdH1XVEAqeQMifIPnZ1A/1JL7u7RooGzsPPP/Bzf4t9CfBdLDGgZEEmkVohs3/zsV8DBefhyrKzZePUF2PzzHjnp+wWdcsbkH2efqHjr6avTWNpwDmqe/N6rgJj/aaF8f6679eY0ms+0n67Gm/jzWAimS6HU6071woh8HxKe+B0Au0nfx2QL+ekzx3AtpNzqKtYGmIGQjxjd6hqQqx5tERvXxs7WGR1DTuvj4I6s2tziJGboo8h2BS+jdp1LZvrol/ELusBfj75BGb04ooc5iN6qYbQeuXg/KtdJCICsm9J2+/eW/B8xy/7JyAf+BeG6ADw+8ANreTggYJbJXEdYweTofXHkZ8l8ecZ/PJWOO2e0DaxN7oOnBYprH4HvhR7e0g2RrvWVqYERgq+e0oVjXusL88mzDgsfEOV/9EtW124+VF4/zo95kQXosp8v8bE4I8fTInL6rydVFGZAc3R8KhwMQ7ct2aN8YQ6aPKssmuf3HGDnQU0VTG2k+aYrcVcxzyTH6fSargA+Au3shReleAK2O4vywfywVLD92u7wA7/ZsEJOeyUv34VfEE4960tg/FsTqa9os6Yjh6A4NlBqwUyUOmLhF/JWul5J2r9/EDyzuMJ5rzVdxHGjMMe8pgt8yL7+nHQ6vLYMAMZC9NUZnVLWBZvmIDxHSxkob+sDx/ddGDKUbTfiiTv2mHdN1xLepD6rtOcOx2+jM+lVz8wEvWzpAC0EMRZAKJdu784dlAV4em3gHwRAXbeaZp2u1Q14xLwrfayJ+sxNroYre2pLl5Y0k8sbnDU="
)
OB56_BAK_F102 = base64.b64decode("QlAWEgBdXgBKVw9EXgcWDkpuDwIPXQ99XA98C1NdbQ8CYg==")
OB56_BAK_F108 = base64.b64decode(
    "R0dSRQEBAQB6AgAAz/iDOlvuWQblSRxjjm+hFKdE4+XhMerIIxCnaIR/uDWKgXSJwZRWJaE0RWjHVOrTb4jyUxO1dJ7sqqo6gfkda/Lvq1euxh9FkmGTPUasCDXxVpBoRdK/Cja8Lcv67NUvOYRR8CepYBA8VpKSlsJ5u0KKL7h31RpFOFPaba4Ipc9xd/+ZC3itz44T5Ow3up1lc/P8uzPyTEVc3wYv7D/5wvkg2+xAvSfxcD2/JYxqM1z8xqHaDqbY8TmMPDDLcWZP2lFbgepXS9Xp0X4PSJOh/Lya0Dl0dq4pxhgda9qu9ROd2mEg8juhVlTtu/m2Vq2Ikt6+jiyhS+YMWe+OAq+FIcP8e2ynK+aaASSZKmFJzjcgMQU6DekR0Laf2rXrMRHnvKQhTscMdw3OAlSWcw3g4GdOOpV0hyWWGTs5mqSseKd7qRSZu57d1Q1bt2t07ZuzT/3frRRcqoxifgmxuYRccaOLxLhVHXBqi8t5BqHbRqjii5MRDmSq/hnGX8oihxs0ehuxJ07zSqPcpaE1OAOZaZcAI1ZZaEcPAhYn+EBi6NaoalJ/1h6L8OX+anaga/M49DaasOvh8ZaNgUztdQTMx/5q+Gux6zouJD7e3DjXK0G0FMOYUA0xMhR7mRxYnNEJax09d3ws+ugHbwROGBLN/GRa9O6sqlfryGNq5TkMUrcgZ1TtVnS5TN8SSHj1ZoLPwQtMnCaVp0r7Y6R7EGrXZojPk2VU2dyjvPINo8X1KELcdEnDLEMju3SHU+tYOTA8SC47JUcatPdcUHNUpHjx8MbKtgHU5jZTxbx1bdXNaH1HsIJb2gtyj67zap22DNLo4t/gAalPxfd3MRfBPKfZfqNXjvOTPObbj1OUZlrr69TqNLfgCXRFGSVdoY4OjBHNPlQ="
)

JWT_RE = re.compile(rb"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")
XOR_KS = bytes([
    0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31,
    0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
])

REGION_LANG: Dict[str, str] = {
    "BD": "bn", "IND": "hi", "ID": "id", "SG": "en", "VN": "vi",
    "TH": "th", "PK": "ur", "ME": "ar", "BR": "pt", "SAC": "es",
    "TW": "zh", "CIS": "ru", "EU": "de", "EUROPE": "de", "NA": "es",
    "US": "es", "LK": "en",
}

REGION_LABELS: List[Tuple[str, str]] = [
    ("BD", "Bangladesh"),
    ("IND", "India"),
    ("ID", "Indonesia"),
    ("SG", "Singapore"),
    ("PK", "Pakistan"),
    ("ME", "Middle East"),
    ("VN", "Vietnam"),
    ("TH", "Thailand"),
    ("BR", "Brazil"),
    ("SAC", "South America"),
]

CLIENTBP_SERVERS: Dict[str, List[str]] = {
    "DEFAULT": ["https://clientbp.ppmainecoonghj.com", "https://clientbp.ggblueshark.com"],
    "IND": ["https://client.ind.freefiremobile.com", "https://clientbp.freefireind.in"],
    "BR": ["https://client.us.freefiremobile.com"],
    "SAC": ["https://client.us.freefiremobile.com"],
    "NA": ["https://client.us.freefiremobile.com"],
    "US": ["https://client.us.freefiremobile.com"],
}

REGIONAL_IPS = {
    "BD": ["103.145.210.140", "103.191.178.178", "103.191.179.228", "103.205.180.12", "103.108.144.50"],
    "IND": ["27.59.76.116", "49.36.128.45", "106.51.72.18", "157.48.92.20", "223.178.44.18"],
    "ME": ["178.130.120.15", "82.167.12.33", "212.100.220.14", "185.125.190.22"],
    "SG": ["103.252.112.5", "118.189.15.22", "165.225.112.44"],
    "ID": ["103.10.66.12", "180.252.88.19", "114.124.200.55"],
    "PK": ["110.37.224.15", "182.185.120.25", "39.42.110.18", "119.155.88.42"],
    "VN": ["113.161.72.18", "14.161.24.55", "171.244.18.90"],
    "TH": ["110.168.42.19", "171.96.178.44", "58.11.45.80"],
    "TW": ["114.32.45.18", "61.220.112.40"],
    "LK": ["112.134.88.15", "124.43.12.77"],
    "BR": ["177.67.80.12", "187.115.44.90", "200.147.67.142", "191.252.110.18"],
    "NA": ["172.56.21.44", "104.192.80.15", "74.125.140.22", "99.180.42.11"],
    "US": ["172.56.21.44", "104.192.80.15", "74.125.140.22", "99.180.42.11"],
    "SAC": ["181.46.120.15", "190.192.88.40", "200.75.112.18"],
    "EUROPE": ["185.60.112.15", "88.198.24.110", "195.82.146.22", "176.59.40.18"],
    "EU": ["185.60.112.15", "88.198.24.110", "195.82.146.22"],
    "CIS": ["95.165.40.18", "178.176.72.44"],
    "RU": ["95.165.40.18", "178.176.72.44"],
}

DEVICE_SPECS = [
    ("samsung SM-A155F", "ARM64 FP ASIMD AES | 2200 | 8", "Mali-G57 MC2", 1610, 720, "390", 5600),
    ("samsung SM-A525F", "ARM64 FP ASIMD AES | 2300 | 8", "Adreno (TM) 618", 1610, 720, "405", 6144),
    ("Redmi Note 11", "ARM64 FP ASIMD AES | 2400 | 8", "Adreno (TM) 610", 1610, 720, "409", 6144),
    ("realme RMX3630", "ARM64 FP ASIMD AES | 2200 | 8", "Mali-G57 MC2", 1610, 720, "400", 6144),
    ("vivo V2149", "ARM64 FP ASIMD AES | 2200 | 8", "Mali-G57 MC2", 1610, 720, "400", 6144),
]

STYLISH_TAGS = [
    "NOVA", "APEX", "VEX", "KAI", "NEO", "ZEN", "REX", "LUX",
    "SKY", "VIP", "ACE", "FOX", "RAY", "ZED", "MAX", "PRO",
    "RYU", "KNG", "ZYN", "AXE", "ONYX", "FURY", "VOLT", "ECHO",
]

ALT_STYLISH_BASES = (
    "XENONNova", "XENONApex", "XENONVex", "XENONBlaze", "XENONFrost", "XENONStorm",
    "XENONTitan", "XENONOrion", "XENONDraco", "XENONRaven", "XENONPulse", "XENONViper",
)

_USED_NAMES = set()
_SAVE_LOCK = threading.Lock()
_PROXIES: List[str] = []
_GOOD_PROXIES: List[str] = []
_DIRECT_COOLDOWN_UNTIL = 0.0
_BAD_PROXIES: Dict[str, float] = {}
_PROXY_FAIL_COUNT: Dict[str, int] = {}
_LAST_DIRECT_AT = 0.0
_WIN_VARIANT: Dict[str, str] = {}
_WIN_LOGIN_HOST: Dict[str, str] = {}
_VERCFG_SIGN_CACHE: Dict[str, str] = {}
_SKIPPED_SOCKS_WARNED = False


class Config:
    ACCOUNTS_FILE = ACCOUNTS_FILE
    API_HEX_KEY = GEN_HKEY
    API_SECRET_KEY = GEN_HKEY
    AES_KEY = OB56_AES_KEY
    AES_IV = OB56_AES_IV
    CLIENT_SECRET = GEN_HKEY
    APP_ID = 100067
    RELEASE_VER = GEN_RELEASE_VER
    GAME_VERSION = GEN_APP_VER
    GAME_VERSION_CODE = GEN_APP_VER_CODE
    UNITY_VERSION = GEN_UVER
    REGION_LANG = REGION_LANG
    BRAND = "XENON"
    PASSWORD_PREFIX = "xenon"
    NICK_PREFIX = "XENON"


class ProxyBatchPool:
    def __init__(self, proxies: List[str]):
        self._lock = asyncio.Lock()
        self._proxies = list(proxies)
        self.total = len(self._proxies)
        self._cursor = 0
        self.retired_count = 0

    @property
    def remaining(self) -> int:
        return max(0, self.total - self.retired_count)

    async def take_next(self) -> Optional[str]:
        async with self._lock:
            if self._cursor >= self.total:
                return None
            px = self._proxies[self._cursor]
            self._cursor += 1
            return px

    async def take_batch(self, n: int) -> List[str]:
        async with self._lock:
            out: List[str] = []
            while len(out) < n and self._cursor < self.total:
                out.append(self._proxies[self._cursor])
                self._cursor += 1
            return out

    async def add_more(self, proxies: List[str]) -> int:
        async with self._lock:
            added = 0
            for p in proxies:
                if p not in self._proxies:
                    self._proxies.append(p)
                    added += 1
            self.total = len(self._proxies)
            return added

    async def mark_retired(self) -> None:
        async with self._lock:
            self.retired_count = min(self.total, self.retired_count + 1)


def canonical_region(region: str) -> str:
    reg = str(region or "BD").strip().upper()
    if reg in ("IN", "INDIA"):
        return "IND"
    if reg == "EU":
        return "EUROPE"
    if reg == "RU":
        return "CIS"
    return reg or "BD"


def _is_ind_server(url: Any) -> bool:
    u = str(url or "").lower()
    return ("freefireind" in u) or (".ind." in u) or ("clientind" in u) or ("loginind" in u)


def registration_lang(region: str) -> str:
    reg = canonical_region(region)
    return {
        "NA": "es",
        "US": "es",
        "SAC": "es",
        "BR": "pt",
        "EUROPE": "de",
    }.get(reg, REGION_LANG.get(reg, "en"))


def _term_width() -> int:
    try:
        cols = shutil.get_terminal_size((50, 24)).columns
    except Exception:
        cols = 50
    return max(36, min(cols - 2, 60))


def _vis_len(s: str) -> int:
    return len(ANSI_RE.sub("", s))


def _box_row(text: str, width: int = 44, bc: str = "\033[1;92m") -> str:
    vl = _vis_len(text)
    pad_n = max(0, width - 1 - vl)
    return f"{bc}┃\033[0m {text}{' ' * pad_n}{bc}┃\033[0m"


def _log(msg: str, color: str = "\033[92m", callback=None) -> None:
    if callback:
        callback(msg)
        return
    t_str = datetime.now().strftime("%H:%M:%S")
    print(f"\033[90m[{t_str}] {color}[XENON GEN] {msg}\033[0m", flush=True)


def _rand_hex(length: int) -> str:
    return os.urandom((length + 1) // 2).hex()[:length]


def _rand_digits(length: int) -> str:
    return "".join(random.choice("0123456789") for _ in range(length))


def _deterministic_uuid(seed: str) -> str:
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def _deterministic_ip(seed: str, region: str) -> str:
    h = hashlib.sha256(f"ip:{region}:{seed}".encode()).digest()
    reg = canonical_region(region)
    pool = REGIONAL_IPS.get(reg)
    if pool:
        base_ip = pool[h[0] % len(pool)].split(".")
        if len(base_ip) == 4:
            return f"{base_ip[0]}.{base_ip[1]}.{1 + (h[1] % 253)}.{2 + (h[2] % 251)}"
    pairs = [(103, 108), (103, 230), (27, 147), (118, 179), (103, 145)]
    a, b = pairs[h[0] % len(pairs)]
    return f"{a}.{b}.{1 + (h[1] % 253)}.{2 + (h[2] % 251)}"


def _random_name(prefix: str = "XENON") -> str:
    clean = re.sub(r"[^A-Za-z0-9]", "", (prefix or "XENON").strip().upper())[:5] or "XENON"
    for _ in range(30):
        tag = random.choice(STYLISH_TAGS)
        num = f"{random.randint(10, 99)}"
        cand = f"{clean}{tag}{num}"[:12]
        if cand not in _USED_NAMES:
            _USED_NAMES.add(cand)
            return cand
    return f"{clean}{_rand_digits(6)}"[:12]


def generate_random_name(prefix: str = "XENON") -> str:
    return _random_name(prefix)


def generate_fallback_names(primary: str, prefix: str = "XENON") -> List[str]:
    cands = [primary]
    for _ in range(8):
        c = _random_name(prefix)
        if c not in cands:
            cands.append(c)
        if len(cands) >= 3:
            break
    alt1 = f"{random.choice(ALT_STYLISH_BASES)}{random.randint(10, 99)}"[:12]
    if alt1 not in cands:
        cands.append(alt1)
    alt2 = f"XENON{random.choice(STYLISH_TAGS)}{_rand_digits(3)}"[:12]
    if alt2 not in cands:
        cands.append(alt2)
    return cands


def _is_valid_port(port_s: str) -> bool:
    return port_s.isdigit() and 1 <= int(port_s) <= 65535


def _is_socks_proxy(proxy_url: Optional[str]) -> bool:
    return bool(proxy_url and proxy_url.lower().startswith(("socks4://", "socks5://", "socks4a://", "socks5h://")))


def _normalize_proxy(raw: str) -> Optional[str]:
    line = (raw or "").strip()
    if not line or line.startswith("#") or line.startswith("//"):
        return None
    p = line.split()[0].strip().rstrip(",")
    if not p:
        return None
    low = p.lower()
    if low.startswith(("http://", "https://", "socks5://", "socks4://", "socks5h://", "socks4a://")):
        if low.startswith("socks5h://"):
            p = "socks5://" + p[10:]
        elif low.startswith("socks4a://"):
            p = "socks4://" + p[10:]
        return p
    if "@" in p:
        auth_part, host_part = p.rsplit("@", 1)
        hp = host_part.split(":")
        if len(hp) == 2 and hp[0] and _is_valid_port(hp[1]) and ":" in auth_part:
            return f"http://{auth_part}@{hp[0]}:{hp[1]}"
        return None
    parts = p.split(":")
    if len(parts) == 4 and parts[0] and _is_valid_port(parts[1]):
        return f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
    if len(parts) == 2 and parts[0] and _is_valid_port(parts[1]):
        return f"http://{parts[0]}:{parts[1]}"
    return None


def load_proxies() -> List[str]:
    global _SKIPPED_SOCKS_WARNED
    out: List[str] = []
    skipped_socks = 0
    for path in (PROXIES_FILE, PROXIES_ALT_FILE):
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    norm = _normalize_proxy(line)
                    if not norm:
                        continue
                    if _is_socks_proxy(norm) and not _HAS_SOCKS:
                        skipped_socks += 1
                        continue
                    if norm not in out:
                        out.append(norm)
        except Exception:
            pass
    if skipped_socks > 0 and not _SKIPPED_SOCKS_WARNED:
        _SKIPPED_SOCKS_WARNED = True
        _log(f"Skipped {skipped_socks} SOCKS proxies (pip install aiohttp-socks)", "\033[93m")
    return out


def _save_live_proxies_file(proxies: List[str]) -> None:
    if not proxies:
        return
    try:
        with open(PROXIES_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(proxies) + "\n")
    except Exception:
        pass


def _mark_proxy_bad(px: Optional[str], hard: bool = False) -> None:
    if not px:
        return
    fails = _PROXY_FAIL_COUNT.get(px, 0) + (2 if hard else 1)
    _PROXY_FAIL_COUNT[px] = fails
    cooldown = min(600.0, 90.0 * (2 ** min(fails - 1, 3)))
    _BAD_PROXIES[px] = time.time() + cooldown
    if px in _GOOD_PROXIES:
        try:
            _GOOD_PROXIES.remove(px)
        except ValueError:
            pass


def _mark_proxy_good(px: Optional[str]) -> None:
    if not px:
        return
    _PROXY_FAIL_COUNT[px] = 0
    _BAD_PROXIES.pop(px, None)
    if px in _GOOD_PROXIES:
        try:
            _GOOD_PROXIES.remove(px)
        except ValueError:
            pass
    _GOOD_PROXIES.insert(0, px)


def _make_ssl_ctx() -> ssl.SSLContext:
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    return ssl_ctx


async def _http_request(
    session: aiohttp.ClientSession,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    proxy: Optional[str] = None,
    timeout_sec: float = 10.0,
) -> Tuple[int, bytes, str]:
    req_timeout = aiohttp.ClientTimeout(total=timeout_sec, connect=min(4.0, timeout_sec))
    try:
        if _is_socks_proxy(proxy):
            if not _HAS_SOCKS or ProxyConnector is None:
                return 0, b"", "SOCKSUnsupported"
            connector = ProxyConnector.from_url(proxy, ssl=_make_ssl_ctx(), rdns=True)
            async with aiohttp.ClientSession(connector=connector, timeout=req_timeout) as s_sess:
                async with s_sess.request(method, url, headers=headers, data=data) as resp:
                    buf = await resp.read()
                    return resp.status, buf, ""
        async with session.request(method, url, headers=headers, data=data, proxy=proxy, timeout=req_timeout) as resp:
            buf = await resp.read()
            return resp.status, buf, ""
    except asyncio.TimeoutError:
        return 0, b"", "TimeoutError"
    except Exception as e:
        return 0, b"", f"{type(e).__name__}: {str(e)[:44]}"


def _extract_host_port(proxy_url: str) -> Tuple[str, int]:
    try:
        clean = proxy_url.split("://", 1)[-1]
        if "@" in clean:
            clean = clean.rsplit("@", 1)[1]
        host, port_s = clean.rsplit(":", 1)
        return host.strip(), int(port_s.strip())
    except Exception:
        return "", 0


async def _fast_tcp_ping(px: str, sem: asyncio.Semaphore, timeout_sec: float = 0.85) -> Optional[Tuple[float, str]]:
    host, port = _extract_host_port(px)
    if not host or port <= 0:
        return None
    async with sem:
        t0 = time.monotonic()
        writer = None
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout_sec)
            return (time.monotonic() - t0, px)
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


async def _scrape_free_proxies(session: aiohttp.ClientSession, region: str = "BD") -> List[str]:
    is_ind = canonical_region(region) == "IND"
    sources: List[Tuple[str, str]] = []
    if is_ind:
        if _HAS_SOCKS:
            sources.append(("socks5", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=3500&country=IN"))
        sources.append(("http", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=3500&country=IN&ssl=yes&anonymity=all"))
        if _HAS_SOCKS:
            sources.append(("socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"))
    else:
        sources.append(("http", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=2500&country=all&ssl=yes&anonymity=all"))
        if _HAS_SOCKS:
            sources.append(("socks5", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=2500&country=all"))
        sources.append(("http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"))
        sources.append(("http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"))

    async def _get_src(proto: str, url: str) -> List[str]:
        st, buf, _ = await _http_request(session, "GET", url, headers={"User-Agent": "XENON/14.0"}, proxy=None, timeout_sec=2.5)
        if st != 200 or not buf:
            return []
        txt = buf.decode("utf-8", errors="ignore")
        pfx = "socks5://" if proto == "socks5" else "http://"
        found: List[str] = []
        for m in IP_PORT_RE.findall(txt):
            found.append(f"{pfx}{m}")
            if len(found) >= 120:
                break
        return found

    try:
        results = await asyncio.wait_for(
            asyncio.gather(*(_get_src(p, u) for p, u in sources), return_exceptions=True),
            timeout=3.0,
        )
    except asyncio.TimeoutError:
        results = []

    merged: List[str] = []
    seen = set()
    for res in results:
        if isinstance(res, list):
            for px in res:
                if px not in seen:
                    seen.add(px)
                    merged.append(px)
    return merged


async def _probe_one_proxy(
    session: aiohttp.ClientSession,
    sem: asyncio.Semaphore,
    px: str,
    region: str = "BD",
) -> Optional[Tuple[float, str]]:
    async with sem:
        t0 = time.monotonic()
        st, buf, _ = await _http_request(
            session,
            "POST",
            "https://100067.connect.garena.com/api/v2/oauth/guest:register",
            headers={
                "User-Agent": "GarenaMSDK/4.0.44",
                "Accept": "application/json",
                "Content-Type": "application/json; charset=utf-8",
                "Host": "100067.connect.garena.com",
            },
            data=b"{}",
            proxy=px,
            timeout_sec=2.0,
        )
        if st in (0, 407, 502, 504):
            _mark_proxy_bad(px, hard=(st == 407))
            return None
        txt = buf.decode("utf-8", errors="ignore").strip()
        if not txt or txt.startswith("<") or "<html" in txt.lower():
            _mark_proxy_bad(px, hard=True)
            return None
        if txt.startswith("{") or st in (400, 401):
            return (time.monotonic() - t0, px)
        _mark_proxy_bad(px, hard=False)
        return None


async def _filter_live_proxies(
    session: aiohttp.ClientSession,
    proxies: List[str],
    region: str = "BD",
    desired: int = 4,
    max_budget_sec: float = 4.0,
    callback=None,
) -> List[str]:
    if not proxies:
        return []
    t_start = time.monotonic()
    sample = list(proxies)
    random.shuffle(sample)
    stage1_pool = sample[:180]

    tcp_sem = asyncio.Semaphore(100)
    tcp_tasks = [asyncio.create_task(_fast_tcp_ping(px, tcp_sem, timeout_sec=0.85)) for px in stage1_pool]
    tcp_alive: List[Tuple[float, str]] = []
    try:
        for coro in asyncio.as_completed(tcp_tasks):
            if (time.monotonic() - t_start) >= 1.3:
                break
            try:
                res = await asyncio.wait_for(coro, timeout=0.9)
            except Exception:
                res = None
            if res is not None:
                tcp_alive.append(res)
                if len(tcp_alive) >= max(24, desired * 5):
                    break
    finally:
        for t in tcp_tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tcp_tasks, return_exceptions=True)

    if not tcp_alive:
        _log("Fast proxy scan: 0 TCP alive -> DIRECT", "\033[93m", callback=callback)
        return []

    tcp_alive.sort(key=lambda x: x[0])
    stage2_candidates = [px for _, px in tcp_alive[:32]]

    tls_sem = asyncio.Semaphore(32)
    tls_tasks = [asyncio.create_task(_probe_one_proxy(session, tls_sem, px, region=region)) for px in stage2_candidates]
    live: List[Tuple[float, str]] = []
    try:
        for coro in asyncio.as_completed(tls_tasks):
            rem = max_budget_sec - (time.monotonic() - t_start)
            if rem <= 0.05:
                break
            try:
                res = await asyncio.wait_for(coro, timeout=min(2.1, rem))
            except Exception:
                res = None
            if res is not None:
                live.append(res)
                if len(live) >= desired:
                    break
    finally:
        for t in tls_tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tls_tasks, return_exceptions=True)

    live.sort(key=lambda x: x[0])
    ordered = [px for _, px in live]
    for px in ordered:
        _mark_proxy_good(px)
    elapsed_ms = int((time.monotonic() - t_start) * 1000)
    if ordered:
        _log(f"Fast proxy scan: {len(ordered)} live in {elapsed_ms}ms (best {int(live[0][0] * 1000)}ms)", "\033[92m", callback=callback)
    else:
        _log(f"Fast proxy scan ({elapsed_ms}ms): 0 Garena-ready -> DIRECT", "\033[93m", callback=callback)
    return ordered


def aes_encrypt_ob56(data: bytes) -> bytes:
    return AES.new(OB56_AES_KEY, AES.MODE_CBC, OB56_AES_IV).encrypt(pad(data, AES.block_size))


def encode_varint(n: int) -> bytes:
    n = int(n) & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _create_proto_field(field_num: int, value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bool):
        return encode_varint((field_num << 3) | 0) + encode_varint(1 if value else 0)
    if isinstance(value, int):
        return encode_varint((field_num << 3) | 0) + encode_varint(value)
    if isinstance(value, (str, bytes)):
        ev = value.encode("utf-8") if isinstance(value, str) else value
        return encode_varint((field_num << 3) | 2) + encode_varint(len(ev)) + ev
    if isinstance(value, dict):
        nested = build_proto(value)
        return encode_varint((field_num << 3) | 2) + encode_varint(len(nested)) + nested
    return b""


def build_proto(fields: Dict[int, Any]) -> bytes:
    return b"".join(_create_proto_field(k, fields[k]) for k in sorted(int(x) for x in fields))


def _encode_f14(s: str) -> bytes:
    raw = s.encode("latin1", errors="ignore")
    return bytes((raw[i] ^ XOR_KS[i % len(XOR_KS)]) & 0xFF for i in range(len(raw)))


def _read_varint(buf: bytes, pos: int) -> Tuple[Optional[int], int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            return None, pos
    return None, pos


def _decode_proto_raw_bytes(buf: bytes) -> Tuple[Dict[int, bytes], int]:
    out: Dict[int, bytes] = {}
    pos = 0
    n = len(buf)
    while pos < n:
        key, pos = _read_varint(buf, pos)
        if key is None or key == 0:
            break
        fn = key >> 3
        wt = key & 7
        if fn == 0:
            break
        if wt == 0:
            v, pos = _read_varint(buf, pos)
            if v is None:
                break
        elif wt == 1:
            if pos + 8 > n:
                break
            pos += 8
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > n:
                break
            out[fn] = buf[pos:pos + ln]
            pos += ln
        elif wt == 5:
            if pos + 4 > n:
                break
            pos += 4
        else:
            break
    return out, pos


def _parse_proto_raw_bytes(raw: bytes) -> Dict[int, bytes]:
    if not raw:
        return {}
    best: Dict[int, bytes] = {}
    max_off = min(128, len(raw))
    offsets = [0, 64, 32, 48, 80, 16, 8] + [o for o in range(1, max_off) if o not in (0, 64, 32, 48, 80, 16, 8)]
    for off in offsets:
        if off >= len(raw):
            continue
        m, _ = _decode_proto_raw_bytes(raw[off:])
        if m and (22 in m or 8 in m or len(m) > len(best)):
            best = m
            if 22 in m and 23 in m:
                return m
    return best


def _decode_proto_tree(buf: bytes, depth: int = 0) -> Tuple[Optional[Dict[int, Any]], int]:
    if not buf or depth > 14:
        return None, 0
    out: Dict[int, Any] = {}
    pos = 0
    n = len(buf)
    while pos < n:
        key, pos = _read_varint(buf, pos)
        if key is None or key == 0:
            return None, 0
        fn = key >> 3
        wt = key & 7
        if fn == 0:
            return None, 0
        val: Any
        if wt == 0:
            v, pos = _read_varint(buf, pos)
            if v is None:
                return None, 0
            val = v
        elif wt == 1:
            if pos + 8 > n:
                return None, 0
            val = int.from_bytes(buf[pos:pos + 8], "little")
            pos += 8
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > n:
                return None, 0
            raw = buf[pos:pos + ln]
            pos += ln
            if not raw:
                val = ""
            else:
                nested, consumed = _decode_proto_tree(raw, depth + 1)
                if nested is not None and consumed == len(raw):
                    val = nested
                else:
                    try:
                        s = raw.decode("utf-8")
                        val = s if "\ufffd" not in s else raw.hex()
                    except UnicodeDecodeError:
                        val = raw.hex()
        elif wt == 5:
            if pos + 4 > n:
                return None, 0
            val = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
        else:
            return None, 0
        out[fn] = val
    return (out, pos) if pos == n else (None, 0)


def _decode_proto_loose(buf: bytes) -> Dict[int, Any]:
    out: Dict[int, Any] = {}
    pos = 0
    n = len(buf)
    while pos < n:
        key, pos = _read_varint(buf, pos)
        if key is None or key == 0:
            break
        fn = key >> 3
        wt = key & 7
        if fn == 0:
            break
        if wt == 0:
            v, pos = _read_varint(buf, pos)
            if v is None:
                break
            out[fn] = v
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > n:
                break
            raw = buf[pos:pos + ln]
            pos += ln
            try:
                s = raw.decode("utf-8")
                out[fn] = s if "\ufffd" not in s else raw.hex()
            except UnicodeDecodeError:
                out[fn] = raw.hex()
        elif wt == 5:
            pos += 4
        elif wt == 1:
            pos += 8
        else:
            break
    return out


def parse_proto_response(raw: bytes) -> Dict[int, Any]:
    if not raw:
        return {}
    candidates = [raw]
    if len(raw) % 16 == 0 and len(raw) >= 16:
        try:
            dec = unpad(AES.new(OB56_AES_KEY, AES.MODE_CBC, OB56_AES_IV).decrypt(raw), AES.block_size)
            if dec:
                candidates.insert(0, dec)
        except Exception:
            pass
    for buf in candidates:
        offs = [0, 64, 48, 32, 80, 16, 8] + [o for o in range(1, min(128, len(buf))) if o not in (0, 64, 48, 32, 80, 16, 8)]
        for off in offs:
            if off >= len(buf):
                continue
            tree, consumed = _decode_proto_tree(buf[off:])
            if tree is not None and consumed == len(buf) - off and tree:
                return tree
    for buf in candidates:
        for off in (0, 64, 48, 32, 80, 16, 8):
            if off >= len(buf):
                continue
            loose = _decode_proto_loose(buf[off:])
            if loose and (8 in loose or 1 in loose or len(loose) >= 3):
                return loose
    return {}


def _extract_jwt_fallback(raw: bytes) -> str:
    if not raw:
        return ""
    m = JWT_RE.search(raw)
    if m:
        return m.group(0).decode("utf-8", errors="ignore")
    if len(raw) % 16 == 0 and len(raw) >= 16:
        try:
            dec = unpad(AES.new(OB56_AES_KEY, AES.MODE_CBC, OB56_AES_IV).decrypt(raw), AES.block_size)
            m2 = JWT_RE.search(dec)
            if m2:
                return m2.group(0).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return ""


def _extract_aes_key_iv(raw_map: Dict[int, bytes]) -> Tuple[Optional[bytes], Optional[bytes]]:
    for kf, vf in ((22, 23), (24, 25), (6, 7)):
        k = raw_map.get(kf)
        v = raw_map.get(vf)
        if k and len(k) == 16 and v and len(v) == 16:
            return k, v
    return None, None


def _decode_jwt_payload(jwt_token: str) -> Dict[str, Any]:
    try:
        parts = str(jwt_token).split(".")
        if len(parts) != 3:
            return {}
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _extract_account_id_from_jwt(jwt_token: str) -> str:
    payload = _decode_jwt_payload(jwt_token)
    aid = str(payload.get("account_id") or payload.get("AccountId") or "").strip()
    return aid if re.match(r"^\d{5,16}$", aid) else ""


def _detect_actual_region(jwt_token: str, raw_srv: str, tree: Dict[int, Any]) -> str:
    meta = _decode_jwt_payload(jwt_token)
    for k in ("lock_region", "region", "noti_region", "country"):
        cand = str(meta.get(k) or "").strip().upper()
        if cand in ("IN", "IND", "INDIA"):
            return "IND"
        if cand in REGION_LANG:
            return canonical_region(cand)
    if _is_ind_server(raw_srv):
        return "IND"
    for fn in (2, 3, 12, 13):
        val = tree.get(fn)
        if isinstance(val, str):
            c = val.strip().upper()
            if c in ("IN", "IND", "INDIA"):
                return "IND"
            if c in REGION_LANG:
                return canonical_region(c)
    return ""


def _valid_numeric_id(val: Any) -> str:
    s = str(val or "").strip()
    return s if re.match(r"^\d{5,16}$", s) and s != "0" else ""


def _is_ban_indicator(raw: Any) -> bool:
    s = raw.decode("latin1", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    s = s.lower()
    return any(k in s for k in (
        "protection bypass", "account banned", "suspended",
        "frozen", "cheat", "permanently banned",
    ))


def _is_readable_err(text: str) -> bool:
    if not text or len(text) < 3:
        return False
    good = sum(1 for ch in text if ch.isalnum() or ch in " _-.:/")
    return (good / len(text)) >= 0.80


def _decode_err_body(raw: bytes) -> str:
    if not raw:
        return ""
    texts: List[str] = []
    if len(raw) % 16 == 0 and len(raw) >= 16:
        try:
            dec = unpad(AES.new(OB56_AES_KEY, AES.MODE_CBC, OB56_AES_IV).decrypt(raw), AES.block_size)
            if dec:
                s = re.sub(r"[^\x20-\x7E]+", " ", dec.decode("latin1", errors="ignore")).strip()
                if s:
                    texts.append(s)
        except Exception:
            pass
    s_raw = re.sub(r"[^\x20-\x7E]+", " ", raw[:120].decode("latin1", errors="ignore")).strip()
    if s_raw:
        texts.append(s_raw)
    keywords = ("ERR", "Error", "Sign", "BAN", "VERSION", "NOT_FOUND", "DIRTY", "INVALID", "FAIL", "TOKEN", "EXPIRE", "EXIST", "REGISTERED", "LIMIT")
    for t in texts:
        for w in keywords:
            if w in t:
                idx = t.find(w)
                return t[idx:idx + 32].strip()
    for t in texts:
        if _is_readable_err(t):
            return t[:32]
    return ""


def build_ob56_login_fields(
    dev_uuid: str,
    stable_ip: str,
    reg_upper: str,
    sync_str: str,
    open_id: str,
    access_token: str,
    ver: str = GEN_APP_VER,
    ver_code: str = GEN_APP_VER_CODE,
    variant: str = "OB56_EXACT",
    vercfg_sign: str = "",
    for_get_login: bool = False,
    city: str = "",
    state: str = "",
    model: str = "samsung SM-S908E",
) -> Dict[int, Any]:
    reg_norm = canonical_region(reg_upper)
    is_ind = reg_norm == "IND"

    if variant == "OB56_IND_MAX":
        fields: Dict[int, Any] = {
            3: sync_str,
            4: "free fire",
            5: 1,
            7: "2.133.21",
            8: "Android OS 10 / API-29 (QP1A.190711.020/1617006012)",
            9: "Handheld",
            10: "Vi India",
            11: "WIFI",
            12: 1600,
            13: 720,
            14: "320",
            15: "ARM64 FP ASIMD AES | 2301 | 8",
            16: 2799,
            17: "PowerVR Rogue GE8320",
            18: "OpenGL ES 3.2 build 1.11@5425693",
            19: f"Google|{dev_uuid}",
            20: stable_ip or "27.59.76.116",
            21: REGION_LANG.get(reg_norm, "en"),
            22: open_id,
            23: "4",
            24: "Handheld",
            25: "realme RMX2189",
            26: reg_norm,
            29: access_token,
            30: 1,
            41: "Vi India",
            42: "WIFI",
            57: "1ac4b80ecf0478a44203bf8fac6120f5",
            60: 19799,
            61: 398,
            62: 5056,
            64: 630,
            65: 19999,
            66: 398,
            67: 19799,
            73: 1,
            74: "/data/app/com.dts.freefiremax-wM_nCGkPxQvCg13Ysj9JlQ==/lib/arm64",
            76: 2,
            77: "38f4751a330688ab124c2c804cec90a5|/data/app/com.dts.freefiremax-wM_nCGkPxQvCg13Ysj9JlQ==/base.apk",
            78: 2,
            79: 2,
            81: "64",
            83: "2019118527",
            85: 3,
            86: "OpenGLES3",
            87: 3071,
            88: 4,
            92: 26920,
            93: "android_max",
            94: "KqsHT6NSaJMIoBpF19ueWylT2LLilQWlyDB5nQyQ2jsLu3lEd8JXKTxMx65YpoRiQkxpKiSBnUtmwpxCc5vDg6wfBGbnRWlykj7m2+kr9/ErkBD9",
            95: 111207,
            96: '{"cur_rate":null,"support_etc2":true}',
            97: 1,
            99: "0" if for_get_login else "4",
            100: "4",
            104: 13135,
            105: 1,
            106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|b6756df94c9ff39b46f783f0998378a7",
            107: "1.ba9dc3de1bf701c3",
        }
        if for_get_login:
            fields[90] = city or "Mumbai"
            fields[91] = state or "MH"
            fields[103] = 1
        return fields

    if is_ind:
        lib_path = "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64"
        apk_path = "dd9d4c174e0472d34b7fd34bd5924bc9|/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk"
        hotfix_106 = "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|dff941d41e6e3a9e76f05ed71fdc8d87"
    else:
        lib_path = "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64"
        apk_path = "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk"
        hotfix_106 = "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685"

    if variant.startswith("OB56_BAK"):
        sign107 = vercfg_sign if (vercfg_sign and variant.endswith("_LIVE")) else "1.108e74e66cea27d2"
        fields = {
            3: sync_str,
            4: "free fire",
            5: 1,
            7: ver or GEN_APP_VER,
            8: "Android OS 13 / API-33 (TP1A.220624.014)",
            9: "Handheld",
            10: "WIFI",
            11: "WIFI",
            12: 1610,
            13: 720,
            14: "272",
            15: "ARM64 FP ASIMD AES | 5606 | 8",
            16: 7659,
            17: "Adreno (TM) 610",
            18: "OpenGL ES 3.2 V@0615.98 (GIT@0c393b63cf, I94e2bd5684, 1746191168) (Date:05/02/25)",
            19: f"Google|{dev_uuid}",
            20: stable_ip,
            21: "en",
            22: open_id,
            23: "4",
            24: "Handheld",
            25: model,
            26: reg_norm,
            29: access_token,
            30: 1,
            41: "WIFI",
            42: "WIFI",
            57: "7428b253defc164018c604a1ebbfebdf",
            60: 105308,
            61: 71075,
            62: 2425,
            64: 71203,
            65: 105308,
            66: 71203,
            67: 105308,
            73: 2,
            74: lib_path if is_ind else "/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/lib/arm64",
            76: 1,
            77: apk_path if is_ind else "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/base.apk",
            78: 3,
            79: 2,
            81: "64",
            83: ver_code,
            85: 3,
            86: "OpenGLES2",
            87: 4095,
            88: 4,
            92: 10123,
            93: "android",
            94: "KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0=",
            95: 21111207,
            96: '{"cur_rate":null,"support_etc2":false}',
            97: 1,
            99: "0" if for_get_login else "4",
            100: "4",
            102: OB56_BAK_F102,
            104: 49863,
            105: 1,
            106: hotfix_106 if is_ind else "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066",
            107: sign107,
            108: OB56_BAK_F108,
        }
        if for_get_login:
            fields[90] = city or ("Mumbai" if is_ind else "Dhaka")
            fields[91] = state or ("MH" if is_ind else "C")
            fields[103] = 1
        return fields

    sign107 = vercfg_sign if (vercfg_sign and variant == "OB56_LIVE") else "1.d730388340c30660"
    fields = {
        3: sync_str,
        4: "free fire",
        5: 1,
        7: ver or GEN_APP_VER,
        8: "Android OS 9 / API-28 (TP1A.220624.014/S908EXXS2BWA2)",
        9: "Handheld",
        10: "AT&T",
        11: "WIFI",
        12: 1280,
        13: 720,
        14: "240",
        15: "ARMv7 VFPv3 NEON | 2000 | 2",
        16: 2998,
        17: "Adreno (TM) 540",
        18: "OpenGL ES 3.2 (4.5.0 NVIDIA 560.94)",
        19: f"Google|{dev_uuid}",
        20: stable_ip,
        21: "en",
        22: open_id,
        23: "4",
        24: "Handheld",
        25: "samsung SM-S908E",
        26: reg_norm,
        29: access_token,
        30: 1,
        41: "AT&T",
        42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 128886,
        61: 113791,
        62: 7998,
        63: 5785,
        64: 120361,
        65: 128886,
        66: 120361,
        67: 128886,
        73: 1,
        74: lib_path,
        76: 1,
        77: apk_path,
        78: 3,
        79: 2,
        81: "64",
        83: ver_code,
        85: 3,
        86: "OpenGLES2",
        87: 4095,
        88: 4,
        92: 9622,
        93: "android",
        94: "KqsHT1hO1xhyQE4gOz5eq2jezkBXoumfV0v2eLvK19diMOQRnISUlcWJWKey66B09v/TlkvzDswFhx5cm+ApsbUHZxg=",
        95: 61111207,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1,
        98: 1,
        99: "0" if for_get_login else "4",
        100: "4",
        102: OB56_F102,
        104: 66549,
        105: 1,
        106: hotfix_106,
        107: sign107,
        108: OB56_GLD_F108 if for_get_login else OB56_F108,
    }
    if for_get_login:
        fields[90] = city or ("Mumbai" if is_ind else "Dhaka")
        fields[91] = state or ("MH" if is_ind else "C")
        fields[103] = 1
    return fields


def build_login_and_data_payloads(
    access_token: str,
    open_id: str,
    platform: Any,
    game_version: str,
    lang_code: str = "en",
    region: str = "BD",
    client_ip: Optional[str] = None,
    device_id: Optional[str] = None,
    device_profile: Optional[Dict[str, Any]] = None,
    client_version_code: Optional[str] = None,
) -> Tuple[bytes, bytes]:
    reg_upper = canonical_region(region)
    is_ind = reg_upper == "IND"
    tz_offset = 19800 if is_ind else 21600
    raw_dev = str(device_id or uuid.uuid4())
    dev_uuid = raw_dev.split("|", 1)[1] if raw_dev.startswith("Google|") else raw_dev
    stable_ip = client_ip if (client_ip and client_ip != "direct") else random.choice(REGIONAL_IPS.get(reg_upper, REGIONAL_IPS["BD"]))
    sync_ts = int(datetime.now(timezone.utc).timestamp())
    sync_str = datetime.fromtimestamp(sync_ts + tz_offset, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    ver = "2.133.21" if is_ind else str(game_version or GEN_APP_VER)
    ver_code = "2019118527" if is_ind else str(client_version_code or GEN_APP_VER_CODE)
    model = (device_profile or {}).get("model") or ("realme RMX2189" if is_ind else "samsung SM-S908E")
    live_sign = _VERCFG_SIGN_CACHE.get(reg_upper, "")
    variant = _WIN_VARIANT.get(reg_upper, "OB56_IND_MAX" if is_ind else "OB56_EXACT")

    ml_fields = build_ob56_login_fields(
        dev_uuid, stable_ip, reg_upper, sync_str, str(open_id), str(access_token),
        ver=ver, ver_code=ver_code, variant=variant, vercfg_sign=live_sign,
        for_get_login=False, model=model,
    )
    gld_fields = build_ob56_login_fields(
        dev_uuid, stable_ip, reg_upper, sync_str, str(open_id), str(access_token),
        ver=ver, ver_code=ver_code, variant=variant, vercfg_sign=live_sign,
        for_get_login=True, model=model,
    )
    return aes_encrypt_ob56(build_proto(ml_fields)), aes_encrypt_ob56(build_proto(gld_fields))


async def _fetch_live_vercfg(
    session: aiohttp.ClientSession,
    region: str,
    proxy: Optional[str] = None,
) -> Tuple[str, str, str]:
    reg = canonical_region(region)
    lang = REGION_LANG.get(reg, "en")
    hosts = ["https://version.freefireind.in", "https://version.ggwhitehawk.com"] if reg == "IND" else ["https://version.ggwhitehawk.com"]
    for host in hosts:
        url = (
            f"{host}/live/ver.php?version={GEN_APP_VER}"
            f"&lang={lang}&device=android&channel=android&appstore=googleplay"
            f"&region={reg}&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
        )
        for px in ([None, proxy] if proxy else [None]):
            st, buf, _ = await _http_request(session, "GET", url, proxy=px, timeout_sec=8.0)
            if st == 200 and buf:
                try:
                    d = json.loads(buf.decode("utf-8", errors="ignore"))
                    if isinstance(d, dict):
                        rel = str(d.get("latest_release_version") or GEN_RELEASE_VER)
                        cv = str(d.get("remote_version") or GEN_APP_VER)
                        su = str(d.get("server_url") or "").rstrip("/")
                        if d.get("vercfg_sign"):
                            _VERCFG_SIGN_CACHE[reg] = str(d["vercfg_sign"])
                        if reg == "IND" and not _is_ind_server(su):
                            su = "https://client.ind.freefiremobile.com"
                        return rel, cv, su
                except Exception:
                    pass
    default_su = "https://client.ind.freefiremobile.com" if reg == "IND" else "https://loginbp.ppmainecoonghj.com"
    return GEN_RELEASE_VER, GEN_APP_VER, default_su


async def _post_with_fallback(
    session: aiohttp.ClientSession,
    url: str,
    headers: Dict[str, str],
    data: bytes,
    proxy: Optional[str],
    allow_direct_fallback: bool = True,
    timeout_sec: float = 10.0,
) -> Tuple[int, bytes, str, Optional[str]]:
    st, buf, err = await _http_request(session, "POST", url, headers=headers, data=data, proxy=proxy, timeout_sec=timeout_sec)
    if proxy is not None and (st == 0 or st in (407, 502, 504)):
        _mark_proxy_bad(proxy, hard=(st == 407))
        if allow_direct_fallback:
            st2, buf2, err2 = await _http_request(session, "POST", url, headers=headers, data=data, proxy=None, timeout_sec=timeout_sec)
            if st2 > 0:
                return st2, buf2, err2, None
    return st, buf, err, proxy


async def _apply_newbie_onboarding(
    session: aiohttp.ClientSession,
    jwt_token: str,
    srv_url: str,
    act_ver: str,
    proxy: Optional[str],
    allow_direct_fallback: bool = True,
) -> Dict[str, bool]:
    host = re.sub(r"^https?://", "", srv_url).split("/")[0]
    p1 = aes_encrypt_ob56(build_proto({1: 1}))
    p2 = aes_encrypt_ob56(b"\x08\xa5\xcb\xd10\x10\x01")
    p3 = aes_encrypt_ob56(b"\x08\xea\xe4\x8f\xae\x03")

    cur_px = proxy

    async def _post(path: str, body: bytes) -> bool:
        nonlocal cur_px
        hdrs = {
            "Authorization": f"Bearer {jwt_token}",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept-Encoding": "deflate, gzip",
            "ReleaseVersion": act_ver,
            "User-Agent": GEN_UA_UNITY,
            "Accept": "*/*",
            "X-Unity-Version": GEN_UVER,
            "Host": host,
        }
        st, _, _, cur_px = await _post_with_fallback(
            session,
            f"{srv_url}{path}",
            hdrs,
            body,
            cur_px,
            allow_direct_fallback=allow_direct_fallback,
            timeout_sec=8.0,
        )
        return 200 <= st < 300

    r1 = await _post("/GiveAccountNewbieRoles", p1)
    b1 = await _post("/ClaimAvatarProficiencyAward", p2)
    await asyncio.sleep(0.15)
    b2 = await _post("/ChooseHeadPic", p3)
    return {"roles_ok": r1, "banner_ok": b1 and b2}


async def _pace_direct(pace_lock: asyncio.Lock) -> None:
    global _LAST_DIRECT_AT
    async with pace_lock:
        now = time.time()
        gap = random.uniform(0.55, 1.10)
        wait = (_LAST_DIRECT_AT + gap) - now
        if wait > 0:
            await asyncio.sleep(wait)
        _LAST_DIRECT_AT = time.time()


async def _post_signed(
    session: aiohttp.ClientSession,
    url: str,
    payload_dict: Dict[str, Any],
    ua: str,
    proxy: Optional[str],
    timeout_sec: float = 9.0,
) -> Tuple[int, Dict[str, Any], str]:
    raw = json.dumps(payload_dict, separators=(",", ":"))
    sig = hmac.new(GEN_AKEY, raw.encode("utf-8"), hashlib.sha256).hexdigest()
    hdrs = {
        "User-Agent": ua,
        "Authorization": f"Signature {sig}",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Connection": "Keep-Alive",
        "Content-Type": "application/json; charset=utf-8",
        "Host": "100067.connect.garena.com",
    }
    st, buf, err = await _http_request(
        session,
        "POST",
        url,
        headers=hdrs,
        data=raw.encode("utf-8"),
        proxy=proxy,
        timeout_sec=timeout_sec,
    )
    if st == 0:
        return 0, {}, err
    txt = buf.decode("utf-8", errors="ignore")
    try:
        parsed = json.loads(txt) if txt else {}
        data = parsed if isinstance(parsed, dict) else {}
    except Exception:
        data = {}
    return st, data, txt


async def _grant_token_v1_fallback(
    session: aiohttp.ClientSession,
    uid: str,
    password: str,
    proxy: Optional[str],
) -> Tuple[int, str, str, str]:
    hdrs = {
        "Host": "100067.connect.garena.com",
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 12; SM-G998B Build/SP1A.210812.016)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate",
    }
    form = (
        f"uid={uid}&password={password}&response_type=token"
        f"&client_type=2&client_secret={GEN_HKEY}&client_id=100067"
    ).encode("utf-8")
    st, buf, err = await _http_request(
        session,
        "POST",
        "https://100067.connect.garena.com/oauth/guest/token/grant",
        headers=hdrs,
        data=form,
        proxy=proxy,
        timeout_sec=9.0,
    )
    if st != 200 or not buf:
        return st, "", "", err or buf[:40].decode("utf-8", errors="ignore")
    try:
        j = json.loads(buf.decode("utf-8", errors="ignore"))
        if isinstance(j, dict):
            return st, str(j.get("open_id") or ""), str(j.get("access_token") or ""), ""
    except Exception:
        pass
    return st, "", "", "v1 parse fail"


def _save_device_entry(uid: str, dev: Dict[str, Any]) -> None:
    with _SAVE_LOCK:
        data: Dict[str, Any] = {}
        if os.path.exists(DEVICES_FILE):
            try:
                with open(DEVICES_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        data = loaded
            except Exception:
                data = {}
        data[str(uid)] = dev
        tmp = DEVICES_FILE + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            os.replace(tmp, DEVICES_FILE)
        except Exception:
            pass


def _append_uid_pass(path: str, uid_s: str, pwd_s: str) -> None:
    existing = set()
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith("#"):
                        existing.add(s.replace("|", ":").replace(",", ":").split(":")[0].strip())
        except Exception:
            pass
    if uid_s not in existing:
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(f"{uid_s}:{pwd_s}\n")
        except Exception:
            pass


def save_account(acc: Dict[str, Any], output_filename: Optional[str] = None) -> None:
    uid_s = str(acc["uid"]).strip()
    pwd_s = str(acc["password"]).strip()
    reg_s = canonical_region(str(acc.get("region") or "BD"))
    target_json = output_filename or ACCOUNTS_FILE
    with _SAVE_LOCK:
        data: List[Dict[str, Any]] = []
        if os.path.exists(target_json):
            try:
                with open(target_json, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        data = loaded
            except Exception:
                data = []
        if not any(str(x.get("uid")) == uid_s for x in data):
            data.append(acc)
            tmp = target_json + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                os.replace(tmp, target_json)
            except Exception:
                pass
        _append_uid_pass(ACCOUNTS_TXT_FILE, uid_s, pwd_s)
        _append_uid_pass(ACCOUNT_IND_TXT_FILE if reg_s == "IND" else ACCOUNT_BD_TXT_FILE, uid_s, pwd_s)


def load_accounts() -> List[Dict[str, Any]]:
    accounts: List[Dict[str, Any]] = []
    seen = set()
    if os.path.exists(ACCOUNTS_TXT_FILE):
        try:
            with open(ACCOUNTS_TXT_FILE, "r", encoding="utf-8") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    uid, pwd = "", ""
                    for sep in (":", "|", ","):
                        if sep in line:
                            parts = line.split(sep, 1)
                            uid, pwd = parts[0].strip(), parts[1].strip()
                            break
                    if not uid:
                        parts = line.split()
                        if len(parts) >= 2:
                            uid, pwd = parts[0].strip(), parts[1].strip()
                    if uid and pwd and uid not in seen:
                        seen.add(uid)
                        accounts.append({"uid": uid, "password": pwd})
        except Exception:
            pass
    if accounts:
        return accounts
    if os.path.exists(ACCOUNTS_FILE):
        try:
            with open(ACCOUNTS_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, list):
                    return loaded
        except Exception:
            pass
    return []


async def generate_and_activate_one(
    session: aiohttp.ClientSession,
    pace_lock: asyncio.Lock,
    region: str,
    name_prefix: str,
    assigned_proxy: Optional[str],
    live_vc: Tuple[str, str, str],
    custom_password: Optional[str] = None,
    active_mode: bool = True,
    callback=None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    global _DIRECT_COOLDOWN_UNTIL
    reg_upper = canonical_region(region)
    is_ind = reg_upper == "IND"
    lang = registration_lang(reg_upper)
    ua_country = "IN" if is_ind else reg_upper
    tz_offset = 19800 if is_ind else 21600

    seed = str(uuid.uuid4())
    model, cpu, gpu, w, h, dpi, ram = random.choice(DEVICE_SPECS)
    dev_uuid = _deterministic_uuid(f"dev:{seed}")
    device_id = f"02-{dev_uuid}"
    stable_ip = _deterministic_ip(seed, reg_upper)

    gen_ua = f"GarenaMSDK/4.0.44({model};Android 13;{lang};{ua_country};app {GEN_APP_VER} {GEN_APP_VER_CODE};)"
    password = custom_password or _rand_hex(16).upper()
    name = _random_name(name_prefix)

    used_proxy = assigned_proxy
    if used_proxy is None:
        if time.time() < _DIRECT_COOLDOWN_UNTIL:
            wait_cd = min(5.0, _DIRECT_COOLDOWN_UNTIL - time.time())
            if wait_cd > 0:
                await asyncio.sleep(wait_cd)
        await _pace_direct(pace_lock)

    px_timeout = 8.0 if used_proxy is not None else 11.0
    st_reg, res_reg, txt_reg = await _post_signed(
        session,
        "https://100067.connect.garena.com/api/v2/oauth/guest:register",
        {"app_id": 100067, "client_type": 2, "password": password, "source": 2},
        gen_ua,
        used_proxy,
        timeout_sec=px_timeout,
    )
    reg_data = res_reg.get("data") if isinstance(res_reg.get("data"), dict) else {}
    uid = str(reg_data.get("uid") or "")
    if st_reg != 200 or not uid:
        code_r = res_reg.get("code") or res_reg.get("error") or ""
        low_txt = txt_reg.lower()
        if used_proxy is None and (st_reg in (429, 403) or str(code_r) == "1006" or "too_many" in low_txt or "rate" in low_txt):
            _DIRECT_COOLDOWN_UNTIL = time.time() + 18.0
        elif used_proxy is not None:
            _mark_proxy_bad(used_proxy, hard=(st_reg in (0, 403, 407, 429) or str(code_r) == "1006"))
        return None, f"Reg {st_reg} {code_r or txt_reg[:24]}".strip()

    st_tok, res_tok, txt_tok = await _post_signed(
        session,
        "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant",
        {
            "client_id": 100067,
            "client_secret": GEN_HKEY,
            "client_type": 2,
            "device_id": device_id,
            "password": password,
            "response_type": "token",
            "uid": int(uid),
        },
        gen_ua,
        used_proxy,
        timeout_sec=px_timeout,
    )
    tok_data = res_tok.get("data") if isinstance(res_tok.get("data"), dict) else res_tok
    open_id = str(tok_data.get("open_id") or "")
    access_token = str(tok_data.get("access_token") or "")

    if not (st_tok == 200 and open_id and access_token):
        st_v1, oid_v1, at_v1, _ = await _grant_token_v1_fallback(session, uid, password, used_proxy)
        if st_v1 == 200 and oid_v1 and at_v1:
            st_tok, open_id, access_token = st_v1, oid_v1, at_v1

    if not (st_tok == 200 and open_id and access_token):
        if used_proxy is not None:
            _mark_proxy_bad(used_proxy, hard=(st_tok in (0, 403, 407, 429)))
        return None, f"Tok {st_tok} {txt_tok[:24]}".strip()

    if used_proxy is not None:
        _mark_proxy_good(used_proxy)

    px_lbl = "PROXY" if used_proxy else "DIRECT"
    _log(f"UID {uid} ({px_lbl}) -> activating {reg_upper} OB56...", "\033[92m", callback=callback)

    _save_device_entry(uid, {
        "unique_device_id": f"Google|{dev_uuid}",
        "brand": "realme" if is_ind else model.split(" ")[0],
        "model": "realme RMX2189" if is_ind else model,
        "gpu_renderer": "PowerVR Rogue GE8320" if is_ind else gpu,
        "system_software": "Android OS 10 / API-29 (QP1A.190711.020/1617006012)" if is_ind else "Android OS 13 / API-33 (TQ3A.230805.001)",
        "screen_width": 1600 if is_ind else w,
        "screen_height": 720 if is_ind else h,
        "screen_dpi": "320" if is_ind else dpi,
        "memory": 2799 if is_ind else ram,
        "processor_details": "ARM64 FP ASIMD AES | 2301 | 8" if is_ind else cpu,
        "client_ip": stable_ip,
    })

    live_rel, live_cv, live_su = live_vc
    live_sign = _VERCFG_SIGN_CACHE.get(reg_upper, "")

    profiles: List[Tuple[str, str, str, str]] = []
    if is_ind:
        profiles.append((live_rel, "2.133.21", "2019118527", "OB56_IND_MAX"))
        profiles.append((live_rel, GEN_APP_VER, GEN_APP_VER_CODE, "OB56_EXACT"))
        if live_sign and live_sign != "1.d730388340c30660":
            profiles.append((live_rel, live_cv, GEN_APP_VER_CODE, "OB56_LIVE"))
        profiles.append((live_rel, GEN_APP_VER, GEN_APP_VER_CODE, "OB56_BAK"))
    else:
        profiles.append((live_rel, GEN_APP_VER, GEN_APP_VER_CODE, "OB56_EXACT"))
        if live_sign and live_sign != "1.d730388340c30660":
            profiles.append((live_rel, live_cv, GEN_APP_VER_CODE, "OB56_LIVE"))
        if live_cv != GEN_APP_VER:
            profiles.append((live_rel, live_cv, GEN_APP_VER_CODE, "OB56_EXACT"))
        profiles.append((live_rel, GEN_APP_VER, GEN_APP_VER_CODE, "OB56_BAK"))

    win_v = _WIN_VARIANT.get(reg_upper)
    if win_v:
        profiles.sort(key=lambda p: 0 if p[3] == win_v else 1)

    login_servers: List[str] = []
    if _WIN_LOGIN_HOST.get(reg_upper):
        login_servers.append(_WIN_LOGIN_HOST[reg_upper])
    if is_ind:
        if live_su and live_su.startswith("http") and _is_ind_server(live_su) and live_su not in login_servers:
            login_servers.append(live_su)
        for cand_srv in (
            "https://client.ind.freefiremobile.com",
            "https://loginbp.freefireind.in",
            "https://clientbp.freefireind.in",
        ):
            if cand_srv not in login_servers:
                login_servers.append(cand_srv)
    else:
        if live_su and live_su.startswith("http") and live_su not in login_servers:
            login_servers.append(live_su)
        cand_list = (
            ["https://loginbp.us.freefiremobile.com", "https://loginbp.ppmainecoonghj.com"]
            if reg_upper in ("BR", "SAC", "US", "NA") else
            ["https://loginbp.ppmainecoonghj.com"]
        )
        for cand_srv in cand_list:
            if cand_srv not in login_servers:
                login_servers.append(cand_srv)

    act_proxy = used_proxy
    allow_direct_fb = (used_proxy is None)
    name_candidates = generate_fallback_names(name, name_prefix)
    mr_blobs = [OB56_F108, OB56_MR_GGRE, OB56_BAK_F108]
    last_err = "act_fail"

    for p_idx, (act_rel, act_ver, act_ver_code, variant) in enumerate(profiles):
        for login_base in login_servers:
            login_host = re.sub(r"^https?://", "", login_base).split("/")[0]

            def _make_hdrs(ts_val: int) -> Dict[str, str]:
                return {
                    "Accept": "*/*",
                    "Accept-Encoding": "deflate, gzip",
                    "Authorization": "Bearer",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Host": login_host,
                    "ReleaseVersion": act_rel,
                    "User-Agent": GEN_UA_UNITY,
                    "X-GA": "v1 1",
                    "X-GA-SV": str(ts_val),
                    "X-Unity-Version": GEN_UVER,
                }

            async def _do_major_register(blob_idx: int = 0, use_plain_bearer: bool = False, use_en_lang: bool = False) -> int:
                nonlocal name, last_err, act_proxy
                st_mr = 0
                f22_blob = mr_blobs[blob_idx % len(mr_blobs)]
                auth_header = "Bearer" if use_plain_bearer else f"Bearer {access_token}"
                reg_lang = "en" if use_en_lang else lang
                for cand_name in name_candidates:
                    name = cand_name
                    mr_ts = int(datetime.now(timezone.utc).timestamp())
                    reg_fields = {
                        1: name,
                        2: access_token,
                        3: open_id,
                        5: 102000007,
                        6: 4,
                        7: 1,
                        13: 1,
                        14: _encode_f14(open_id),
                        15: reg_lang,
                        16: 2,
                        20: act_ver,
                        21: 1,
                        22: f22_blob,
                    }
                    reg_body = aes_encrypt_ob56(build_proto(reg_fields))
                    st_mr, mr_buf, mr_err, act_proxy = await _post_with_fallback(
                        session,
                        f"{login_base}/MajorRegister",
                        {**_make_hdrs(mr_ts), "Authorization": auth_header},
                        reg_body,
                        act_proxy,
                        allow_direct_fallback=allow_direct_fb,
                        timeout_sec=10.0,
                    )
                    if st_mr == 0:
                        last_err = f"MajReg {mr_err[:26]}"
                        return 0
                    mr_dec = _decode_err_body(mr_buf)
                    up_dec = mr_dec.upper()
                    if (200 <= st_mr < 300 and "DIRTY" not in up_dec and "ERR" not in up_dec) or "EXIST" in up_dec or "REGISTERED" in up_dec:
                        return 200
                    last_err = f"MajReg {st_mr} {mr_dec}".strip()
                    if st_mr in (403, 429, 503):
                        return st_mr
                    if "DIRTY" in up_dec or "NAME" in up_dec:
                        continue
                    break
                return st_mr

            mr_status = await _do_major_register(blob_idx=p_idx, use_plain_bearer=(p_idx >= 1), use_en_lang=(p_idx >= 1))
            if mr_status in (0, 403, 429):
                if act_proxy is not None:
                    _mark_proxy_bad(act_proxy, hard=(mr_status in (403, 429)))
                return None, last_err
            if mr_status == 503:
                await asyncio.sleep(0.35)
                continue
            if not (200 <= mr_status < 300):
                continue

            await asyncio.sleep(0.45)

            ml1_buf = b""
            st_ml1 = 0
            act_headers: Dict[str, str] = {}
            for ml_try in range(3):
                sync_ts = int(datetime.now(timezone.utc).timestamp())
                sync_str = datetime.fromtimestamp(sync_ts + tz_offset, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                act_headers = _make_hdrs(sync_ts)
                login_fields = build_ob56_login_fields(
                    dev_uuid, stable_ip, reg_upper, sync_str, open_id, access_token,
                    ver=act_ver, ver_code=act_ver_code, variant=variant,
                    vercfg_sign=live_sign, for_get_login=False, model=model,
                )
                login_payload = aes_encrypt_ob56(build_proto(login_fields))
                st_ml1, ml1_buf, ml_err, act_proxy = await _post_with_fallback(
                    session,
                    f"{login_base}/MajorLogin",
                    act_headers,
                    login_payload,
                    act_proxy,
                    allow_direct_fallback=allow_direct_fb,
                    timeout_sec=10.0,
                )
                if st_ml1 == 0:
                    last_err = f"MajLogin({variant}) {ml_err[:26]}"
                    break
                if st_ml1 == 404 and ml_try < 2:
                    if ml_try == 0:
                        await asyncio.sleep(0.65)
                        mr_status = await _do_major_register(blob_idx=1, use_plain_bearer=True, use_en_lang=True)
                        await asyncio.sleep(0.75)
                    else:
                        name = f"XENON{_rand_digits(5)}"[:12]
                        name_candidates = [name] + generate_fallback_names(name, name_prefix)
                        mr_status = await _do_major_register(blob_idx=2, use_plain_bearer=False, use_en_lang=True)
                        await asyncio.sleep(0.85)
                    continue
                if st_ml1 == 503 and ml_try < 2:
                    await asyncio.sleep(random.uniform(0.45, 0.85))
                    continue
                break

            if st_ml1 == 0:
                continue
            if _is_ban_indicator(ml1_buf) or st_ml1 in (403, 429):
                if act_proxy is not None:
                    _mark_proxy_bad(act_proxy, hard=True)
                return None, f"MajLogin HTTP {st_ml1}"
            if st_ml1 != 200:
                ml_dec = _decode_err_body(ml1_buf)
                detail = ml_dec or ("NOT_SYNCED" if st_ml1 == 404 else f"HTTP_{st_ml1}")
                last_err = f"MajLogin({variant}) {st_ml1} MR={mr_status} {detail}".strip()
                continue

            t1 = parse_proto_response(ml1_buf)
            r1_raw = _parse_proto_raw_bytes(ml1_buf)
            jwt_token = t1.get(8) if isinstance(t1.get(8), str) else ""
            if not jwt_token:
                jwt_token = _extract_jwt_fallback(ml1_buf)
            if not jwt_token:
                last_err = f"MajLogin({variant}) No JWT"
                continue

            final_tree = t1
            raw_srv = t1.get(10) if isinstance(t1.get(10), str) else ""
            ml_city = t1.get(19) if isinstance(t1.get(19), str) else ""
            ml_state = t1.get(20) if isinstance(t1.get(20), str) else ""
            account_id = _extract_account_id_from_jwt(jwt_token) or _valid_numeric_id(t1.get(1))
            aes_buf, iv_buf = _extract_aes_key_iv(r1_raw)
            server_time = t1.get(21) if isinstance(t1.get(21), int) else int(time.time())

            jwt_meta1 = _decode_jwt_payload(jwt_token)
            lock_reg1 = canonical_region(str(jwt_meta1.get("lock_region") or "")) if jwt_meta1.get("lock_region") else ""
            has_valid_srv = bool(raw_srv and raw_srv.startswith("http"))
            if is_ind:
                need_choose = (not has_valid_srv) or (not _is_ind_server(raw_srv)) or (lock_reg1 != "IND")
            else:
                need_choose = (not has_valid_srv) or (bool(lock_reg1) and lock_reg1 != reg_upper)

            if need_choose:
                region_code = "RU" if reg_upper == "CIS" else reg_upper
                _, _, _, act_proxy = await _post_with_fallback(
                    session,
                    f"{login_base}/ChooseRegion",
                    {**act_headers, "Authorization": f"Bearer {jwt_token}"},
                    aes_encrypt_ob56(build_proto({1: region_code})),
                    act_proxy,
                    allow_direct_fallback=allow_direct_fb,
                    timeout_sec=10.0,
                )
                await asyncio.sleep(0.30)
                sync_ts2 = int(datetime.now(timezone.utc).timestamp())
                sync_str2 = datetime.fromtimestamp(sync_ts2 + tz_offset, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                act_headers = _make_hdrs(sync_ts2)
                login_payload = aes_encrypt_ob56(build_proto(build_ob56_login_fields(
                    dev_uuid, stable_ip, reg_upper, sync_str2, open_id, access_token,
                    ver=act_ver, ver_code=act_ver_code, variant=variant,
                    vercfg_sign=live_sign, for_get_login=False, model=model,
                )))
                st_ml2, ml2_buf, ml2_err, act_proxy = await _post_with_fallback(
                    session,
                    f"{login_base}/MajorLogin",
                    act_headers,
                    login_payload,
                    act_proxy,
                    allow_direct_fallback=allow_direct_fb,
                    timeout_sec=10.0,
                )
                if st_ml2 == 0:
                    last_err = f"MajLogin2 {ml2_err[:26]}"
                    continue
                if _is_ban_indicator(ml2_buf):
                    return None, "MajLogin2 BANNED"
                t2 = parse_proto_response(ml2_buf)
                r2_raw = _parse_proto_raw_bytes(ml2_buf)
                jt2 = t2.get(8) if isinstance(t2.get(8), str) else _extract_jwt_fallback(ml2_buf)
                if jt2:
                    jwt_token = jt2
                    final_tree = t2
                if isinstance(t2.get(10), str) and t2[10]:
                    raw_srv = t2[10]
                if isinstance(t2.get(19), str) and t2[19]:
                    ml_city = t2[19]
                if isinstance(t2.get(20), str) and t2[20]:
                    ml_state = t2[20]
                account_id = _extract_account_id_from_jwt(jwt_token) or _valid_numeric_id(t2.get(1)) or account_id
                pair2 = _extract_aes_key_iv(r2_raw)
                if pair2[0]:
                    aes_buf = pair2[0]
                if pair2[1]:
                    iv_buf = pair2[1]
                if isinstance(t2.get(21), int):
                    server_time = t2[21]

            if not account_id:
                last_err = "MajLogin no account_id"
                continue

            actual_region = _detect_actual_region(jwt_token, raw_srv, final_tree) or reg_upper
            if is_ind and actual_region != "IND":
                return None, f"Got {actual_region} (Use IND Proxy/VPN)"

            _WIN_VARIANT[reg_upper] = variant
            _WIN_LOGIN_HOST[reg_upper] = login_base

            client_candidates: List[str] = []
            if raw_srv:
                norm_srv = (raw_srv if raw_srv.startswith("http") else f"https://{raw_srv}").rstrip("/")
                if (not is_ind) or _is_ind_server(norm_srv):
                    client_candidates.append(norm_srv)
            for c_url in CLIENTBP_SERVERS.get(actual_region, CLIENTBP_SERVERS["DEFAULT"]):
                if c_url not in client_candidates:
                    client_candidates.append(c_url)

            srv_url = client_candidates[0]
            level = 1
            exp = 0
            likes = 0
            real_nickname = name
            func_addrs = "" if is_ind else "202.81.106.63:39698"
            info_addrs = "" if is_ind else "202.81.106.105:39800"
            onboard = {"roles_ok": False, "banner_ok": False}

            if active_mode:
                gld_ts = int(datetime.now(timezone.utc).timestamp())
                gld_str = datetime.fromtimestamp(gld_ts + tz_offset, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                gld_payload = aes_encrypt_ob56(build_proto(build_ob56_login_fields(
                    dev_uuid, stable_ip, actual_region, gld_str, open_id, access_token,
                    ver=act_ver, ver_code=act_ver_code, variant=variant,
                    vercfg_sign=live_sign, for_get_login=True,
                    city=ml_city, state=ml_state, model=model,
                )))
                for c_url in client_candidates:
                    c_host = re.sub(r"^https?://", "", c_url).split("/")[0]
                    st_gld, gld_buf, _, act_proxy = await _post_with_fallback(
                        session,
                        f"{c_url}/GetLoginData",
                        {**act_headers, "Host": c_host, "X-GA-SV": str(gld_ts), "Authorization": f"Bearer {jwt_token}"},
                        gld_payload,
                        act_proxy,
                        allow_direct_fallback=allow_direct_fb,
                        timeout_sec=10.0,
                    )
                    if st_gld == 200 and gld_buf:
                        srv_url = c_url
                        gtree = parse_proto_response(gld_buf)
                        if isinstance(gtree.get(4), str) and gtree[4]:
                            real_nickname = gtree[4]
                        if isinstance(gtree.get(6), int):
                            level = gtree[6]
                        if isinstance(gtree.get(7), int):
                            exp = gtree[7]
                        if isinstance(gtree.get(8), int):
                            likes = gtree[8]
                        if isinstance(gtree.get(14), str) and ":" in gtree[14]:
                            func_addrs = gtree[14]
                        if isinstance(gtree.get(32), str) and ":" in gtree[32]:
                            info_addrs = gtree[32]
                        break

                onboard = await _apply_newbie_onboarding(
                    session, jwt_token, srv_url, act_rel, act_proxy, allow_direct_fallback=allow_direct_fb
                )

            return {
                "name": real_nickname,
                "region": actual_region,
                "uid": str(uid),
                "password": password,
                "account_id": str(account_id),
                "level": level,
                "exp": exp,
                "likes": likes,
                "release_version": act_rel,
                "client_version": act_ver,
                "client_version_code": act_ver_code,
                "gen_release_version": GEN_RELEASE_VER,
                "act_release_version": act_rel,
                "server_url": srv_url,
                "functional_addrs": func_addrs,
                "informational_addrs": info_addrs,
                "server_time": int(server_time),
                "aes_ak": aes_buf.hex() if aes_buf else OB56_AES_KEY.hex(),
                "iv_i": iv_buf.hex() if iv_buf else OB56_AES_IV.hex(),
                "open_id": open_id,
                "platform": "4",
                "access_token": access_token,
                "jwt_token": jwt_token,
                "activation": bool(active_mode),
                "activated": bool(active_mode),
                "status": "ACTIVE" if active_mode else "NON-ACTIVE",
                "roles_ok": onboard["roles_ok"],
                "banner_ok": onboard["banner_ok"],
                "proxy_used": used_proxy or "DIRECT",
                "date_created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }, "OK"

    return None, last_err


def _render_progress(region: str, done: int, total: int, status: str, uid_list: List[str], callback=None) -> None:
    if callback:
        px_tag = f"PX:{len(_PROXIES)}" if _PROXIES else "DIR"
        uid_tail = f" | ID:{uid_list[-1]}" if uid_list else ""
        callback(f"[{done}/{total}] {region} ({px_tag}) · {status}{uid_tail}")
        return
    bar_len = 12
    filled = int(bar_len * done / total) if total > 0 else 0
    bar = "█" * filled + "░" * (bar_len - filled)
    pct = int(100 * done / total) if total > 0 else 0
    t_str = datetime.now().strftime("%H:%M:%S")
    px_tag = f"PX:{len(_PROXIES)}" if _PROXIES else "DIR"
    uid_tail = f" | {uid_list[-1]}" if uid_list else ""
    is_acc_ok = ("active " in status.lower()) or status.strip().endswith("OK")
    if is_acc_ok:
        print(
            f"\033[1;92m[{t_str}] [XENON GEN · {region:<3} · {px_tag}] "
            f"[{bar}] {pct:3d}% ({done}/{total}) {status}{uid_tail}\033[0m",
            flush=True,
        )
    else:
        print(
            f"\033[90m[{t_str}] \033[1;92m[XENON GEN · {region:<3} · {px_tag}] "
            f"\033[97m[{bar}] {pct:3d}% ({done}/{total}) {status}\033[92m{uid_tail}\033[0m",
            flush=True,
        )


async def auto_generate_accounts(
    count: int = 4,
    region: str = "BD",
    name_prefix: str = "XENON",
    max_rounds: Optional[int] = None,
    active_mode: bool = True,
    custom_password: Optional[str] = None,
    output_filename: Optional[str] = None,
    callback=None,
) -> List[Dict[str, Any]]:
    global _PROXIES
    reg = canonical_region(region)
    created_accounts: List[Dict[str, Any]] = []
    created_ids: List[str] = []
    loop = asyncio.get_running_loop()

    ssl_ctx = _make_ssl_ctx()
    conn = aiohttp.TCPConnector(family=socket.AF_INET, ssl=ssl_ctx, limit=80, ttl_dns_cache=300)
    timeout = aiohttp.ClientTimeout(total=15, connect=5)
    pace_lock = asyncio.Lock()

    async with aiohttp.ClientSession(connector=conn, timeout=timeout) as session:
        raw_proxies = load_proxies()
        live_proxies: List[str] = []

        target_px = max(ACTIVE_PROXY_SLOTS, min(8, count))
        if _GOOD_PROXIES:
            live_proxies = [p for p in _GOOD_PROXIES if time.time() >= _BAD_PROXIES.get(p, 0.0)][:target_px]

        if len(live_proxies) < ACTIVE_PROXY_SLOTS and raw_proxies:
            _render_progress(reg, 0, count, f"Fast-checking {len(raw_proxies)} proxies...", created_ids, callback=callback)
            checked = await _filter_live_proxies(session, raw_proxies, region=reg, desired=target_px, max_budget_sec=3.5, callback=callback)
            for p in checked:
                if p not in live_proxies:
                    live_proxies.append(p)

        if len(live_proxies) < ACTIVE_PROXY_SLOTS:
            _render_progress(reg, 0, count, "Fast-fetching 4 proxies...", created_ids, callback=callback)
            scraped = await _scrape_free_proxies(session, region=reg)
            if scraped:
                fresh_live = await _filter_live_proxies(session, scraped, region=reg, desired=target_px, max_budget_sec=4.0, callback=callback)
                for p in fresh_live:
                    if p not in live_proxies:
                        live_proxies.append(p)
                if live_proxies:
                    _save_live_proxies_file(live_proxies)

        _PROXIES = list(live_proxies)
        proxy_pool = ProxyBatchPool(live_proxies) if live_proxies else None
        live_vc = await _fetch_live_vercfg(session, reg, proxy=(live_proxies[0] if live_proxies else None))

        if proxy_pool is not None and proxy_pool.total > 0:
            _render_progress(reg, 0, count, f"4-Proxy mode ({proxy_pool.total} live) · {live_vc[0]}", created_ids, callback=callback)
        else:
            _render_progress(reg, 0, count, f"DIRECT mode · {live_vc[0]}", created_ids, callback=callback)

        batch_round = 0
        max_rounds_eff = max_rounds if (max_rounds and max_rounds > 0) else max(10, count * 5)
        while len(created_accounts) < count and batch_round < max_rounds_eff:
            needed = count - len(created_accounts)
            batch_round += 1

            batch_proxies: List[Optional[str]] = []
            if proxy_pool is not None:
                take_n = min(ACTIVE_PROXY_SLOTS, max(needed, 1))
                picked = await proxy_pool.take_batch(take_n)
                if len(picked) < take_n and batch_round <= 2:
                    scraped_more = await _scrape_free_proxies(session, region=reg)
                    if scraped_more:
                        more_live = await _filter_live_proxies(session, scraped_more, region=reg, desired=ACTIVE_PROXY_SLOTS, max_budget_sec=3.5, callback=callback)
                        await proxy_pool.add_more(more_live)
                        _PROXIES = list(dict.fromkeys(_PROXIES + more_live))
                        picked.extend(await proxy_pool.take_batch(take_n - len(picked)))
                batch_proxies = list(picked)

            if batch_proxies:
                _render_progress(reg, len(created_accounts), count, f"Batch #{batch_round} ({len(batch_proxies)} proxies)", created_ids, callback=callback)
                tasks = [
                    asyncio.create_task(
                        generate_and_activate_one(
                            session,
                            pace_lock,
                            reg,
                            name_prefix,
                            px_item,
                            live_vc,
                            custom_password=custom_password,
                            active_mode=active_mode,
                            callback=callback,
                        )
                    )
                    for px_item in batch_proxies
                ]
            else:
                spawn_n = min(needed, GEN_MAX_CONCURRENCY)
                _render_progress(reg, len(created_accounts), count, f"Batch #{batch_round} (DIRECT x{spawn_n})", created_ids, callback=callback)
                tasks = [
                    asyncio.create_task(
                        generate_and_activate_one(
                            session,
                            pace_lock,
                            reg,
                            name_prefix,
                            None,
                            live_vc,
                            custom_password=custom_password,
                            active_mode=active_mode,
                            callback=callback,
                        )
                    )
                    for _ in range(spawn_n)
                ]

            round_errs: List[str] = []
            try:
                for coro in asyncio.as_completed(tasks):
                    try:
                        acc_obj, reason = await coro
                    except Exception as e:
                        acc_obj, reason = None, f"{type(e).__name__}: {str(e)[:40]}"

                    if proxy_pool is not None and batch_proxies:
                        await proxy_pool.mark_retired()

                    if not acc_obj:
                        round_errs.append(reason)
                        continue

                    await loop.run_in_executor(None, save_account, acc_obj, output_filename)
                    created_accounts.append(acc_obj)
                    created_ids.append(str(acc_obj.get("account_id") or acc_obj.get("uid")))
                    _render_progress(
                        reg,
                        len(created_accounts),
                        count,
                        f"Active {acc_obj.get('name', '')} OK",
                        created_ids,
                        callback=callback,
                    )
                    if len(created_accounts) >= count:
                        break
            finally:
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

            if len(created_accounts) < count:
                if round_errs:
                    _log(f"Batch #{batch_round} err: {round_errs[0]}", "\033[91m", callback=callback)
                await asyncio.sleep(0.5)

    return created_accounts


class AccountGenerator:
    @classmethod
    def create_one(
        cls,
        region: str = "BD",
        prefix: str = "XENON",
        session: Optional[Any] = None,
        custom_password: Optional[str] = None,
        output_filename: Optional[str] = None,
        active_mode: bool = True,
        callback=None,
    ) -> Optional[Dict[str, Any]]:
        res = asyncio.run(
            auto_generate_accounts(
                count=1,
                region=region,
                name_prefix=prefix,
                max_rounds=6,
                active_mode=active_mode,
                custom_password=custom_password,
                output_filename=output_filename,
                callback=callback,
            )
        )
        return res[0] if res else None

    @classmethod
    def generate_batch(
        cls,
        count: int = 4,
        region: str = "BD",
        prefix: str = "XENON",
        active_mode: bool = True,
        callback=None,
    ) -> List[Dict[str, Any]]:
        return asyncio.run(
            auto_generate_accounts(
                count=count,
                region=region,
                name_prefix=prefix,
                active_mode=active_mode,
                callback=callback,
            )
        )


def _print_summary(accounts: List[Dict[str, Any]], region: str) -> None:
    w = _term_width()
    bc = "\033[1;92m" if accounts else "\033[1;91m"
    print(f"\n{bc}┏{'━' * w}┓\033[0m")
    print(_box_row(f"\033[1;97mXENON GEN COMPLETE · {region:<3}\033[0m", w, bc))
    print(f"{bc}┣{'━' * w}┫\033[0m")
    for idx, a in enumerate(accounts, 1):
        nick = str(a.get("name") or "XENON")[:11]
        aid = str(a.get("account_id") or a.get("uid"))[:12]
        lv = int(a.get("level") or 1)
        print(_box_row(f"\033[90m{idx:>2}.\033[1;97m {nick:<11} \033[92m{aid:<12} Lv{lv}\033[0m", w, bc))
    print(f"{bc}┣{'━' * w}┫\033[0m")
    print(_box_row("\033[90mSaved:\033[92m accounts.json & accounts.txt\033[0m", w, bc))
    print(f"{bc}┗{'━' * w}┛\033[0m\n", flush=True)


async def interactive_gen() -> List[Dict[str, Any]]:
    loop = asyncio.get_running_loop()

    async def _ask(prompt: str) -> str:
        return (await loop.run_in_executor(None, input, prompt)).strip()

    w = _term_width()
    bc = "\033[1;92m"
    px_cnt = len(load_proxies())
    px_lbl = f"\033[1;92m{px_cnt} Proxies\033[0m" if px_cnt > 0 else "\033[97mAUTO 4-PROXY\033[0m"

    os.system("cls" if os.name == "nt" else "clear")
    print(f"{bc}┏{'━' * w}┓\033[0m")
    print(_box_row("\033[1;97mXENON · ACC GEN (OB56)\033[0m", w, bc))
    print(_box_row(f"\033[90mMode:\033[0m {px_lbl}  \033[90m│ Max Glory:\033[92m 4\033[0m", w, bc))
    print(f"{bc}┣{'━' * w}┫\033[0m")
    for i in range(0, len(REGION_LABELS), 2):
        left_c, left_n = REGION_LABELS[i]
        left_s = f"\033[1;92m[{i + 1:>2}]\033[97m {left_c:<3} \033[90m{left_n[:7]:<7}\033[0m"
        if i + 1 < len(REGION_LABELS):
            right_c, right_n = REGION_LABELS[i + 1]
            right_s = f"\033[1;92m[{i + 2:>2}]\033[97m {right_c:<3} \033[90m{right_n[:7]:<7}\033[0m"
            print(_box_row(f"{left_s} {right_s}", w, bc))
        else:
            print(_box_row(f"{left_s}", w, bc))
    print(f"{bc}┗{'━' * w}┛\033[0m")

    r_in = (await _ask("\033[1;92m ❯ Region [1=BD]: \033[0m")).upper()
    region = "BD"
    if r_in.isdigit() and 1 <= int(r_in) <= len(REGION_LABELS):
        region = REGION_LABELS[int(r_in) - 1][0]
    elif canonical_region(r_in) in REGION_LANG:
        region = canonical_region(r_in)

    c_in = await _ask("\033[1;92m ❯ Count [4, max 4]: \033[0m")
    count = max(1, min(GLORY_MAX_ACCOUNTS, int(c_in))) if c_in.isdigit() and int(c_in) > 0 else GLORY_MAX_ACCOUNTS

    p_in = await _ask("\033[1;92m ❯ Prefix [XENON]: \033[0m")
    prefix = p_in.upper() if p_in else "XENON"

    print(f"\n\033[1;92m ✓ Target: {count}x {region} | 4 Proxies | Prefix: {prefix} | OB56\033[0m\n", flush=True)
    created = await auto_generate_accounts(count=count, region=region, name_prefix=prefix)
    _print_summary(created, region)
    return created


if __name__ == "__main__":
    try:
        asyncio.run(interactive_gen())
    except KeyboardInterrupt:
        print("\n\033[91m[XENON GEN] Stopped.\033[0m")