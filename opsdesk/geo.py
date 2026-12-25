"""The country of an IP address, read on demand from the compact countries binary.

The file is looked up at /usr/lib/opsdesk-vpn/countries.bin or $OPSDESK_VPN_COUNTRIES;
missing or unreadable data simply answers "". The ranges are read through mmap and bisect,
never loaded into Python lists. Never raises and never touches the network.
"""

import bisect
import contextlib
import ipaddress
import mmap
import os
import struct
import sys
import threading
from typing import Any

DEFAULT_PATH = "/usr/lib/opsdesk-vpn/countries.bin"
ENV_PATH = "OPSDESK_VPN_COUNTRIES"
MAGIC = b"OCG1"
HEADER = struct.Struct("<4sIIIII")
HEADER_SIZE = HEADER.size
V4_RECORD = 10  # all starts (u32), then all ends (u32), then all country codes (2 bytes)
V6_RECORD = 18  # the same with u64, the first half of the address
SHARED = ipaddress.ip_network("100.64.0.0/10")

_LOCK = threading.Lock()
_CACHE: dict[str, tuple[tuple[int, int], Any, tuple[int, int, int, int]]] = {}

COUNTRY_NAMES: dict[str, str] = {
    "AD": "Andorra",
    "AE": "United Arab Emirates",
    "AF": "Afghanistan",
    "AG": "Antigua and Barbuda",
    "AI": "Anguilla",
    "AL": "Albania",
    "AM": "Armenia",
    "AO": "Angola",
    "AQ": "Antarctica",
    "AR": "Argentina",
    "AS": "American Samoa",
    "AT": "Austria",
    "AU": "Australia",
    "AW": "Aruba",
    "AX": "Aland Islands",
    "AZ": "Azerbaijan",
    "BA": "Bosnia and Herzegovina",
    "BB": "Barbados",
    "BD": "Bangladesh",
    "BE": "Belgium",
    "BF": "Burkina Faso",
    "BG": "Bulgaria",
    "BH": "Bahrain",
    "BI": "Burundi",
    "BJ": "Benin",
    "BL": "Saint Barthelemy",
    "BM": "Bermuda",
    "BN": "Brunei",
    "BO": "Bolivia",
    "BQ": "Caribbean Netherlands",
    "BR": "Brazil",
    "BS": "Bahamas",
    "BT": "Bhutan",
    "BV": "Bouvet Island",
    "BW": "Botswana",
    "BY": "Belarus",
    "BZ": "Belize",
    "CA": "Canada",
    "CC": "Cocos (Keeling) Islands",
    "CD": "DR Congo",
    "CF": "Central African Republic",
    "CG": "Republic of the Congo",
    "CH": "Switzerland",
    "CI": "Ivory Coast",
    "CK": "Cook Islands",
    "CL": "Chile",
    "CM": "Cameroon",
    "CN": "China",
    "CO": "Colombia",
    "CR": "Costa Rica",
    "CU": "Cuba",
    "CV": "Cape Verde",
    "CW": "Curacao",
    "CX": "Christmas Island",
    "CY": "Cyprus",
    "CZ": "Czechia",
    "DE": "Germany",
    "DJ": "Djibouti",
    "DK": "Denmark",
    "DM": "Dominica",
    "DO": "Dominican Republic",
    "DZ": "Algeria",
    "EC": "Ecuador",
    "EE": "Estonia",
    "EG": "Egypt",
    "EH": "Western Sahara",
    "ER": "Eritrea",
    "ES": "Spain",
    "ET": "Ethiopia",
    "FI": "Finland",
    "FJ": "Fiji",
    "FK": "Falkland Islands",
    "FM": "Micronesia",
    "FO": "Faroe Islands",
    "FR": "France",
    "GA": "Gabon",
    "GB": "United Kingdom",
    "GD": "Grenada",
    "GE": "Georgia",
    "GF": "French Guiana",
    "GG": "Guernsey",
    "GH": "Ghana",
    "GI": "Gibraltar",
    "GL": "Greenland",
    "GM": "Gambia",
    "GN": "Guinea",
    "GP": "Guadeloupe",
    "GQ": "Equatorial Guinea",
    "GR": "Greece",
    "GS": "South Georgia and the South Sandwich Islands",
    "GT": "Guatemala",
    "GU": "Guam",
    "GW": "Guinea-Bissau",
    "GY": "Guyana",
    "HK": "Hong Kong",
    "HM": "Heard Island and McDonald Islands",
    "HN": "Honduras",
    "HR": "Croatia",
    "HT": "Haiti",
    "HU": "Hungary",
    "ID": "Indonesia",
    "IE": "Ireland",
    "IL": "Israel",
    "IM": "Isle of Man",
    "IN": "India",
    "IO": "British Indian Ocean Territory",
    "IQ": "Iraq",
    "IR": "Iran",
    "IS": "Iceland",
    "IT": "Italy",
    "JE": "Jersey",
    "JM": "Jamaica",
    "JO": "Jordan",
    "JP": "Japan",
    "KE": "Kenya",
    "KG": "Kyrgyzstan",
    "KH": "Cambodia",
    "KI": "Kiribati",
    "KM": "Comoros",
    "KN": "Saint Kitts and Nevis",
    "KP": "North Korea",
    "KR": "South Korea",
    "KW": "Kuwait",
    "KY": "Cayman Islands",
    "KZ": "Kazakhstan",
    "LA": "Laos",
    "LB": "Lebanon",
    "LC": "Saint Lucia",
    "LI": "Liechtenstein",
    "LK": "Sri Lanka",
    "LR": "Liberia",
    "LS": "Lesotho",
    "LT": "Lithuania",
    "LU": "Luxembourg",
    "LV": "Latvia",
    "LY": "Libya",
    "MA": "Morocco",
    "MC": "Monaco",
    "MD": "Moldova",
    "ME": "Montenegro",
    "MF": "Saint Martin",
    "MG": "Madagascar",
    "MH": "Marshall Islands",
    "MK": "North Macedonia",
    "ML": "Mali",
    "MM": "Myanmar",
    "MN": "Mongolia",
    "MO": "Macao",
    "MP": "Northern Mariana Islands",
    "MQ": "Martinique",
    "MR": "Mauritania",
    "MS": "Montserrat",
    "MT": "Malta",
    "MU": "Mauritius",
    "MV": "Maldives",
    "MW": "Malawi",
    "MX": "Mexico",
    "MY": "Malaysia",
    "MZ": "Mozambique",
    "NA": "Namibia",
    "NC": "New Caledonia",
    "NE": "Niger",
    "NF": "Norfolk Island",
    "NG": "Nigeria",
    "NI": "Nicaragua",
    "NL": "Netherlands",
    "NO": "Norway",
    "NP": "Nepal",
    "NR": "Nauru",
    "NU": "Niue",
    "NZ": "New Zealand",
    "OM": "Oman",
    "PA": "Panama",
    "PE": "Peru",
    "PF": "French Polynesia",
    "PG": "Papua New Guinea",
    "PH": "Philippines",
    "PK": "Pakistan",
    "PL": "Poland",
    "PM": "Saint Pierre and Miquelon",
    "PN": "Pitcairn Islands",
    "PR": "Puerto Rico",
    "PS": "Palestine",
    "PT": "Portugal",
    "PW": "Palau",
    "PY": "Paraguay",
    "QA": "Qatar",
    "RE": "Reunion",
    "RO": "Romania",
    "RS": "Serbia",
    "RU": "Russia",
    "RW": "Rwanda",
    "SA": "Saudi Arabia",
    "SB": "Solomon Islands",
    "SC": "Seychelles",
    "SD": "Sudan",
    "SE": "Sweden",
    "SG": "Singapore",
    "SH": "Saint Helena",
    "SI": "Slovenia",
    "SJ": "Svalbard and Jan Mayen",
    "SK": "Slovakia",
    "SL": "Sierra Leone",
    "SM": "San Marino",
    "SN": "Senegal",
    "SO": "Somalia",
    "SR": "Suriname",
    "SS": "South Sudan",
    "ST": "Sao Tome and Principe",
    "SV": "El Salvador",
    "SX": "Sint Maarten",
    "SY": "Syria",
    "SZ": "Eswatini",
    "TC": "Turks and Caicos Islands",
    "TD": "Chad",
    "TF": "French Southern Territories",
    "TG": "Togo",
    "TH": "Thailand",
    "TJ": "Tajikistan",
    "TK": "Tokelau",
    "TL": "Timor-Leste",
    "TM": "Turkmenistan",
    "TN": "Tunisia",
    "TO": "Tonga",
    "TR": "Turkey",
    "TT": "Trinidad and Tobago",
    "TV": "Tuvalu",
    "TW": "Taiwan",
    "TZ": "Tanzania",
    "UA": "Ukraine",
    "UG": "Uganda",
    "UM": "United States Minor Outlying Islands",
    "US": "United States",
    "UY": "Uruguay",
    "UZ": "Uzbekistan",
    "VA": "Vatican City",
    "VC": "Saint Vincent and the Grenadines",
    "VE": "Venezuela",
    "VG": "British Virgin Islands",
    "VI": "US Virgin Islands",
    "VN": "Vietnam",
    "VU": "Vanuatu",
    "WF": "Wallis and Futuna",
    "WS": "Samoa",
    "XK": "Kosovo",
    "YE": "Yemen",
    "YT": "Mayotte",
    "ZA": "South Africa",
    "ZM": "Zambia",
    "ZW": "Zimbabwe",
}


def _file_path() -> str:
    return os.environ.get(ENV_PATH) or DEFAULT_PATH


def _forget(path: str) -> None:
    with _LOCK, contextlib.suppress(KeyError):
        _CACHE.pop(path)


def _open(path: str) -> tuple[Any, tuple[int, int, int, int]]:
    st = os.stat(path)
    signature = (st.st_mtime_ns, st.st_size)
    with _LOCK:
        cached = _CACHE.get(path)
        if cached is not None and cached[0] == signature:
            return cached[1], cached[2]
    if st.st_size < HEADER_SIZE:
        raise ValueError("countries file is too small")
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        magic, v4_off, v4_count, v6_off, v6_count, _reserved = HEADER.unpack_from(mm, 0)
        if magic != MAGIC:
            raise ValueError("not a countries file")
        v4_end = v4_off + v4_count * V4_RECORD
        v6_end = v6_off + v6_count * V6_RECORD
        if v4_off < HEADER_SIZE or v4_end > st.st_size:
            raise ValueError("bad IPv4 section")
        if v6_off < v4_end or v6_end > st.st_size:
            raise ValueError("bad IPv6 section")
    except Exception:
        mm.close()
        raise
    info = (v4_off, v4_count, v6_off, v6_count)
    with _LOCK:
        old = _CACHE.get(path)
        _CACHE[path] = (signature, mm, info)
    if old is not None and old[1] is not mm:
        with contextlib.suppress(BufferError):
            old[1].close()
    return mm, info


def _blocked(addr: Any) -> bool:
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    return addr.version == 4 and addr in SHARED


def _search_big_endian(mm: Any, base: int, count: int, size: int, value: int) -> int:
    """Fallback for big-endian hosts: binary search with little-endian unpacking."""
    step = 4 if size == 4 else 8
    fmt = "<I" if size == 4 else "<Q"
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi) // 2
        got = struct.unpack_from(fmt, mm, base + mid * step)[0]
        if got <= value:
            lo = mid + 1
        else:
            hi = mid
    return lo - 1


def _country(addr: Any, mm: Any, info: tuple[int, int, int, int]) -> str:
    v4_off, v4_count, v6_off, v6_count = info
    base = memoryview(mm)
    if addr.version == 4:
        num = int(addr)
        if not v4_count:
            return ""
        starts_off = v4_off
        ends_off = v4_off + v4_count * 4
        cc_off = ends_off + v4_count * 4
        if sys.byteorder == "little":
            starts = base[starts_off : starts_off + v4_count * 4].cast("I")
            ends = base[ends_off : ends_off + v4_count * 4].cast("I")
            index = bisect.bisect_right(starts, num) - 1
            if index < 0 or num > ends[index]:
                return ""
        else:
            index = _search_big_endian(mm, starts_off, v4_count, 4, num)
            if index < 0:
                return ""
            end = struct.unpack_from("<I", mm, ends_off + index * 4)[0]
            if num > end:
                return ""
        raw = bytes(base[cc_off + index * 2 : cc_off + index * 2 + 2])
        return raw.decode("ascii", "replace")

    num = int(addr) >> 64
    if not v6_count:
        return ""
    starts_off = v6_off
    ends_off = v6_off + v6_count * 8
    cc_off = ends_off + v6_count * 8
    if sys.byteorder == "little":
        starts = base[starts_off : starts_off + v6_count * 8].cast("Q")
        ends = base[ends_off : ends_off + v6_count * 8].cast("Q")
        index = bisect.bisect_right(starts, num) - 1
        if index < 0 or num > ends[index]:
            return ""
    else:
        index = _search_big_endian(mm, starts_off, v6_count, 8, num)
        if index < 0:
            return ""
        end = struct.unpack_from("<Q", mm, ends_off + index * 8)[0]
        if num > end:
            return ""
    raw = bytes(base[cc_off + index * 2 : cc_off + index * 2 + 2])
    return raw.decode("ascii", "replace")


def country(ip: str) -> str:
    """The ISO 3166 code for an address, or "" when unknown, private or without data."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError, TypeError:
        return ""
    path = ""
    try:
        if _blocked(addr):
            return ""
        path = _file_path()
        if not path or not os.path.isfile(path):
            return ""
        mm, info = _open(path)
        return _country(addr, mm, info)
    except Exception:  # noqa: BLE001 - never raises; bad/missing data is simply unknown
        if path:
            _forget(path)
        return ""


def country_name(code: str) -> str:
    """The plain English country name, or the code itself when unknown."""
    if not isinstance(code, str):
        return str(code)
    key = code.strip().upper()
    return COUNTRY_NAMES.get(key, code)
