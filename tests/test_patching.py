"""Patching scenarios: parsers & policy/adopt conversion, pages/actions & helper effects,
and patching alerts/insights & Docker stack update strategies."""

import datetime
import json
import time
import types
from typing import Any

import pytest

from opsdesk import alerts as alertmod
from opsdesk import helper as hmod
from opsdesk.services import drives as drivemod
from opsdesk.services import insights as ins
from opsdesk.services import patching as pm

DEBIAN_SIM = """Reading package lists... Done
Building dependency tree... Done
Calculating upgrade... Done
The following packages will be upgraded:
  libc6 openssl curl
3 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.
Inst libc6 [2.41-12] (2.41-12+deb13u1 Debian-Security:stable-security [amd64])
Conf libc6 (2.41-12+deb13u1 Debian-Security:stable-security [amd64])
Inst openssl [3.5.1-1] (3.5.2-1+b1 Debian-Security:stable-security [amd64])
Conf openssl (3.5.2-1+b1 Debian-Security:stable-security [amd64])
Inst curl [8.11.1-1] (8.11.1-1+deb13u2 Debian:stable-updates [amd64])
Conf curl (8.11.1-1+deb13u2 Debian:stable-updates [amd64])
Inst libssl3t64 (3.5.2-1+b1 Debian-Security:stable-security [amd64])
Conf libssl3t64 (3.5.2-1+b1 Debian-Security:stable-security [amd64])
Remv linux-image-6.12.37+rpt-rpi-2712 [6.12.37+rpt-rpi-2712]
"""

UBUNTU_SIM = """Reading package lists... Done
Inst openssl [3.0.13-1~24.04.1] (3.0.13-1~24.04.2 Ubuntu:24.04/noble-security [amd64])
Conf openssl (3.0.13-1~24.04.2 Ubuntu:24.04/noble-security [amd64])
Inst git [1:2.43.0-1ubuntu7] (1:2.43.0-1ubuntu7.3 Ubuntu:24.04/noble-updates [amd64])
Inst base-files [13ubuntu10] (13ubuntu10.2 Ubuntu:24.04/noble [amd64])
"""

HAND_20 = """Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
Unattended-Upgrade::Allowed-Origins {
\t"${distro_id}:${distro_codename}-security";
\t"${distro_id}-security:${distro_codename}-security";
};
Unattended-Upgrade::Package-Blacklist {
\t"docker-ce";
};
"""


def _cves_checks(tmp_path, monkeypatch):
    """Tiny offline samples of every list plus version, match, restart, failure and hostile text."""
    import bz2
    import gzip

    from conftest import ROOT

    from opsdesk.config import Config
    from opsdesk.services import cves as cm
    from opsdesk.services import cves_feeds as cf
    from opsdesk.services import cves_http as ch
    from opsdesk.services import cves_match as cmatch
    from opsdesk.services import cves_store as cstore
    from opsdesk.services.cves_debian import parse_debian_json
    from opsdesk.services.cves_msrc import parse_msrc_document
    from opsdesk.services.cves_ubuntu import parse_ubuntu_cve, parse_ubuntu_oval
    from opsdesk.services.cves_versions import clean_text, debian_compare

    # Debian version rules: epoch, ~, letters before other signs, digit runs
    assert debian_compare("1:1.0", "2.0") > 0
    assert debian_compare("1.0~rc1", "1.0") < 0 and debian_compare("1.0~~", "1.0~") < 0
    assert debian_compare("1.0a", "1.0+") < 0 and debian_compare("1.0-1a", "1.0-1+") < 0
    assert debian_compare("1.0", "1.0-0") == 0 and debian_compare("1.0-1", "1.0-01") == 0
    assert debian_compare("3.5.1-1", "3.5.2-1+b1") < 0

    # installed source packages parsed from dpkg-query output, hostile/odd lines refused;
    # source versions (not binary ones), status installed only, oldest except kernels
    assert hmod.patch_parse_dpkg_query(
        "libssl3t64\tinstalled\topenssl\t3.5.1-1\nopenssl\tinstalled\topenssl\t3.5.1-1+b1\n"
        "old\tdeinstall\topenssl\t3.0.0-1\nbad\tinstalled\t1\tBad Name\n"
        + "\t".join(["x" * 200, "installed", "x", "1"])
        + "\n"
    ) == [["openssl", "3.5.1-1"]]
    assert hmod.patch_parse_dpkg_query(
        "a\tinstalled\tlibfoo\t2.0-1\nb\tinstalled\tlibfoo\t1.0-1\n"
        "c\tinstalled\tlinux\t6.12.80-1\nd\tinstalled\tlinux\t6.12.90-1\n"
    ) == [["libfoo", "1.0-1"], ["linux", "6.12.90-1"]]
    assert hmod.patch_parse_dpkg_query("libssl3t64\t3.5.1-1\topenssl\n") == [["openssl", "3.5.1-1"]]
    assert clean_text("<script>alert(1)</script>ok\x00 &amp; more", 80) == "alert(1) ok & more"

    # Debian list sample: only our packages/releases, unimportant and wrong release dropped
    deb_obj = {
        "openssl": {
            "CVE-2026-1111": {
                "description": "<b>overflow</b> in OpenSSL",
                "releases": {
                    "trixie": {"status": "resolved", "fixed_version": "3.0.13-1ubuntu1", "urgency": "high"},
                    "bookworm": {"status": "open", "urgency": "low"},
                },
            },
            "CVE-2026-3333": {
                "description": "no fix yet",
                "releases": {"trixie": {"status": "open", "urgency": "medium"}},
            },
            "CVE-2026-4444": {
                "description": "ignored one",
                "releases": {"trixie": {"status": "open", "urgency": "unimportant"}},
            },
            "CVE-2026-7777": {
                "description": "no DSA yet",
                "releases": {
                    "trixie": {
                        "status": "open",
                        "urgency": "medium",
                        "nodsa": "Minor issue, fix later",
                        "nodsa_reason": "postponed",
                    }
                },
            },
            "CVE-2026-8888": {
                "description": "still checking",
                "releases": {"trixie": {"status": "undetermined", "urgency": "medium"}},
            },
            "CVE-2026-9999": {
                "description": "never affected",
                "releases": {"trixie": {"status": "resolved", "fixed_version": "0", "urgency": "high"}},
            },
        },
        "glibc": {
            "CVE-2026-5555": {
                "description": "library fix",
                "releases": {
                    "trixie": {"status": "resolved", "fixed_version": "2.41-12+deb13u2", "urgency": "medium"}
                },
            },
            "CVE-2026-5556": {
                "description": "old fixed long ago",
                "releases": {
                    "trixie": {"status": "resolved", "fixed_version": "2.41-1", "urgency": "medium"}
                },
            },
        },
        "linux": {
            "CVE-2026-6666": {
                "description": "kernel fix",
                "releases": {
                    "trixie": {"status": "resolved", "fixed_version": "6.12.85-1", "urgency": "high"}
                },
            }
        },
    }
    deb_json = tmp_path / "deb.json"
    deb_json.write_text(json.dumps(deb_obj))
    deb = parse_debian_json(str(deb_json), {"openssl", "glibc", "linux"}, {"trixie"})
    assert set(deb) == {"openssl", "glibc", "linux"}
    assert deb["openssl"]["CVE-2026-1111"]["description"] == "overflow in OpenSSL"
    assert deb["openssl"]["CVE-2026-1111"]["releases"] == {
        "trixie": {"status": "resolved", "fixed": "3.0.13-1ubuntu1", "urgency": "high"}
    }

    # Ubuntu OVAL sample (bz2): source and kernel comments, advisory priority, hostile text
    c1 = "openssl source package in noble, is affected and has been fixed (note: '3.0.13-1ubuntu1')."
    c2 = "curl source package in noble, is affected and has been fixed (note: '8.5.0-1ubuntu1')."
    c3 = "'linux' kernel in noble was vulnerable but has been fixed (note: '6.8.0-90.99')."
    oval_xml = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions>
<definition id="d1" class="patch" version="1"><metadata>
<title>USN-1-1 -- OpenSSL update</title>
<description>&lt;script&gt;x&lt;/script&gt;OpenSSL bad input. Update Instructions: sudo pro fix</description>
<reference source="CVE" ref_id="CVE-2026-1111" />
<advisory><severity>High</severity><cve priority="high">CVE-2026-1111</cve></advisory>
</metadata><criteria><criterion test_ref="t1" comment="%s" /></criteria></definition>
<definition id="d2" class="patch" version="1"><metadata>
<title>USN-2-1 -- curl update</title><description>curl minor</description>
<reference source="CVE" ref_id="CVE-2026-2222" />
<advisory><severity>Low</severity><cve priority="negligible">CVE-2026-2222</cve></advisory>
</metadata><criteria><criterion test_ref="t2" comment="%s" /></criteria></definition>
<definition id="d3" class="patch" version="1"><metadata>
<title>USN-3-1 -- Linux kernel</title><description>kernel bad</description>
<reference source="CVE" ref_id="CVE-2026-6666" />
<advisory><severity>Medium</severity><cve priority="medium">CVE-2026-6666</cve></advisory>
</metadata><criteria><criterion test_ref="t3" comment="%s" /></criteria></definition>
</definitions></oval_definitions>""" % (c1, c2, c3)
    oval = tmp_path / "noble.xml.bz2"
    oval.write_bytes(bz2.compress(oval_xml.encode()))
    ub = parse_ubuntu_oval(str(oval), "noble", {"openssl", "curl", "linux"})
    assert ub["openssl"]["CVE-2026-1111"] == {
        "fixed": "3.0.13-1ubuntu1",
        "description": "x OpenSSL bad input.",
        "severity": "high",
    }
    assert ub["curl"]["CVE-2026-2222"]["severity"] == "negligible"
    assert ub["linux"]["CVE-2026-6666"]["fixed"] == "6.8.0-90.99"

    # Ubuntu CVE OVAL: fixed plus needed/deferred/ignored, not-affected dropped; newer wording too
    needed = "openssl source package in noble is affected and needs fixing."
    deferred = (
        "curl source package in noble, is affected, but a decision has been made to defer addressing it."
    )
    ignored = (
        "nginx source package in noble: while related to the CVE in some way, "
        "a decision has been made to ignore this issue (note: 'end of life')."
    )
    unaffected = "zlib source package in noble, is related to the CVE in some way and is not affected."
    esm = "foo source package in esm-apps/noble, might be affected and may need fixing."
    fixed = "glibc source package in noble, is affected and has been fixed (note: '2.41-12+deb13u2')."
    cve_xml = (
        '<?xml version="1.0"?>'
        '<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions>'
        '<definition id="v1" class="vulnerability"><metadata>'
        "<title>CVE-2026-3001 on Ubuntu - medium</title>"
        "<description>OpenSSL needs a fix.</description>"
        '<reference source="CVE" ref_id="CVE-2026-3001" />'
        '<advisory><severity>Medium</severity><cve priority="medium">CVE-2026-3001</cve></advisory>'
        "</metadata><criteria>"
        '<criterion test_ref="t1" comment="%s" />'
        % needed
        + '<criterion test_ref="t2" comment="%s" />' % deferred
        + '<criterion test_ref="t3" comment="%s" />' % ignored
        + '<criterion test_ref="t4" comment="%s" />' % unaffected
        + '<criterion test_ref="t5" comment="%s" />' % esm
        + "</criteria></definition>"
        '<definition id="v2" class="vulnerability"><metadata><title>CVE-2026-3002</title>'
        "<description>Fixed glibc.</description>"
        '<reference source="CVE" ref_id="CVE-2026-3002" />'
        "<advisory><severity>High</severity></advisory></metadata><criteria>"
        '<criterion test_ref="t6" comment="%s" />'
        % fixed
        + "</criteria></definition></definitions></oval_definitions>"
    )
    cve_oval = tmp_path / "noble.cve.oval.xml.bz2"
    cve_oval.write_bytes(bz2.compress(cve_xml.encode()))
    ubc = parse_ubuntu_cve(str(cve_oval), "noble", {"openssl", "curl", "nginx", "zlib", "glibc"})
    assert ubc["openssl"]["CVE-2026-3001"]["status"] == "needed"
    assert not ubc["openssl"]["CVE-2026-3001"]["fixed"]
    assert ubc["curl"]["CVE-2026-3001"]["status"] == "deferred"
    assert ubc["nginx"]["CVE-2026-3001"]["status"] == "ignored"
    assert "zlib" not in ubc and "foo" not in ubc
    assert ubc["glibc"]["CVE-2026-3002"]["fixed"] == "2.41-12+deb13u2"
    # hostile XML entities are refused, not expanded
    hostile = tmp_path / "hostile.xml.bz2"
    hostile.write_bytes(bz2.compress(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "boom">]><x>&a;</x>'))
    try:
        parse_ubuntu_oval(str(hostile), "noble")
        raise AssertionError("DOCTYPE must be refused")
    except ch.FeedError:
        pass

    # CISA, EPSS and endoflife.date tiny samples
    cisa_path = tmp_path / "cisa.json"
    cisa_path.write_text(
        '{"vulnerabilities":[{"cveID":"CVE-2026-1111","vulnerabilityName":"<b>OpenSSL</b> bug",'
        '"dateAdded":"2026-12-01","knownRansomwareCampaignUse":"Known"}]}'
    )
    cisa = cf.parse_cisa(str(cisa_path))
    assert cisa["CVE-2026-1111"]["name"] == "OpenSSL bug"
    epss_path = tmp_path / "epss.csv.gz"
    with gzip.open(epss_path, "wt") as f:
        f.write("#model_version:v1,score_date:2026-12-22T12:00:00Z\n")
        f.write("cve,epss,percentile\nCVE-2026-1111,0.42,0.9\nCVE-2026-9999,0.01,0.1\n")
    scores, score_date = cf.parse_epss(str(epss_path), {"CVE-2026-1111"})
    assert scores == {"CVE-2026-1111": [0.42, 0.9]} and score_date.startswith("2026-12-22")
    eol_path = tmp_path / "debian-eol.json"
    eol_path.write_text(
        '{"result":{"releases":[{"name":"13","codename":"Trixie","label":"13 (Trixie)",'
        '"eolFrom":"2030-06-30","isEol":false}]}}'
    )
    eol_deb = cf.parse_eol_product(str(eol_path), "debian")
    assert eol_deb["releases"]["13"]["eol"] == "2030-06-30"

    # MSRC monthly sample: KB -> CVE for the build, hostile note stripped
    msrc = tmp_path / "msrc.json"
    msrc.write_text(
        '{"ProductTree":{"Branch":[{"Items":[{"ProductID":"p1",'
        '"CPE":"cpe:2.3:o:microsoft:windows_11_24H2:10.0.26100.10248:*:*:*:*:*:x64:*",'
        '"Value":"Windows 11 Version 24H2 for x64-based Systems"}]}]},'
        '"Vulnerability":[{"CVE":"CVE-2026-103566","Title":{"Value":"Hyper-V bug"},'
        '"Notes":[{"Title":"Description","Value":"<p>Stack overflow &amp; bad</p>"}],'
        '"ProductStatuses":[{"ProductID":["p1"],"Type":3}],'
        '"Threats":[{"Type":3,"ProductID":["p1"],"Description":{"Value":"Important"}}],'
        '"Remediations":[{"Type":2,"SubType":"Security Update","Description":{"Value":"5135566"},'
        '"FixedBuild":"10.0.26100.10248","ProductID":["p1"],"RestartRequired":{"Value":"Yes"}}]}]}'
    )
    msrc_data = parse_msrc_document(str(msrc), {"10.0.26100"})
    entry = msrc_data["10.0.26100"]["CVE-2026-103566"]
    assert entry["summary"] == "Stack overflow & bad" and entry["severity_label"] == "Important"
    assert entry["fixes"][0] == {
        "kb": "KB5135566",
        "fixed": "10.0.26100.10248",
        "subtype": "Security Update",
        "restart": True,
    }

    # Matching: waiting, no fix, restart (library and running kernel), unimportant apart, attacked/EPSS
    payload = {
        "host": {
            "os": "debian",
            "codename": "trixie",
            "os_version": "13 (trixie)",
            "booted_at": 50,
            "kernel_running": "6.12.38",
            "kernel_installed_newest": "6.12.117",
            "kernel_reboot_needed": True,
        },
        "installed": {
            "at": 100,
            "status_mtime": 100,
            "packages": [["openssl", "3.0.12-1"], ["glibc", "2.41-12+deb13u2"], ["linux", "6.12.117-1"]],
            "earlier": {"glibc": {"version": "2.41-12", "at": 90}},
        },
        "reboot": {"required": True, "packages": ["libc6"]},
    }
    srv_ctx = cmatch.server_context({"id": "h1", "name": "srv"}, {"ok": True, "ts": 100, "payload": payload})
    assert srv_ctx["installed_known"] and not srv_ctx["waiting_only"]
    lists = {
        "debian": {
            "key": "debian",
            "data": deb,
            "coverage": {
                "packages": ["docker-ce", "glibc", "linux", "openssl", "proxmox-kernel-6.8"],
                "releases": ["trixie"],
            },
        },
        "ubuntu": {
            "noble": {
                "key": "ubuntu:noble",
                "data": ub,
                "coverage": {"packages": ["curl", "nginx", "openssl"]},
            }
        },
        "windows": {"key": "windows", "data": msrc_data, "coverage": {"builds": ["10.0.26100"]}},
    }
    feeds = {"cisa": cisa, "epss": scores}
    servers, items = cmatch.match_all([srv_ctx], lists, feeds, {}, 100)
    by_cve = {r["cve"]: r for r in items}
    assert by_cve["CVE-2026-1111"]["state"] == "waiting"
    assert (
        by_cve["CVE-2026-1111"]["state_label"] == "an update is waiting"
        and by_cve["CVE-2026-1111"]["attacked"]
        and by_cve["CVE-2026-1111"]["epss"] == 0.42
        and by_cve["CVE-2026-1111"]["severity_label"] == "High"
    )
    assert (
        by_cve["CVE-2026-3333"]["state"] == "no_fix"
        and by_cve["CVE-2026-3333"]["state_label"] == "no fix from Debian yet"
    )
    assert by_cve["CVE-2026-5555"]["state"] == "restart"
    assert by_cve["CVE-2026-6666"]["state"] == "restart"
    assert "CVE-2026-5556" not in by_cve  # old CVE fixed long ago: not "fixed after a restart"
    assert by_cve["CVE-2026-7777"]["state_label"] == "Debian fixes this later or not at all"
    assert "Minor issue" in by_cve["CVE-2026-7777"]["note"]
    assert "CVE-2026-8888" not in by_cve and "CVE-2026-9999" not in by_cve
    assert "CVE-2026-4444" not in by_cve and servers[0]["totals"]["unimportant"] == 1
    assert servers[0]["totals"]["undetermined"] == 1
    assert items[0]["cve"] == "CVE-2026-1111"  # attacked first
    urgencies = ("unimportant", "medium")
    low, medium = ({"releases": {"trixie": {"status": "open", "urgency": u}}} for u in urgencies)
    split = {"openssl": {"CVE-2026-0001": low}, "glibc": {"CVE-2026-0001": medium}}
    rows, split_totals = cmatch.match_server(srv_ctx, {"debian": {"data": split}}, {}, 100)
    assert [r["package"] for r in rows] == ["glibc"] and split_totals["unimportant"] == 0
    assert servers[0]["totals"] == {
        "open": 5,
        "fixable": 1,
        "attacked": 1,
        "no_fix": 2,
        "restart": 2,
        "unimportant": 1,
        "undetermined": 1,
    }

    # Ubuntu match: negligible counted apart; waiting source package
    upayload = {
        "host": {"os": "ubuntu", "codename": "noble", "os_version": "24.04 LTS"},
        "installed": {"at": 100, "packages": [["openssl", "3.0.12-1"], ["curl", "8.0-1"]]},
        "reboot": {"required": False, "packages": []},
    }
    uctx = cmatch.server_context({"id": "h2", "name": "ubu"}, {"ok": True, "ts": 100, "payload": upayload})
    uservers, uitems = cmatch.match_all([uctx], lists, {"cisa": {}, "epss": {}}, {}, 100)
    assert [r["cve"] for r in uitems] == ["CVE-2026-1111"]
    assert uservers[0]["totals"]["unimportant"] == 1
    # Ubuntu CVE list: needed/deferred/ignored are no_fix rows with their own wording
    ubc_lists = {
        "debian": {},
        "ubuntu": {
            "noble": {
                "key": "ubuntu:noble",
                "data": ubc,
                "coverage": {"packages": ["curl", "nginx", "openssl"]},
            }
        },
        "windows": {},
    }
    uc2_payload = {
        "host": {"os": "ubuntu", "codename": "noble", "os_version": "24.04 LTS"},
        "installed": {
            "at": 100,
            "packages": [["openssl", "3.0.12-1"], ["curl", "8.0-1"], ["nginx", "1.24-1"]],
        },
        "reboot": {"required": False, "packages": []},
    }
    uctx2 = cmatch.server_context(
        {"id": "h2b", "name": "ubu2"}, {"ok": True, "ts": 100, "payload": uc2_payload}
    )
    u2servers, u2items = cmatch.match_all([uctx2], ubc_lists, {"cisa": {}, "epss": {}}, {}, 100)
    u2by = {r["package"]: r for r in u2items}
    assert u2by["openssl"]["state"] == "no_fix"
    assert u2by["openssl"]["state_label"] == "no fix from Ubuntu yet"
    assert u2by["curl"]["state"] == "no_fix" and "later or not at all" in u2by["curl"]["state_label"]
    assert u2by["nginx"]["state"] == "no_fix" and "will not fix" in u2by["nginx"]["state_label"]
    assert len(u2items) == 3 and u2servers[0]["totals"]["no_fix"] == 1

    # Windows match: fixed build newer than installed means waiting with KB
    wpayload = {
        "host": {"os": "windows", "os_version": "Windows 11 Pro 10.0.26100"},
        "windows": {"version": "10.0.26100", "edition": "Windows 11 Pro"},
    }
    wctx = cmatch.server_context(
        {"id": "w1", "name": "pc", "kind": "windows"}, {"ok": True, "ts": 100, "payload": wpayload}
    )
    wservers, witems = cmatch.match_all([wctx], lists, {"cisa": {}, "epss": {}}, {}, 100)
    assert witems[0]["cve"] == "CVE-2026-103566" and witems[0]["state"] == "waiting"
    assert "KB5135566" in witems[0]["fixed"]
    no_build_ctx = cmatch.server_context(
        {"id": "w2", "name": "oldapp", "kind": "windows"},
        {"ok": True, "ts": 100, "payload": {"host": {"os": "windows", "os_version": "Windows 11 Pro"}}},
    )
    nb_servers, _nb_items = cmatch.match_all([no_build_ctx], lists, {"cisa": {}, "epss": {}}, {}, 100)
    assert nb_servers[0]["error"] == "Update the OpsDesk app on this PC to check its CVEs"

    # Older agent: only waiting packages are matched, page must say so
    old_payload = {
        "host": {"os": "debian", "codename": "trixie"},
        "pending": {
            "packages": [{"name": "openssl", "source": "openssl", "current": "3.0.12-1", "new": "3.0.13-1"}]
        },
        "reboot": {"required": False, "packages": []},
    }
    octx = cmatch.server_context({"id": "h3", "name": "old"}, {"ok": True, "ts": 100, "payload": old_payload})
    assert octx["waiting_only"] and not octx["installed_known"]
    oservers, oitems = cmatch.match_all([octx], lists, {"cisa": {}, "epss": {}}, {}, 100)
    assert oservers[0]["waiting_only"] and {r["cve"] for r in oitems} == {
        "CVE-2026-1111",
        "CVE-2026-3333",
        "CVE-2026-7777",
    }

    # Uncovered kernels/packages from elsewhere are said once per server, not guessed
    u_payload = {
        "host": {
            "os": "debian",
            "codename": "trixie",
            "kernel_running": "6.8.12-1-pve",
            "kernel_installed_newest": "6.8.12-1-pve",
        },
        "installed": {
            "at": 100,
            "status_mtime": 100,
            "packages": [
                ["proxmox-kernel-6.8", "6.8.12-1"],
                ["docker-ce", "5:27.3.1-1~debian.12~bookworm"],
                ["openssl", "3.0.12-1"],
            ],
            "origins": {"docker-ce": "https://download.docker.com/linux/debian"},
        },
        "reboot": {"required": False, "packages": []},
    }
    uctx2 = cmatch.server_context(
        {"id": "h5", "name": "pvebox"}, {"ok": True, "ts": 100, "payload": u_payload}
    )
    uservers2, uitems2 = cmatch.match_all([uctx2], lists, {"cisa": {}, "epss": {}}, {}, 100)
    assert uservers2[0]["uncovered_kernel"] and "not covered by Debian's list" in uservers2[0]["not_covered"]
    assert uservers2[0]["uncovered_packages"] == 1 and "not covered: 1 package" in uservers2[0]["not_covered"]
    assert all(r["package"] != "proxmox-kernel-6.8" for r in uitems2)
    assert any(r["cve"] == "CVE-2026-1111" for r in uitems2)

    # The installed list is stored once per server, never inside every snapshot row,
    # and the earlier version before a change is kept for restart matching.
    from opsdesk.patching_store import PatchStore

    store = PatchStore(tmp_path / "installed.db")
    store.record_snapshot(
        "h",
        {"installed": {"at": 10, "status_mtime": 10, "packages": [["openssl", "1.0"], ["linux", "6.1"]]}},
        now=10,
    )
    assert "installed" not in store.latest_snapshot("h")["payload"]
    first_row = store.installed_row("h")
    assert first_row and first_row["packages"] == [["linux", "6.1"], ["openssl", "1.0"]]
    store.record_snapshot(
        "h",
        {"installed": {"at": 20, "status_mtime": 20, "packages": [["openssl", "2.0"], ["linux", "6.2"]]}},
        now=20,
    )
    assert "installed" not in store.latest_snapshot("h")["payload"]
    second_row = store.installed_row("h")
    assert second_row and second_row["earlier"]["openssl"] == {"version": "1.0", "at": 10}
    assert second_row["earlier"]["linux"] == {"version": "6.1", "at": 10}
    store.close()

    # Digest without list: OpsDesk with no stored list asks for the full list even though the
    # server's own sent-digest cache is unchanged; the server answers with the packages.
    status_file = tmp_path / "dpkg-status"
    status_file.write_text("")
    cache_file = tmp_path / "installed-cache.json"
    monkeypatch.setattr(hmod, "DPKG_STATUS", str(status_file))
    monkeypatch.setattr(hmod, "PATCH_INSTALLED_CACHE", str(cache_file))
    monkeypatch.setattr(
        hmod,
        "run",
        lambda *_a, **_k: types.SimpleNamespace(
            returncode=0, stdout="openssl\tinstalled\topenssl\t3.5.1-1\n", stderr=""
        ),
    )
    first_inst = hmod.patch_installed_for_payload(100)
    assert first_inst["packages"] == [["openssl", "3.5.1-1"]]
    second_inst = hmod.patch_installed_for_payload(100)
    assert second_inst.get("unchanged") and "packages" not in second_inst  # server cache unchanged
    lost_inst = hmod.patch_installed_for_payload(100, have_digest="")  # OpsDesk has no list
    assert lost_inst["packages"] == [["openssl", "3.5.1-1"]] and not lost_inst.get("error")
    same_inst = hmod.patch_installed_for_payload(100, have_digest=first_inst["digest"])
    assert same_inst.get("unchanged") and "packages" not in same_inst

    # Failed server: nothing is shown as fine
    fctx = cmatch.server_context(
        {"id": "h4", "name": "down"}, {"ok": False, "ts": 100, "error": "connection timed out", "payload": {}}
    )
    fservers, fitems = cmatch.match_all([fctx], lists, {"cisa": {}, "epss": {}}, {}, 100)
    assert not fservers[0]["ok"] and "timed out" in fservers[0]["error"] and fitems == []

    # List broken: the last good copy stays with its age and the error is recorded
    cfg = Config(root=ROOT, state=str(tmp_path / "state"), backend="system")
    service = cm.CvesService(cfg, type("Clock", (), {"time": lambda self: 100})())
    calls = {"n": 0}

    def fake_download(url, dest, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            with open(dest, "w") as f:
                f.write(cisa_path.read_text())
            return {"status": "ok", "etag": '"v1"', "last_modified": "", "size": 10}
        raise ch.FeedError("HTTP 503")

    monkeypatch.setattr(cstore, "download_to_file", fake_download)
    first = service._run_feed("cisa", "https://www.cisa.gov/x", 1024, cf.parse_cisa, "application/json", 100)
    assert first["at"] == 100 and first["data"]["CVE-2026-1111"]
    second = service._run_feed("cisa", "https://www.cisa.gov/x", 1024, cf.parse_cisa, "application/json", 200)
    assert second["at"] == 100 and second["failed_at"] == 200 and "503" in second["error"]
    assert second["data"]["CVE-2026-1111"]["name"] == "OpenSSL bug"

    # Lists remember what they were filtered for: a server whose packages arrive later is never
    # shown clean, so the next refresh downloads the full list instead of trusting a 304.
    from pathlib import Path

    from opsdesk.patching_store import PatchStore

    scen_state = tmp_path / "cves-scenario-state"
    cfg2 = Config(root=ROOT, state=str(scen_state), backend="system")
    pstore = PatchStore(tmp_path / "cves-scenario.db")
    local = pstore.ensure_local("This server", now=50)
    pstore.record_snapshot(
        local["id"],
        {
            "host": {"os": "wolfi"},
            "supported": False,
            "unsupported_reason": "OpsDesk runs in Docker here and cannot update the server underneath.",
        },
        now=50,
    )
    host = pstore.add_remote_host("srv", "10.0.0.2", "root", "", "", "", now=50)
    hid = host["id"]

    def deb_snap(packages, at):
        pstore.record_snapshot(
            hid,
            {
                "host": {"os": "debian", "codename": "trixie", "os_version": "13 (trixie)"},
                "installed": {"at": at, "status_mtime": at, "packages": packages},
                "reboot": {"required": False, "packages": []},
            },
            now=at,
        )

    deb_snap([], 10)
    deb_downloads = []
    copies = {
        "security-tracker.debian.org": (deb_json, '"deb-1"'),
        "www.cisa.gov": (cisa_path, '"cisa-1"'),
        "endoflife.date": (eol_path, '"eol-1"'),
        "epss.empiricalsecurity.com": (epss_path, '"epss-1"'),
    }

    def scenario_download(url, dest, **kw):
        meta = kw.get("meta") or {}
        if "security-tracker.debian.org" in url:
            deb_downloads.append(dict(meta))
        source, etag = next(
            (pair for hostpart, pair in copies.items() if hostpart in url),
            (None, ""),
        )
        if source is None:
            raise AssertionError("unexpected CVE URL: " + url)
        if meta.get("etag"):
            return {
                "status": "not_modified",
                "etag": meta.get("etag", ""),
                "last_modified": meta.get("last_modified", ""),
                "size": 0,
            }
        Path(dest).write_bytes(source.read_bytes())
        return {"status": "ok", "etag": etag, "last_modified": "", "size": source.stat().st_size}

    monkeypatch.setattr(cstore, "download_to_file", scenario_download)
    tick = {"t": 100}
    svc2 = cm.CvesService(
        cfg2, type("Clock", (), {"time": lambda self: tick["t"]})(), backend="system", store=pstore
    )
    svc2.refresh(now=100)
    first_feed = svc2._read_feed("debian")
    assert first_feed["coverage"] == {"packages": [], "releases": ["trixie"]}
    assert deb_downloads == [{}]
    local_srv = next(s for s in svc2.query()["servers"] if s["host_id"] == "local")
    assert local_srv["error"] == "To check it, add it as a server"

    # Packages arrive: until the list is fetched again the server is unknown, never clean.
    deb_snap([["openssl", "3.0.12-1"]], 20)
    svc2.rematch(now=110)
    before = svc2.query()
    deb_srv = next(s for s in before["servers"] if s["host_id"] == hid)
    assert deb_srv["not_checked"] and deb_srv["error"] == "CVEs not checked yet"
    assert before["items"] == []
    assert Path(svc2.due_path).exists()
    skipped = svc2.refresh_due(now=200)
    assert skipped.get("skipped") and skipped.get("reason") == "waiting"
    assert deb_downloads == [{}]  # skipped without downloading

    # The background job retries after an hour; the stored list does not cover openssl, so
    # the download is full (no If-None-Match) and the CVE appears.
    svc2.refresh_due(now=3700)
    after = svc2.query()
    assert any(r["cve"] == "CVE-2026-1111" for r in after["items"])
    assert deb_downloads[-1] == {}
    assert "openssl" in svc2._read_feed("debian")["coverage"]["packages"]
    assert not Path(svc2.due_path).exists()

    # A new package installed between refreshes: known CVEs stay, missing packages are counted.
    deb_snap([["openssl", "3.0.12-1"], ["curl", "8.0-1"]], 3800)
    svc2.rematch(now=3810)
    partial = svc2.query()
    deb_srv = next(s for s in partial["servers"] if s["host_id"] == hid)
    assert not deb_srv["not_checked"] and not deb_srv["error"]
    assert deb_srv["not_checked_packages"] == 1
    assert "1 package not checked yet" in deb_srv["not_covered"]
    assert any(r["cve"] == "CVE-2026-1111" for r in partial["items"])
    assert Path(svc2.due_path).exists()
    svc2.refresh_due(now=8000)
    assert not Path(svc2.due_path).exists()

    # A list stored by the released version (no coverage record) covers nothing: the server
    # is unknown, and the next refresh downloads the full list even though it has an ETag.
    old_feed = svc2._read_feed("debian")
    old_feed.pop("coverage", None)
    svc2._write_json(svc2.feeds.path("debian"), old_feed)
    svc2.rematch(now=8100)
    old = svc2.query()
    deb_srv = next(s for s in old["servers"] if s["host_id"] == hid)
    assert deb_srv["not_checked"] and deb_srv["error"] == "CVEs not checked yet"
    assert old["items"] == []
    calls_before = len(deb_downloads)
    svc2.refresh_due(now=11700)
    assert len(deb_downloads) == calls_before + 1 and deb_downloads[-1] == {}
    assert any(r["cve"] == "CVE-2026-1111" for r in svc2.query()["items"])
    assert "coverage" in svc2._read_feed("debian")
    pstore.close()
    # only https and allowed hosts
    for bad in ("http://www.cisa.gov/x", "https://evil.example/x", "https://endoflife.date:8443/x"):
        try:
            ch.validate_url(bad)
            raise AssertionError("bad URL accepted: " + bad)
        except ch.FeedError:
            pass


# ------------------------------------------------ 1. Parsers, policy validation/rendering & Adopt conversion
def test_patch_parsers_policy_and_adopt(tmp_path, monkeypatch):
    # Debian & Ubuntu simulation parsing, security detection, holds, kernels, UUA logs, digest & mode filter
    deb = pm.patch_parse_simulation(DEBIAN_SIM, "debian")
    pkgs = {p["name"]: p for p in deb["packages"]}
    assert set(pkgs) == {"libc6", "openssl", "curl", "libssl3t64"}
    assert (
        pkgs["openssl"]["security"] is True
        and pkgs["curl"]["security"] is False
        and pkgs["libssl3t64"]["current"] == ""
    )
    assert pkgs["openssl"]["changelog"] == "https://tracker.debian.org/pkg/openssl"
    assert deb["removals"] == [
        {"name": "linux-image-6.12.37+rpt-rpi-2712", "current": "6.12.37+rpt-rpi-2712"}
    ]

    ubu = {p["name"]: p for p in pm.patch_parse_simulation(UBUNTU_SIM, "ubuntu")["packages"]}
    assert (
        ubu["openssl"]["security"] is True
        and ubu["git"]["security"] is False
        and ubu["openssl"]["changelog"] == ""
    )

    assert pm.patch_is_security("Debian-Security:stable-security", "debian")
    assert pm.patch_is_security("Ubuntu:26.04/resolute-security", "ubuntu")
    assert not pm.patch_is_security("Debian:stable-updates", "debian") and not pm.patch_is_security(
        "", "debian"
    )
    assert pm.patch_parse_holds("docker-ce\ncontainerd.io\n\n") == ["docker-ce", "containerd.io"]
    assert (
        pm.patch_parse_reboot_pkgs("libc6\nopenssl\n") == ["libc6", "openssl"]
        and pm.patch_parse_reboot_pkgs("") == []
    )
    assert (
        pm.patch_newest_kernel(["vmlinuz-6.12.38+rpt-rpi-2712", "vmlinuz-6.8.0-90-generic", "vmlinuz-6.12.9"])
        == "6.12.38+rpt-rpi-2712"
    )
    assert pm.patch_newest_kernel([]) == ""

    uua_ok = (
        "2026-12-10 03:00:01,111 INFO Starting unattended upgrades script\n"
        "2026-12-10 03:00:05,222 INFO Packages that will be upgraded: libc6 openssl\n"
        "2026-12-10 03:01:00,333 INFO All packages are up-to-date\n"
    )
    uua_fail = (
        "2026-12-11 03:00:01,111 INFO Starting unattended upgrades script\n"
        "2026-12-11 03:00:09,222 ERROR Failed\n"
    )
    assert (
        pm.patch_parse_uua_log(uua_ok)["packages_changed"] == 2
        and pm.patch_parse_uua_log(uua_fail)["result"] == "failed"
    )
    assert pm.patch_parse_uua_log("") == {}

    d1 = pm.patch_dryrun_digest(deb["packages"], deb["removals"])
    assert d1 == pm.patch_dryrun_digest(list(reversed(deb["packages"])), deb["removals"]) and len(d1) == 64
    assert [p["name"] for p in pm.patch_filter_mode(deb, "security")] == ["libc6", "openssl", "libssl3t64"]
    assert len(pm.patch_filter_mode(deb, "all")) == 4

    # Policy defaults, validation refusals, apt/timer/stack rendering, timezone next_window_start & Adopt
    p = pm.patch_validate_policy({})
    assert (
        p["os_updates"] == "all"
        and p["auto_reboot"] == "never"
        and p["window"] == {"start": "03:00", "end": "05:00"}
    )
    for bad in (
        {"os_updates": "sometimes"},
        {"window": {"start": "25:00", "end": "26:00"}},
        {"window": {"start": "05:00", "end": "03:00"}},
        {"auto_reboot": "weekday:funday"},
        {"auto_reboot": "weekday"},
        {"excluded_packages": ["Bad Name"]},
        {"notify": {"mode": "topic", "topic": ""}},
        {"notify": {"security_stale_days": "soon"}},
    ):
        with pytest.raises(ValueError):
            pm.patch_validate_policy(bad)

    sec_conf = pm.patch_render_apt_conf(
        {"os_updates": "security", "excluded_packages": ["docker-ce"]}, "debian"
    )
    assert (
        "origin=Debian,codename=${distro_codename}-security" in sec_conf
        and '"docker-ce";' in sec_conf
        and "-updates" not in sec_conf
    )
    assert "origin=Ubuntu,codename=${distro_codename}-updates" in pm.patch_render_apt_conf(
        {"os_updates": "all"}, "ubuntu"
    )
    assert "Origins-Pattern" not in pm.patch_render_apt_conf(
        {"os_updates": "off", "excluded_packages": ["docker-ce"]}, "debian"
    )
    assert 'Automatic-Reboot "true"' in pm.patch_render_apt_conf(
        {"auto_reboot": "window", "window": {"start": "04:30", "end": "06:00"}}, "debian"
    )
    assert "RandomizedDelaySec=2h" in pm.patch_render_timer_dropin(
        {"window": {"start": "03:00", "end": "05:00"}}
    )
    assert "RandomizedDelaySec=90min" in pm.patch_render_timer_dropin(
        {"window": {"start": "03:15", "end": "04:45"}}
    )

    svc_text, timer_text = pm.patch_render_stack_units({"stacks": {"mode": "auto", "interval_hours": 6}})
    assert "Requires=docker" not in svc_text and "OnUnitActiveSec=6h" in timer_text
    timers = pm.patch_parse_list_timers(
        "NEXT LEFT LAST PASSED UNIT ACTIVATES\n"
        "Sun 2026-12-13 03:00:00 UTC 5h left Sat apt-daily-upgrade.timer apt-daily-upgrade.service\n"
        "Sun 2026-12-13 07:30:00 UTC 9h left - - opsdesk-stack-update.timer opsdesk-stack-update.service\n"
    )
    assert timers["opsdesk-stack-update.timer"] > timers["apt-daily-upgrade.timer"] > 0

    now = int(datetime.datetime(2026, 6, 1, 2, 30, tzinfo=datetime.UTC).timestamp())
    pol = {"window": {"start": "03:00", "end": "05:00"}}
    assert pm.next_window_start(pol, now, 0) == int(
        datetime.datetime(2026, 6, 1, 3, 0, tzinfo=datetime.UTC).timestamp()
    )
    assert pm.next_window_start(pol, now, 7200) == int(
        datetime.datetime(2026, 6, 2, 1, 0, tzinfo=datetime.UTC).timestamp()
    )
    assert pm.host_offset({"host": {"utc_offset_secs": 7200}}) == 7200 and pm.host_offset({}) is None
    london = "Europe/London"
    dst_now = int(datetime.datetime(2026, 3, 28, 12, tzinfo=datetime.UTC).timestamp())
    assert pm.next_window_start(pol, dst_now, 0, london) == int(
        datetime.datetime(2026, 3, 29, 2, tzinfo=datetime.UTC).timestamp()
    )
    assert pm.host_zone({"host": {"timezone": london}}) == london

    # Adopt conversion (Debian handmade + Ubuntu real setup + absent)
    adopted = pm.patch_parse_handmade(
        {
            pm.HANDMADE_20AUTO: HAND_20,
            pm.HANDMADE_52KEEP: 'Unattended-Upgrade::AutocleanInterval "14";\n',
            pm.HANDMADE_DOCKER_SH: '#!/bin/sh\nROOT=/srv/stacks\nfor d in "$ROOT"/*/; do :; done\n',
            pm.HANDMADE_DOCKER_TIMER: "[Timer]\nOnUnitActiveSec=4h\n",
        },
        markers=["/srv/stacks/media"],
    )
    assert (
        adopted["present"]
        and adopted["policy"]["os_updates"] == "security"
        and adopted["policy"]["auto_reboot"] == "window"
    )
    assert adopted["policy"]["stacks"]["protected"] == ["/srv/stacks/media"] and any(
        "AutocleanInterval" in n for n in adopted["notes"]
    )
    assert pm.patch_parse_handmade({pm.HANDMADE_20AUTO: None})["present"] is False

    ubuntu_files = {
        pm.HANDMADE_20AUTO: 'APT::Periodic::Unattended-Upgrade "1";\n',
        "/etc/apt/apt.conf.d/50unattended-upgrades": (
            'Unattended-Upgrade::Allowed-Origins {\n\t"${distro_id}:${distro_codename}-security";\n'
            '//\t"${distro_id}:${distro_codename}-updates";\n};\n'
        ),
        "/etc/apt/apt.conf.d/52unattended-all-upgrades": (
            'Unattended-Upgrade::Origins-Pattern {\n\t"origin=*";\n};\n'
        ),
        pm.HANDMADE_DOCKER_SH: '#!/bin/sh\nROOT_ROOT="${ROOT_ROOT:-/opt/docker}"\n',
        pm.HANDMADE_DOCKER_TIMER: "[Timer]\nOnCalendar=*-*-* 00/4:30:00\n",
    }
    u_out = pm.patch_parse_handmade(ubuntu_files)
    assert u_out["policy"]["os_updates"] == "all" and u_out["policy"]["stacks"] == {
        "root": "/opt/docker",
        "interval_hours": 4,
    }
    del ubuntu_files["/etc/apt/apt.conf.d/52unattended-all-upgrades"]
    assert pm.patch_parse_handmade(ubuntu_files)["policy"]["os_updates"] == "security"
    _cves_checks(tmp_path, monkeypatch)


# ----------------------------------------------------- 2. Patching pages, actions & helper file/lock effects


# -------------------------------------------- 3. Patching alerts, insights roll-up & Docker stack strategies
def test_patch_alerts_insights_and_stack_strategies(app_mod, monkeypatch, capsys, tmp_path):
    now = int(time.time())
    # Alert titles, cooldown/resolve transitions, insights roll-up & health regressions
    assert (
        alertmod.make_message("patch_security_stale:local", "alert", "homeserver", "uk-vps")["title"]
        == "uk-vps: security updates pending too long"
    )
    assert (
        alertmod.make_message("patch_run_failed:h-1", "resolved", "homeserver", "nas")["title"]
        == "Resolved: nas: update run failed"
    )
    msgs, st = alertmod.evaluate(
        {"patch_reboot_stale:h1": (True, "uk-vps")}, {}, now, cooldown=3600, server_name="homeserver"
    )
    assert (
        len(msgs) == 1
        and alertmod.evaluate(
            {"patch_reboot_stale:h1": (True, "uk-vps")},
            st,
            now + 100,
            cooldown=3600,
            server_name="homeserver",
        )[0]
        == []
    )
    assert (
        len(
            alertmod.evaluate(
                {"patch_reboot_stale:h1": (True, "uk-vps")},
                st,
                now + 3700,
                cooldown=3600,
                server_name="homeserver",
            )[0]
        )
        == 1
    )
    assert (
        alertmod.evaluate(
            {"patch_reboot_stale:h1": (False, "uk-vps")},
            st,
            now + 3800,
            cooldown=3600,
            server_name="homeserver",
        )[0][0]["kind"]
        == "resolved"
    )

    hf = lambda **kw: {  # noqa: E731
        "id": "h1",
        "name": "uk-vps",
        "unsupported": False,
        "unsupported_reason": "",
        "reachable": True,
        "error": "",
        "security": 0,
        "reboot_required": False,
        "reboot_packages": [],
        "last_failed": False,
        "stacks_to_update": 0,
        **kw,
    }
    got = {
        (f["id"], f["severity"])
        for f in ins.check_patching(
            {
                "patch_hosts": [
                    hf(security=2),
                    hf(id="h2", name="h", reboot_required=True),
                    hf(id="h3", reachable=False),
                    hf(id="h4", stacks_to_update=2),
                ]
            },
            now,
        )
    }
    assert {
        ("patch-h1:security", "warning"),
        ("patch-h2:reboot", "warning"),
        ("patch-h3:unreachable", "warning"),
        ("patch-h4:stacks", "info"),
    } <= got
    assert [
        f["severity"]
        for f in ins.check_patching({"patch_hosts": [hf(security=1, reboot_required=True)]}, now)
        if f["id"].endswith(":security")
    ] == ["critical"]
    assert hmod.patch_health_regressions(
        {"failed_units": ["a.service"], "unhealthy_containers": ["web"]},
        {"failed_units": ["a.service", "b.service"], "unhealthy_containers": ["web", "db"]},
    ) == {"units": ["b.service"], "containers": ["db"]}

    # Drives: what smartctl, mdstat and zpool say becomes a verdict, and only a growing problem is said again
    ata: dict[str, Any] = {
        "model_name": "WDC WD40EFRX", "smart_status": {"passed": True}, "temperature": {"current": 56},
        "ata_smart_attributes": {"table": [
            {"id": 5, "name": "Reallocated_Sector_Ct", "raw": {"value": 8}},
            {"id": 194, "name": "Temperature_Celsius", "raw": {"value": 0x1600000038}},
            {"id": 197, "name": "Current_Pending_Sector", "raw": {"value": 0}}]},
    }  # fmt: skip
    disk = lambda: {"dev": "sda", "model": "x", "size": 1, "kind": "HDD"}  # noqa: E731
    d = hmod.drive_judge(disk(), ata)
    assert (d["tone"], d["problems"]) == (
        "warn",
        ["8 damaged sectors were replaced by spares", "it is hot: 56 °C"],
    )
    ata["temperature"]["current"] = 52
    assert not hmod.drive_judge(disk(), ata)["hot"] and hmod.drive_judge(disk(), ata, was_hot=True)["hot"]
    ata["smart_status"]["passed"] = False
    assert hmod.drive_judge(disk(), ata)["tone"] == "bad"
    nvme = {"smart_status": {"passed": True}, "nvme_smart_health_information_log": {
        "critical_warning": 4, "percentage_used": 95, "media_errors": 0}}  # fmt: skip
    d = hmod.drive_judge({**disk(), "kind": "NVMe"}, nvme)
    assert (d["tone"], d["life"]) == ("bad", 5) and "no longer reliable" in d["problems"][0]
    md = hmod.parse_mdstat(
        "Personalities : [raid1]\nmd0 : active raid1 sdb1[1] sda1[0]\n      976630464 blocks [2/2] [UU]\n\n"
        "md1 : active raid1 sdb2[2] sda2[0]\n      97663 blocks [2/1] [U_]\n"
        "      [=>....]  recovery = 12.6% (1/9) finish=1.0min\n\nunused devices: <none>\n"
    )
    assert [(m["name"], m["tone"]) for m in md] == [("md0", "ok"), ("md1", "bad")]
    assert md[1]["detail"] == "1 of 2 disks missing, rebuilding 12.6%"
    assert [z["tone"] for z in hmod.parse_zpools("tank\tONLINE\t61%\nold\tDEGRADED\t10%\n")] == ["ok", "bad"]
    assert hmod.parse_btrfs_errors("[/dev/sda].write_io_errs    3\n[/dev/sda].read_io_errs     0\n") == 3
    worn = lambda n: {"tool": True, "pools": [], "drives": [  # noqa: E731
        {**disk(), "tone": "warn", "problems": ["%d sectors can't be read reliably" % n]}]}  # fmt: skip
    marks = [drivemod.troubles(worn(n))[0]["mark"] for n in (20, 24, 90)]
    assert marks[0] == marks[1] != marks[2]
    found = ins.check_patching({"patch_hosts": [hf(drives=worn(3))]}, now)[0]
    assert (found["severity"], found["title"]) == ("warning", "uk-vps: drive sda has a problem")
    # a reached data cap stays said when the server check runs in between
    caps = alertmod.evaluate({"usage_cap_80:2026-12:phone": (True, "phone")}, {}, now)[1]
    assert "usage_cap_80:2026-12:phone" in alertmod.evaluate({}, caps, now, caps=False)[1]

    # Containers: a crash is told apart from a stop, OpsDesk's own is marked, and logs lose their colours
    rows = hmod.parse_containers(
        "web\tnginx\trunning\tUp 2 hours (healthy)\t0.0.0.0:8080->80/tcp, :::8080->80/tcp\tx\tsite\tweb\t\n"
        "db\tpg\texited\tExited (1) 3 hours ago\t\tx\t\t\t\n"
        "job\trestic\texited\tExited (143) 1 day ago\t\tx\t\t\t\n"
        "api\tapi\trunning\tUp 1 hour (unhealthy)\t\tx\t\t\t\n"
        "opsdesk\to\trunning\tUp 1 hour\t\tx\t\t\tOpsDesk VPN\n"
    )
    assert [(c["word"], c["tone"], c["own"]) for c in rows] == [
        ("running", "ok", False), ("crashed", "bad", False), ("stopped", "idle", False),
        ("unhealthy", "bad", False), ("running", "ok", True)]  # fmt: skip
    assert rows[0]["ports"] == ["8080"] and rows[0]["stack"] == "site"
    seen = "127.0.0.1:81->81/tcp, 0.0.0.0:53->53/udp, [::]:443->443/tcp, 10.0.0.2:90->90/tcp, 6000/tcp"
    assert hmod.open_ports(seen) == [90, 443] and rows[0]["open"] == [8080]
    raw = b"2026-12-22T10:00:01.000000001Z \x1b[31mold\x1b[0m\n2026-12-22T10:00:02.000000001Z new\n"
    assert hmod.container_log_lines(raw)[0][1] == "old"
    assert [x[1] for x in hmod.container_log_lines(raw, "2026-12-22T10:00:01.000000001Z")] == ["new"]

    # Service evaluate_alerts, topic fallback & same-second run summary
    svc = app_mod.container.patching
    sent = []

    def _send_patch_alert(settings, msg):
        sent.append(msg)
        return [{"destination": "x", "ok": True, "detail": "sent"}]

    monkeypatch.setattr(alertmod, "send_to_destinations", _send_patch_alert)
    host = svc.ensure_local()
    payload = pm.demo_status_payload(now)
    payload["pending"]["pending_since_security"] = now - 10 * 86400
    payload["drives"] = worn(24)
    svc.store.record_snapshot(host["id"], payload, now=now)
    svc.store.record_run(host["id"], "os", "security", "failed", summary="boom", now=now)
    svc.evaluate_alerts()
    assert {"patch_run_failed:local", "patch_security_stale:local"} <= {m["key"] for m in sent}
    assert "24 sectors" in next(m["message"] for m in sent if m["key"].startswith("patch_drive:drive-sda"))
    sent.clear()
    svc.evaluate_alerts()
    assert not [m for m in sent if m["key"].startswith("patch_run_failed")]

    pol = svc.policy_of(host)
    pol["notify"] = {
        "mode": "topic",
        "topic": "patchings",
        "summary": True,
        "security_stale_days": 3,
        "reboot_stale_days": 7,
    }
    pid = svc.store.save_policy(pol, now, host["policy_id"])
    svc.store.set_host_policy(host["id"], pid, now=now)
    host = svc.store.get_host(host["id"])
    s_off = alertmod.default_settings()
    s_off["ntfy"]["enabled"] = False
    sent.clear()
    svc._deliver(
        s_off, {"key": "patch_run_failed:local", "kind": "alert", "title": "t", "message": "m"}, host
    )
    assert len(sent) == 1

    monkeypatch.setattr(svc, "_now", lambda: now)
    svc.evaluate_alerts()
    sent.clear()
    svc.store.record_run(host["id"], "os", "security", "ok", summary="done", now=now)
    svc.evaluate_alerts()
    assert any(m["key"] == f"patch_summary:{host['id']}" for m in sent)
    sent.clear()
    svc.evaluate_alerts()
    assert not sent

    # Docker stack strategies: policy/timer, trouble parsing, unhealthy rollback, healthy/no-rollback,
    # scheduled notify/manual
    assert hmod.patch_validate_policy({"stacks": {"mode": "notify"}})["stacks"]["rollback"] is True
    assert hmod.patch_stacks_timer_needed({"mode": "notify"}) and not hmod.patch_stacks_timer_needed(
        {"mode": "manual", "per_stack": {"/x": "off"}}
    )
    rows = [
        {"Name": "web", "State": "running", "Health": "healthy"},
        {"Name": "db", "State": "restarting"},
        {"Name": "init", "State": "exited", "ExitCode": 0},
        {"Name": "job", "State": "exited", "ExitCode": 1},
        {"Name": "app", "State": "running", "Health": "starting"},
    ]
    assert hmod.patch_stack_trouble(json.dumps(rows)) == (["db", "job"], True)
    assert hmod.patch_stack_trouble("\n".join(json.dumps(r) for r in rows)) == (["db", "job"], True)

    class FakeDocker:
        def __init__(self, healthy, fail_up=False):
            self.healthy, self.calls, self.updated, self.fail_up = healthy, [], False, fail_up

        def __call__(self, cmd, timeout=0, **_):
            self.calls.append(cmd[1:])
            out = ""
            if cmd[1:3] == ["compose", "-f"] and "ps" in cmd:
                out = json.dumps(
                    [
                        {
                            "Name": "web",
                            "State": "restarting" if (self.updated and not self.healthy) else "running",
                        }
                    ]
                )
            elif cmd[1:3] == ["image", "inspect"] and "{{.Id}}" in cmd:
                out = "sha256:oldid"
            elif cmd[-1] == "--images":
                out = "img:1\n"
            if cmd[-2:] == ["up", "-d"]:
                if self.fail_up:
                    return types.SimpleNamespace(returncode=1, stdout="", stderr="port in use")
                self.updated = True
            return types.SimpleNamespace(returncode=0, stdout=out, stderr="")

    def run_update(healthy, req, before="sha256:a"):
        fail_up = bool(req.pop("fail_up", False))
        docker = FakeDocker(healthy, fail_up)
        st_obj = {
            "stacks": [
                {
                    "path": "/srv/stacks/web",
                    "protected": False,
                    "mode": req.pop("stack_mode", "auto"),
                    "images": [{"name": "img:1", "local_digest": before, "update_available": True}],
                }
            ]
        }
        digests = iter(["sha256:b"])
        with monkeypatch.context() as mp:
            mp.setattr(hmod, "run", docker)
            mp.setattr(hmod, "_patch_stacks_status", lambda _p: st_obj)
            mp.setattr(hmod, "_patch_input_json", lambda: req)
            mp.setattr(hmod, "_patch_compose_file", lambda d, known="": d + "/compose.yaml")
            mp.setattr(hmod, "_patch_local_digest", lambda _i: next(digests, "sha256:b"))
            hmod.cmd_stacks_update([])
        return docker, json.loads(capsys.readouterr().out)

    d_rb, o_rb = run_update(False, {"settle_seconds": 0})
    assert (
        o_rb["ok"] is False
        and o_rb["stacks"][0]["result"] == "rolled_back"
        and ["tag", "sha256:oldid", "img:1"] in d_rb.calls
    )
    d_up, o_up = run_update(False, {"settle_seconds": 0, "fail_up": True})
    assert o_up["stacks"][0]["result"] == "failed" and ["tag", "sha256:oldid", "img:1"] in d_up.calls
    assert run_update(True, {"settle_seconds": 0})[1]["stacks"][0]["result"] == "updated"
    assert run_update(True, {"settle_seconds": 0}, before="")[1]["stacks"][0]["result"] == "updated"
    d_nrb, o_nrb = run_update(False, {"rollback": False, "settle_seconds": 0})
    assert o_nrb["stacks"][0]["result"] == "updated" and not any(c[:1] == ["tag"] for c in d_nrb.calls)
    assert (
        run_update(True, {"scheduled": True, "stack_mode": "notify"})[1]["stacks"][0]["result"]
        == "update_available"
    )
    assert run_update(True, {"scheduled": True, "stack_mode": "manual"})[1]["stacks"] == []

    # the registry's remembered answer is asked again once another image is installed
    asked = []

    def registry(cmd, **_kw):
        asked.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout="Digest: sha256:%s\n" % ("b" * 64), stderr="")

    now, old, new = int(time.time()), "sha256:" + "a" * 64, "sha256:" + "b" * 64
    with monkeypatch.context() as mp:
        mp.setattr(hmod, "run", registry)
        mp.setattr(hmod, "PATCH_DIGEST_CACHE", str(tmp_path / "digests.json"))
        cache = {"img:1": {"digest": old, "checked_at": now}}
        assert hmod._patch_registry_digest("img:1", cache, old) == (old, now) and not asked
        assert hmod._patch_registry_digest("img:1", cache, new)[0] == new and len(asked) == 1
        cache["img:1"]["local"] = old  # an update that really waits is not asked about every time
        assert hmod._patch_registry_digest("img:1", cache, old)[0] == new and len(asked) == 1


# ---- carried over from main's tests/test_patch_policy.py: coverage the consolidation had dropped


# ---- carried over from main's tests/test_patch_parsers.py: coverage the consolidation had dropped


# ---- carried over from main's tests/test_patching.py: coverage the consolidation had dropped
