#!/usr/bin/env python3
"""
Product Matcher
===============
Decides whether a CVE affects a product in the customer's tech stack.

It tries three ways, best first:

1. exact    NVD's CPE data names the product (vendor:product), or names
            WordPress as the platform for a plugin (target_sw = wordpress).
2. kev      CISA KEV's vendor and product names match.
3. keyword  The description mentions the product. Used only when the CVE
            has no CPE data yet (NVD often hasn't analyzed new CVEs), so a
            CVE about Cisco that happens to mention "python" in passing no
            longer counts as a Python vulnerability.

Most WordPress CVEs are in plugins, and a site is only exposed if it runs
that plugin. When a business lists its plugins (wp_plugins), a plugin CVE
matches only if it names one of them. WordPress core always matches.
"""

import re
from dataclasses import dataclass, field

# Friendly name -> CPE vendor:product patterns. A trailing * matches any
# product that starts with the text before it (for example, every Windows
# version). Names are what a small business would recognise.
PRODUCT_CATALOG = {
    "WordPress": {"cpe": ["wordpress:wordpress"], "target_sw": ["wordpress"],
                  "kev": [("wordpress", "")], "keywords": ["wordpress"]},
    "Apache HTTP Server": {"cpe": ["apache:http_server"], "kev": [("apache", "http server")],
                           "keywords": ["apache http server", "apache httpd"]},
    "Apache Tomcat": {"cpe": ["apache:tomcat"], "kev": [("apache", "tomcat")], "keywords": ["tomcat"]},
    "Apache Log4j": {"cpe": ["apache:log4j"], "kev": [("apache", "log4j")], "keywords": ["log4j"]},
    "Nginx": {"cpe": ["f5:nginx*", "nginx:nginx*"], "kev": [("nginx", "")], "keywords": ["nginx"]},
    "MySQL": {"cpe": ["oracle:mysql*", "mysql:mysql"], "kev": [("oracle", "mysql")], "keywords": ["mysql"]},
    "PostgreSQL": {"cpe": ["postgresql:postgresql"], "kev": [("postgresql", "")], "keywords": ["postgresql"]},
    "PHP": {"cpe": ["php:php"], "kev": [("php", "")], "keywords": ["php "]},
    "Python": {"cpe": ["python:python", "python:cpython"], "kev": [("python", "")], "keywords": ["cpython"]},
    "Node.js": {"cpe": ["nodejs:node.js"], "kev": [("node.js", "")], "keywords": ["node.js"]},
    "OpenSSL": {"cpe": ["openssl:openssl"], "kev": [("openssl", "")], "keywords": ["openssl"]},
    "OpenSSH": {"cpe": ["openbsd:openssh"], "kev": [("openbsd", "openssh")], "keywords": ["openssh"]},
    "Linux": {"cpe": ["linux:linux_kernel", "canonical:ubuntu_linux", "debian:debian_linux",
                      "redhat:enterprise_linux*"],
              "kev": [("linux", "kernel")], "keywords": ["linux kernel"]},
    "Microsoft Windows": {"cpe": ["microsoft:windows_1*", "microsoft:windows_server*", "microsoft:windows"],
                          "kev": [("microsoft", "windows")], "keywords": ["microsoft windows"]},
    "Microsoft Exchange": {"cpe": ["microsoft:exchange_server"], "kev": [("microsoft", "exchange")],
                           "keywords": ["exchange server"]},
    "Microsoft Office": {"cpe": ["microsoft:office*", "microsoft:365_apps", "microsoft:word*",
                                 "microsoft:excel*", "microsoft:outlook*"],
                         "kev": [("microsoft", "office")], "keywords": ["microsoft office"]},
    "Microsoft SharePoint": {"cpe": ["microsoft:sharepoint*"], "kev": [("microsoft", "sharepoint")],
                             "keywords": ["sharepoint"]},
    "Google Chrome": {"cpe": ["google:chrome"], "kev": [("google", "chromium"), ("google", "chrome")],
                      "keywords": ["google chrome"]},
    "Microsoft Edge": {"cpe": ["microsoft:edge*"], "kev": [("microsoft", "edge")], "keywords": ["microsoft edge"]},
    "Mozilla Firefox": {"cpe": ["mozilla:firefox*"], "kev": [("mozilla", "firefox")], "keywords": ["firefox"]},
    "Adobe Acrobat Reader": {"cpe": ["adobe:acrobat*"], "kev": [("adobe", "acrobat")], "keywords": ["acrobat"]},
    "Java": {"cpe": ["oracle:jdk", "oracle:jre", "oracle:java_se"], "kev": [("oracle", "java")],
             "keywords": ["java se"]},
    "Fortinet FortiOS": {"cpe": ["fortinet:fortios", "fortinet:fortiproxy"], "kev": [("fortinet", "fortios")],
                         "keywords": ["fortios", "fortigate"]},
    "Cisco IOS XE": {"cpe": ["cisco:ios_xe"], "kev": [("cisco", "ios xe")], "keywords": ["ios xe"]},
    "Palo Alto PAN-OS": {"cpe": ["paloaltonetworks:pan-os"], "kev": [("palo alto networks", "pan-os")],
                         "keywords": ["pan-os"]},
    "SonicWall": {"cpe": ["sonicwall:sonicos", "sonicwall:sma*"], "kev": [("sonicwall", "")],
                  "keywords": ["sonicwall"]},
    "Ivanti Connect Secure": {"cpe": ["ivanti:connect_secure", "ivanti:policy_secure"],
                              "kev": [("ivanti", "connect secure")], "keywords": ["ivanti connect secure"]},
    "VMware ESXi": {"cpe": ["vmware:esxi"], "kev": [("vmware", "esxi")], "keywords": ["esxi"]},
    "Citrix NetScaler": {"cpe": ["citrix:netscaler*"], "kev": [("citrix", "netscaler")], "keywords": ["netscaler"]},
    "Atlassian Confluence": {"cpe": ["atlassian:confluence*"], "kev": [("atlassian", "confluence")],
                             "keywords": ["confluence"]},
    "Jenkins": {"cpe": ["jenkins:jenkins"], "kev": [("jenkins", "")], "keywords": ["jenkins"]},
    "GitLab": {"cpe": ["gitlab:gitlab"], "kev": [("gitlab", "")], "keywords": ["gitlab"]},
    "Drupal": {"cpe": ["drupal:drupal"], "kev": [("drupal", "")], "keywords": ["drupal"]},
    "Joomla": {"cpe": ["joomla:joomla*"], "kev": [("joomla", "")], "keywords": ["joomla"]},
    "Kubernetes": {"cpe": ["kubernetes:kubernetes"], "kev": [("kubernetes", "")], "keywords": ["kubernetes"]},
    "Synology DSM": {"cpe": ["synology:diskstation_manager*"], "kev": [("synology", "")],
                     "keywords": ["synology"]},
    "MOVEit Transfer": {"cpe": ["progress:moveit_transfer"], "kev": [("progress", "moveit")],
                        "keywords": ["moveit"]},
}

# Older profiles used short names; map them onto catalog entries.
ALIASES = {
    "apache": "Apache HTTP Server",
    "windows": "Microsoft Windows",
    "windows server": "Microsoft Windows",
    "exchange": "Microsoft Exchange",
    "office": "Microsoft Office",
    "chrome": "Google Chrome",
    "firefox": "Mozilla Firefox",
    "edge": "Microsoft Edge",
    "log4j": "Apache Log4j",
    "tomcat": "Apache Tomcat",
    "fortinet": "Fortinet FortiOS",
    "fortigate": "Fortinet FortiOS",
    "esxi": "VMware ESXi",
    "confluence": "Atlassian Confluence",
    "linux kernel": "Linux",
    "ubuntu": "Linux",
}


def canonical_name(name: str) -> str:
    """Return the catalog name for a stack item, or the item itself."""
    for key in PRODUCT_CATALOG:
        if key.lower() == name.strip().lower():
            return key
    return ALIASES.get(name.strip().lower(), name.strip())


def parse_cpe(cpe: str) -> dict:
    """Split a CPE 2.3 string into the fields we use."""
    parts = cpe.split(":")
    if len(parts) < 5 or parts[0] != "cpe":
        return {}
    pad = parts + ["*"] * (13 - len(parts))
    return {"part": pad[2], "vendor": pad[3], "product": pad[4], "target_sw": pad[10]}


def _pattern_matches(pattern: str, vendor: str, product: str) -> bool:
    p_vendor, _, p_product = pattern.partition(":")
    if p_vendor != vendor:
        return False
    if p_product.endswith("*"):
        return product.startswith(p_product[:-1])
    return product == p_product


@dataclass
class MatchResult:
    matched: list = field(default_factory=list)   # catalog names that matched
    match_type: str = "none"                       # exact, kev, keyword or none

    @property
    def is_match(self) -> bool:
        return bool(self.matched)


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def _is_wp_plugin_text(text: str) -> bool:
    t = text.lower()
    return "plugin for wordpress" in t or "wordpress plugin" in t or "theme for wordpress" in t


def _names_plugin(text: str, wp_plugins) -> bool:
    hay = f" {_norm(text)} "
    return any(f" {_norm(p)} " in hay for p in wp_plugins if _norm(p))


def match_threat(threat: dict, stack: list, wp_plugins=None) -> MatchResult:
    """Match one CVE against a list of stack names (and, optionally, WordPress plugins)."""
    names = [canonical_name(s) for s in stack]
    wp_plugins = [p for p in (wp_plugins or []) if p and p.strip()]
    cpes = [parse_cpe(c) for c in threat.get("affected_cpes") or []]
    cpes = [c for c in cpes if c]

    # 1. exact CPE match
    exact = []
    for name in names:
        entry = PRODUCT_CATALOG.get(name)
        if not entry:
            continue
        for c in cpes:
            if any(_pattern_matches(p, c["vendor"], c["product"]) for p in entry["cpe"]):
                exact.append(name)
                break
            if c["target_sw"] in entry.get("target_sw", []):
                # A WordPress plugin or theme: only counts if the business runs it
                if not wp_plugins or _names_plugin(c["product"].replace("_", " "), wp_plugins) or \
                   _names_plugin(threat.get("description") or "", wp_plugins):
                    exact.append(name)
                    break
    if exact:
        return MatchResult(exact, "exact")
    if cpes:
        # NVD has analyzed this CVE and none of our products are in it
        return MatchResult()

    # 2. CISA KEV vendor/product names
    vendor = (threat.get("vendor") or "").lower()
    product = (threat.get("product") or "").lower()
    if vendor or product:
        kev_hits = []
        for name in names:
            entry = PRODUCT_CATALOG.get(name)
            if not entry:
                continue
            for k_vendor, k_product in entry.get("kev", []):
                if k_vendor in vendor and (not k_product or k_product in product):
                    kev_hits.append(name)
                    break
        if kev_hits:
            return MatchResult(kev_hits, "kev")
        return MatchResult()

    # 3. keyword fallback, only when nothing better exists
    text = f" {threat.get('title') or ''} {threat.get('description') or ''} ".lower()
    words = []
    for name in names:
        entry = PRODUCT_CATALOG.get(name)
        keywords = entry["keywords"] if entry else [name.lower()]
        if any(re.search(r"(?<![a-z0-9])" + re.escape(k.strip()) + r"(?![a-z0-9])", text) for k in keywords):
            if name == "WordPress" and wp_plugins and _is_wp_plugin_text(text) \
               and not _names_plugin(text, wp_plugins):
                continue   # a plugin this business doesn't run
            words.append(name)
    return MatchResult(words, "keyword" if words else "none")
