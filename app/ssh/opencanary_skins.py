"""Skins: what a decoy service looks like from outside.

Three kinds, all offered in the same place (the Config tab, the templates,
the REST API) and each saying who it comes from:

- **Web pages of Honeypot Shelf** (`app/opencanary_skins/*.html`): sign-in
  pages of common devices for the HTTP and HTTPS services. OpenCanary only
  has the two it ships with, so ours are copied to the honeypot, into
  `SKINS_DIR`, by the same script that writes `opencanary.conf`: when the
  configuration is saved, and only the ones it uses.
- **What OpenCanary brings itself**: its web pages, its proxy page, its
  default banners.
- **Banners of Honeypot Shelf**: a service that is nothing but the text it
  introduces itself with (FTP, SSH, a plain TCP port...) needs no files,
  its skin is the values of a few settings. Choosing one fills the fields
  in, and each can still be changed.

How ours get used: OpenCanary looks a skin up with
`os.path.join(<its own folder>, "skin", <http.skin>)`, and an absolute path
wins such a join. So `http.skin` holds the full path, HTTP and HTTPS can
each have another skin (the documented `http.skindir` is one for both), and
nothing is written into OpenCanary's own package, which an upgrade replaces.
People and the API see the short name; `skin_name`/`skin_path` translate.

The pages imitate kinds of devices, not a maker: no names, no logos.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any, Literal

Source = Literal["opencanary", "honeypotshelf"]
SKINS_DIR = "/etc/opencanaryd/skins"
WEB_SKIN_KEYS = frozenset({"http.skin", "https.skin"})
_FILES = Path(__file__).resolve().parent.parent / "opencanary_skins"


@dataclass(frozen=True)
class Skin:
    key: str
    # `ConfigModule.key`s of the services that can wear it.
    modules: tuple[str, ...]
    source: Source
    # What choosing it sets, by the setting's name without the service's
    # prefix ("banner", not "ftp.banner").
    settings: dict[str, Any] = field(default_factory=dict, hash=False)
    # A proper name or a version, the same in every language. None: the page
    # has a translated name, `canary_skins.name.<key>`.
    label: str | None = None
    # Whose "not found" page it has, a folder of `_errors`; pages of ours only.
    errors: str = ""

    @property
    def has_files(self) -> bool:
        return bool(self.errors)


def _page(key: str, errors: str, banner: str) -> Skin:
    return Skin(key, ("http", "https"), "honeypotshelf", {"banner": banner}, errors=errors)


def _source(key: str) -> Source:
    """The one a service starts with is OpenCanary's own."""
    return "opencanary" if key == "default" else "honeypotshelf"


_TCP = ("tcpbanner", "tcpbanner_2", "tcpbanner_3", "tcpbanner_4")


def _tcp(key: str, label: str, port: int, hello: str = "", answer: str = "") -> Skin:
    """`\\r\\n` stays written out: OpenCanary turns it into the real thing,
    and a text field can't hold a line break."""
    return Skin(
        key,
        _TCP,
        "honeypotshelf",
        {"port": port, "initbanner": hello, "datareceivedbanner": answer},
        label=label,
    )


def _http_answer(status: str, server: str, body: str = "", kind: str = "text/html") -> str:
    headers = f"Server: {server}\\r\\n" if server else ""
    return (
        f"HTTP/1.1 {status}\\r\\n{headers}Content-Type: {kind}\\r\\n"
        f"Content-Length: {len(body)}\\r\\n\\r\\n{body}"
    )


_ELASTIC = (
    '{"name":"node-1","cluster_name":"logs","version":{"number":"7.17.9",'
    '"lucene_version":"8.11.1"},"tagline":"You Know, for Search"}'
)
_DOCKER = '{"message":"page not found"}'

SKINS: tuple[Skin, ...] = (
    # --- web pages -------------------------------------------------------
    Skin("nasLogin", ("http", "https"), "opencanary", {"banner": "nginx"}),
    Skin("basicLogin", ("http", "https"), "opencanary"),
    _page("routerLogin", "device", "httpd/2.0"),
    _page("firewallLogin", "device", "xxxxxxxx-xxxxx"),
    _page("cameraLogin", "device", "webserver"),
    _page("printerLogin", "device", "HP HTTP Server"),
    _page("webmailLogin", "apache", "Apache/2.4.62 (Debian)"),
    _page("intranetLogin", "iis", "Microsoft-IIS/10.0"),
    _page("wikiLogin", "apache", "Apache/2.4.62 (Debian)"),
    _page("databaseLogin", "apache", "Apache/2.4.58 (Ubuntu)"),
    _page("gitLogin", "nginx", "nginx"),
    _page("hypervisorLogin", "device", "pve-api-daemon/3.0"),
    _page("voipLogin", "apache", "Apache/2.4.62 (Debian)"),
    _page("scadaLogin", "device", "HMI-Web/1.0"),
    # --- the proxy's page ------------------------------------------------
    # OpenCanary also knows "ms-isa", which answers nothing: its code fails
    # on every request (0.9.10).
    Skin("squid", ("httpproxy",), "opencanary", {"skin": "squid"}, label="Squid 3.3.8"),
    # --- FTP -------------------------------------------------------------
    Skin(
        "ftp-default", ("ftp",), "opencanary", {"banner": "FTP server ready"}, "FTP server ready"
    ),
    Skin("ftp-vsftpd", ("ftp",), "honeypotshelf", {"banner": "(vsFTPd 3.0.5)"}, "vsftpd 3.0.5"),
    Skin(
        "ftp-iis",
        ("ftp",),
        "honeypotshelf",
        {"banner": "Microsoft FTP Service"},
        "Microsoft IIS FTP",
    ),
    Skin(
        "ftp-proftpd",
        ("ftp",),
        "honeypotshelf",
        {"banner": "ProFTPD Server (Debian) ready."},
        "ProFTPD (Debian)",
    ),
    Skin("ftp-nas", ("ftp",), "honeypotshelf", {"banner": "NAS FTP server ready."}, "NAS"),
    Skin(
        "ftp-jetdirect",
        ("ftp",),
        "honeypotshelf",
        {"banner": "JD FTP Server Ready."},
        "HP JetDirect",
    ),
    # --- SSH -------------------------------------------------------------
    *(
        Skin(f"ssh-{key}", ("ssh",), _source(key), {"version": version}, label)
        for key, version, label in (
            (
                "default",
                "SSH-2.0-OpenSSH_5.1p1 Debian-4",
                "OpenSSH 5.1 (Debian 5)",
            ),
            (
                "debian12",
                "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
                "OpenSSH 9.2 (Debian 12)",
            ),
            (
                "ubuntu2404",
                "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
                "OpenSSH 9.6 (Ubuntu 24.04)",
            ),
            ("rhel9", "SSH-2.0-OpenSSH_8.7", "OpenSSH 8.7 (RHEL 9)"),
            (
                "windows",
                "SSH-2.0-OpenSSH_for_Windows_8.1",
                "OpenSSH 8.1 (Windows)",
            ),
            ("nas", "SSH-2.0-OpenSSH_8.2", "OpenSSH 8.2 (NAS)"),
            (
                "dropbear",
                "SSH-2.0-dropbear_2020.81",
                "Dropbear 2020.81 (router, camera)",
            ),
            ("cisco", "SSH-2.0-Cisco-1.25", "Cisco IOS"),
            ("mikrotik", "SSH-2.0-ROSSSH", "MikroTik RouterOS"),
        )
    ),
    # --- Telnet (OpenCanary itself adds "User Access Verification") ------
    *(
        Skin(f"telnet-{key}", ("telnet",), _source(key), {"banner": banner}, label)
        for key, banner, label in (
            ("default", "", "Cisco IOS"),
            ("jetdirect", "HP JetDirect", "HP JetDirect"),
            ("router", "Wireless Router AX3000", "Router"),
            ("camera", "IPCamera login", "IP camera"),
            ("voip", "VoIP Gateway FXS/FXO 8 ports", "VoIP gateway"),
            (
                "plc",
                "Industrial Ethernet Switch - authorized personnel only",
                "Industrial switch",
            ),
        )
    ),
    # --- databases -------------------------------------------------------
    # OpenCanary accepts only MySQL versions starting with 3 to 6; that is
    # also how MariaDB introduces itself.
    *(
        Skin(f"mysql-{key}", ("mysql",), _source(key), {"banner": banner}, label)
        for key, banner, label in (
            ("default", "5.5.43-0ubuntu0.14.04.1", "MySQL 5.5 (Ubuntu 14.04)"),
            ("57", "5.7.44-log", "MySQL 5.7"),
            (
                "mariadb",
                "5.5.5-10.11.6-MariaDB-0+deb12u1",
                "MariaDB 10.11 (Debian 12)",
            ),
        )
    ),
    *(
        Skin(f"mssql-{version.lower()}", ("mssql",), "opencanary", {"version": version}, label)
        for version, label in (
            ("2008R2", "SQL Server 2008 R2"),
            ("2012", "SQL Server 2012"),
            ("2014", "SQL Server 2014"),
        )
    ),
    *(
        Skin(
            f"mongodb-{key}",
            ("mongodb",),
            _source(key),
            {"version": version},
            f"MongoDB {version}",
        )
        for key, version in (
            ("default", "4.4.6"),
            ("6", "6.0.16"),
            ("7", "7.0.14"),
        )
    ),
    # --- a plain TCP port ------------------------------------------------
    _tcp(
        "tcp-smtp",
        "SMTP: Postfix",
        25,
        "220 mail ESMTP Postfix (Debian/GNU)\\r\\n",
        "502 5.5.2 Error: command not recognized\\r\\n",
    ),
    _tcp(
        "tcp-exchange",
        "SMTP: Microsoft Exchange",
        25,
        "220 MAIL01 Microsoft ESMTP MAIL Service ready\\r\\n",
        "500 5.3.3 Unrecognized command\\r\\n",
    ),
    _tcp(
        "tcp-submission",
        "SMTP submission: Postfix",
        587,
        "220 mail ESMTP Postfix (Debian/GNU)\\r\\n",
        "530 5.7.0 Must issue a STARTTLS command first\\r\\n",
    ),
    _tcp(
        "tcp-pop3",
        "POP3: Dovecot",
        110,
        "+OK Dovecot (Debian) ready.\\r\\n",
        "-ERR Unknown command.\\r\\n",
    ),
    _tcp(
        "tcp-imap",
        "IMAP: Dovecot",
        143,
        "* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS ID ENABLE IDLE STARTTLS"
        " AUTH=PLAIN] Dovecot (Debian) ready.\\r\\n",
        "* BAD Error in IMAP command received by server.\\r\\n",
    ),
    _tcp(
        "tcp-rtsp",
        "RTSP: IP camera",
        554,
        "",
        'RTSP/1.0 401 Unauthorized\\r\\nCSeq: 1\\r\\nWWW-Authenticate: Digest realm="IP Camera",'
        ' nonce="6d1f0c2ab8e94c57"\\r\\n\\r\\n',
    ),
    _tcp("tcp-jetdirect", "Raw printing (JetDirect)", 9100),
    _tcp("tcp-modbus", "Modbus/TCP", 502),
    _tcp("tcp-s7", "Siemens S7 (ISO-TSAP)", 102),
    _tcp(
        "tcp-vmauth",
        "VMware authentication daemon",
        902,
        "220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP,"
        " MKSDisplayProtocol:VNC , , NFCSSL supported/t\\r\\n",
        "530 Please login with USER and PASS.\\r\\n",
    ),
    _tcp(
        "tcp-winrm",
        "WinRM",
        5985,
        "",
        _http_answer("404 Not Found", "Microsoft-HTTPAPI/2.0"),
    ),
    _tcp(
        "tcp-docker",
        "Docker API",
        2375,
        "",
        _http_answer("404 Not Found", "Docker/24.0.7 (linux)", _DOCKER, "application/json"),
    ),
    _tcp(
        "tcp-elasticsearch",
        "Elasticsearch",
        9200,
        "",
        _http_answer("200 OK", "", _ELASTIC, "application/json"),
    ),
    _tcp("tcp-memcached", "Memcached", 11211, "", "ERROR\\r\\n"),
)

_BY_KEY = {skin.key: skin for skin in SKINS}
WEB_PAGES = tuple(skin for skin in SKINS if "http" in skin.modules)
_OUR_PATH = re.compile(rf"{re.escape(SKINS_DIR)}/(\w+)/?")


def skins_for(module_key: str) -> list[Skin]:
    """Those `module_key` can wear, OpenCanary's own first."""
    return [
        skin
        for source in ("opencanary", "honeypotshelf")
        for skin in SKINS
        if skin.source == source and module_key in skin.modules
    ]


def skin_name(value: object) -> str:
    """`http.skin` as people see it: ours by its short name, anything else
    (OpenCanary's own, one somebody made by hand) as it is written."""
    text = str(value or "")
    match = _OUR_PATH.fullmatch(text)
    return match[1] if match and match[1] in _BY_KEY else text


def skin_path(value: object) -> str:
    """The other way round: what `opencanary.conf` needs for `value`."""
    name = skin_name(value)
    skin = _BY_KEY.get(name)
    return f"{SKINS_DIR}/{name}" if skin is not None and skin.has_files else name


def skin_settings(skin: Skin, module_key: str, prefix: str) -> dict[str, Any]:
    """What choosing `skin` for a service sets, by dotted setting.

    `prefix` is the service's own ("ftp", "tcpbanner_1"). The two web
    services share one Server header, `http.banner`."""
    settings = {f"{prefix}.{name}": value for name, value in skin.settings.items()}
    if module_key in ("http", "https"):
        banner = settings.pop(f"{prefix}.banner", None)
        settings = {f"{prefix}.skin": skin.key}
        if banner is not None:
            settings["http.banner"] = banner
    return settings


@dataclass(frozen=True)
class SkinChoice:
    skin: Skin
    settings: dict[str, Any]  # by dotted setting
    chosen: bool


def skin_choices(config: dict[str, Any], module_key: str, prefix: str) -> list[SkinChoice]:
    """The skins offered for a service, and which one `config` has on. A
    web page counts as chosen whatever the Server header says; the others
    only with every setting as the skin has it."""
    choices: list[SkinChoice] = []
    for skin in skins_for(module_key):
        settings = skin_settings(skin, module_key, prefix)
        compared = (
            {f"{prefix}.skin": skin.key} if module_key in ("http", "https") else settings
        )
        chosen = not any(choice.chosen for choice in choices) and all(
            skin_name(config.get(key)) == str(value) for key, value in compared.items()
        )
        choices.append(SkinChoice(skin, settings, chosen))
    return choices


def pages_in_use(config: dict[str, Any]) -> list[Skin]:
    """The pages of ours a configuration names, switched on or not: a
    service switched on by hand later finds its page there."""
    names = {skin_name(config.get(key)) for key in WEB_SKIN_KEYS}
    return [skin for skin in WEB_PAGES if skin.has_files and skin.key in names]


def our_page(key: str) -> Skin | None:
    skin = _BY_KEY.get(key)
    return skin if skin is not None and skin.has_files else None


@cache
def page_files(skin: Skin) -> dict[str, str]:
    """The files OpenCanary wants in a skin's folder."""
    errors = _FILES / "_errors" / skin.errors
    return {
        "index.html": (_FILES / f"{skin.key}.html").read_text(encoding="ascii"),
        **{
            name: (errors / name).read_text(encoding="ascii")
            for name in ("redirect.html", "403.html", "404.html")
        },
    }


_FAILED_LOGIN = re.compile(r"<!--STARTERR-->[^\0]*?<!--ENDERR-->")
_STYLE = re.compile(r"<style[^>]*>([^<]*)</style>", re.IGNORECASE)


def preview(skin: Skin) -> tuple[str, str]:
    """The page as an attacker first sees it, and the Content-Security-Policy
    to show it with: its own style block and nothing else, no form that
    could be sent."""
    page = _FAILED_LOGIN.sub("", page_files(skin)["index.html"])
    styles = " ".join(
        f"'sha256-{base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()}'"
        for css in _STYLE.findall(page)
    )
    return page, (
        f"default-src 'none'; style-src {styles}; base-uri 'none'; form-action 'none';"
        " frame-ancestors 'none'; sandbox"
    )
