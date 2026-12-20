"""tshark 5.0's NFLOG layout (``nflog.eth_ip_layout_inside``): the packet NFLOG
carries is dissected inside NFLOG's tree, where ``ip.addr == …`` found it only
when the filter named ``nflog`` too. The viewer turns the preference off."""

from __future__ import annotations

from pathlib import Path

import pytest

from pcap_backend.pcap_service import PcapService
from pcap_backend.protocol import RequestContext
from pcap_backend.tshark import NFLOG_LAYOUT_PREF, DissectionOptions, Tshark

pytestmark = pytest.mark.tshark


def test_filters_find_what_nflog_carries(
    service: PcapService, ctx: RequestContext, fixtures: Path
) -> None:
    service.open({"path": str(fixtures / "nflog.pcap")}, ctx)
    assert service.set_filter({"expr": "ip.addr == 10.1.0.2"}, ctx)["matchCount"] == 2
    assert service.set_filter({"expr": "tcp.flags.syn == 1"}, ctx)["matchCount"] == 1


def _prefs(service: PcapService, ctx: RequestContext, options: DissectionOptions) -> dict[str, str]:
    service.initialize({}, ctx)
    return dict(service._known_switches(options, ctx)[0].prefs)


@pytest.fixture
def knows_layout(monkeypatch: pytest.MonkeyPatch) -> None:
    """As tshark 5.0: it knows the preference (whichever tshark runs the tests)."""
    real = Tshark.knows_pref

    def knows(self: Tshark, key: str, value: str, token: object = None) -> bool:
        return key == NFLOG_LAYOUT_PREF or real(self, key, value, token)  # type: ignore[arg-type]

    monkeypatch.setattr(Tshark, "knows_pref", knows)


@pytest.mark.usefixtures("knows_layout")
def test_the_layout_is_turned_off_where_tshark_has_it(
    service: PcapService, ctx: RequestContext
) -> None:
    assert _prefs(service, ctx, DissectionOptions())[NFLOG_LAYOUT_PREF] == "FALSE"


@pytest.mark.usefixtures("knows_layout")
@pytest.mark.parametrize("value", ["TRUE", "FALSE"])
def test_a_layout_the_user_chose_is_kept(
    service: PcapService, ctx: RequestContext, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setattr(Tshark, "refused_option", lambda self, token=None: None)  # noqa: ARG005
    options = DissectionOptions(prefs=(("tcp.check_checksum", "FALSE"), (NFLOG_LAYOUT_PREF, value)))
    assert _prefs(service, ctx, options) == {
        "tcp.check_checksum": "FALSE",
        NFLOG_LAYOUT_PREF: value,
    }


@pytest.mark.usefixtures("knows_layout")
def test_a_layout_set_in_wiresharks_preferences_is_kept(
    service: PcapService, ctx: RequestContext, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "preferences").write_text(
        "# Wireshark's preferences\n#nflog.other: 1\nnflog.eth_ip_layout_inside: TRUE\n"
    )
    folders = f"Personal configuration:\t{tmp_path}\n"
    monkeypatch.setattr(Tshark, "folders", lambda self, token=None: folders)  # noqa: ARG005
    assert NFLOG_LAYOUT_PREF not in _prefs(service, ctx, DissectionOptions())


def test_a_tshark_without_the_preference_gets_nothing(
    service: PcapService, ctx: RequestContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Tshark, "knows_pref", lambda self, key, value, token=None: False)  # noqa: ARG005
    assert NFLOG_LAYOUT_PREF not in _prefs(service, ctx, DissectionOptions())


NFLOG_LISTING = """\
####### Protocols ########

# Whether the packet NFLOG carries is dissected inside NFLOG's tree
# TRUE or FALSE (case-insensitive)
#nflog.eth_ip_layout_inside: TRUE
"""


@pytest.mark.parametrize(("wireshark", "shown"), [(None, "FALSE"), ("TRUE", "TRUE")])
def test_protocol_preferences_show_the_viewers_layout(
    service: PcapService,
    ctx: RequestContext,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    wireshark: str | None,
    shown: str,
) -> None:
    """tshark 5.0's listing says TRUE, but the viewer turns it off unless
    Wireshark's preferences set it."""
    if wireshark is not None:
        (tmp_path / "preferences").write_text(f"{NFLOG_LAYOUT_PREF}: {wireshark}\n")
    folders = f"Personal configuration:\t{tmp_path}\n"
    monkeypatch.setattr(Tshark, "folders", lambda self, token=None: folders)  # noqa: ARG005
    listing = [NFLOG_LISTING]
    monkeypatch.setattr(Tshark, "glossary", lambda self, report, token=None: listing)  # noqa: ARG005
    service.initialize({}, ctx)
    (pref,) = service.protocol_prefs({"protocol": "nflog"}, ctx)["prefs"]
    assert (pref["name"], pref["default"], pref["wireshark"]) == (NFLOG_LAYOUT_PREF, "FALSE", shown)
