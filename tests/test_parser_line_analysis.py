import pytest

from backend.parsers.cisco_parser import analyze_config_lines as analyze_cisco
from backend.parsers.juniper_parser import analyze_config_lines as analyze_juniper
from backend.parsers.arista_parser import analyze_config_lines as analyze_arista
from backend.parsers.fortinet_parser import analyze_config_lines as analyze_fortinet


@pytest.mark.parametrize(
    "analyzer,config,recognized,candidate",
    [
        (analyze_cisco,
         "ip ssh version 2\nline vty 0 4\n transport input ssh\n"
         "ip ssh mystery-mode enabled\n",
         "ip ssh version 2", "ip ssh mystery-mode enabled"),
        (analyze_arista,
         "management ssh\nsnmp-server mystery-feature enabled\n",
         "management ssh", "snmp-server mystery-feature enabled"),
        (analyze_juniper,
         "system { services { ssh; mystery-feature; } }\n",
         "ssh", "mystery-feature"),
        (analyze_fortinet,
         "config system global\n set admintimeout 10\n"
         " set admintimeout profile 10\nend\n",
         "set admintimeout 10", "set admintimeout profile 10"),
    ],
)
def test_vendor_analyzer_separates_recognized_and_candidate_lines(
    analyzer, config, recognized, candidate
):
    result = analyzer(config)
    assert recognized in [item["config_line"] for item in result["recognized_lines"]]
    assert candidate in [item["config_line"] for item in result["candidate_lines"]]


@pytest.mark.parametrize(
    "analyzer,config,comment",
    [
        (analyze_cisco, "\n! ip ssh mystery-mode enabled\n# aaa mystery\n", "! ip ssh mystery-mode enabled"),
        (analyze_arista, "\n! snmp-server mystery-feature enabled\n", "! snmp-server mystery-feature enabled"),
        (analyze_juniper, "\n# system { services { mystery-feature; } }\n", "# system { services { mystery-feature; } }"),
        (analyze_fortinet, "\n# set admintimeout profile 10\n", "# set admintimeout profile 10"),
    ],
)
def test_vendor_analyzers_ignore_blank_and_comment_lines(analyzer, config, comment):
    result = analyzer(config)
    assert any(not item["config_line"] for item in result["ignored_lines"])
    assert comment in [item["config_line"] for item in result["ignored_lines"]]
    assert not result["candidate_lines"]


def test_juniper_analyzer_preserves_nested_brace_context_and_inline_comments():
    result = analyze_juniper(
        "system { services { ssh; mystery-feature; nested { deep-unknown; } } }\n"
        "# system { services { comment-keyword; } }\n"
    )
    recognized = result["recognized_lines"]
    candidates = result["candidate_lines"]
    unclassified = result["unclassified_lines"]
    assert any(item["config_line"] == "ssh" and item["context"] == "system/services" for item in recognized)
    assert any(item["config_line"] == "mystery-feature" and item["context"] == "system/services" for item in candidates)
    assert any(item["config_line"] == "deep-unknown" for item in unclassified)
    assert not any("comment-keyword" in item["config_line"] for item in candidates)


def test_fortinet_analyzer_preserves_config_and_edit_context():
    result = analyze_fortinet(
        "config firewall policy\n"
        " edit 1\n"
        "  set action accept\n"
        "  set service all\n"
        "  set dstaddr all\n"
        "  set action unusual-mode\n"
        " end\n"
    )
    assert any(item["config_line"] == "set action accept" for item in result["recognized_lines"])
    candidate = next(item for item in result["candidate_lines"] if item["config_line"] == "set action unusual-mode")
    assert candidate["context"] == "firewall policy:edit"

