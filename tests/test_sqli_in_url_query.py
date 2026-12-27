"""Run with: .venv/bin/python -m pytest -v

The patterns are read from the rule file, so the tests always check the rule we publish.
"""
import re
from pathlib import Path

import pytest
import yaml

RULE = yaml.safe_load((Path(__file__).parent.parent / "rules/web/sqli_in_url_query.yml").read_text())
FIELD = "cs-uri-query|re|i"

MUST_MATCH = {
    "condition": "q=%27+OR+1%3D1+--+",
    "condition, no quote": "q=5+OR+1%3D1",
    "condition, no comment": "q=%27+OR+1%3D1",
    "union": "q=%27%20UNION%20SELECT%20username%2C%20password_hash%20FROM%20user%20--%20",
    "time delay": "q=bagel%27+AND+1%3D%28SELECT+1+FROM+pg_sleep%285%29%29+--+",
    "comment": "q=admin%27--",
}
MUST_NOT_MATCH = {
    "apostrophe": "q=O%27Brien+wedding+cake",
    "select": "q=select+a+cake",
    "and, or": "q=bread+and+butter+or+jam",
    "union": "q=student+union+catering",
    "double hyphen": "q=sourdough--large",
    "quote then and": "q=the+bakers%27+and+butchers%27+cake",
}


def matches(query):
    """Evaluate the rule's condition, `1 of selection_*`: any selection is enough."""
    detection = RULE["detection"]
    assert detection["condition"] == "1 of selection_*"
    patterns = [s[FIELD] for name, s in detection.items() if name.startswith("selection_")]
    return any(re.search(pattern, query, re.IGNORECASE) for pattern in patterns)


@pytest.mark.parametrize("query", MUST_MATCH.values(), ids=MUST_MATCH.keys())
def test_attack_matches(query):
    assert matches(query)


@pytest.mark.parametrize("query", MUST_NOT_MATCH.values(), ids=MUST_NOT_MATCH.keys())
def test_innocent_does_not_match(query):
    assert not matches(query)
