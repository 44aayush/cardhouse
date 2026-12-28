"""The README must stay true: its example register loads and its demo excerpt is real output."""

import re
from datetime import date
from pathlib import Path

import yaml

from cardhouse.cli import main
from cardhouse.engine import State, objective_verdicts
from cardhouse.model import parse

README = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")


def test_example_register_loads_and_holds():
    block = re.search(r"```yaml\n(.*?)```", README, re.S).group(1)
    reg = parse([("README", yaml.safe_load(block))])
    assert [v.verdict for v in objective_verdicts(State(reg, date(2026, 12, 28)))] == ["leaning"]


def test_demo_excerpt_is_real_output(capsys):
    block = re.search(r"```text\n(.*?)```", README, re.S).group(1)
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    for part in block.split("\n...\n"):
        assert part.strip() in out
