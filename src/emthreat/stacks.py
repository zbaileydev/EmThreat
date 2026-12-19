'''
stacks.py

A stack is the list of software one team runs. Stacks live in stacks.toml in
the EmThreat home folder; the GUI edits them, and ``emthreat hunt --stack``
and ``emthreat watch`` read them.
'''
from pathlib import Path

from .catalog import _toml_str

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

STACKS_FILE = "stacks.toml"


def load_stacks(home):
    path = Path(home) / STACKS_FILE
    if not path.exists():
        return []
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    return [{"name": s["name"], "software": list(s.get("software", []))}
            for s in data.get("stack", []) if s.get("name")]


def save_stacks(home, stacks):
    home = Path(home)
    lines = ["# EmThreat stacks: the software each analyst wants trends for."]
    for stack in stacks:
        items = ", ".join(_toml_str(s) for s in stack["software"])
        lines += ["", "[[stack]]", f"name = {_toml_str(stack['name'])}", f"software = [{items}]"]
    home.mkdir(parents=True, exist_ok=True)
    path = home / STACKS_FILE
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(path)


def find_stack(stacks, name):
    for stack in stacks:
        if stack["name"] == name:
            return stack
    return None
