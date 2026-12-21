'''
views.py

Saved views: named filter sets (window, source, threat type, stack and the
page they open on) so an analyst can jump back to "WordPress plugins,
URLhaus only, last 14 days" in one click. They live in views.toml in the
EmThreat home folder, next to stacks.toml.
'''
from pathlib import Path

from .catalog import _toml_str

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

VIEWS_FILE = "views.toml"
FIELDS = ("window", "source", "threat", "stack", "route")


def load_views(home):
    path = Path(home) / VIEWS_FILE
    if not path.exists():
        return []
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return []
    return [{"name": str(v["name"]), **{k: str(v.get(k, "")) for k in FIELDS}}
            for v in data.get("view", []) if v.get("name")]


def save_views(home, views):
    home = Path(home)
    lines = ["# EmThreat saved views: named filter sets for the GUI."]
    for view in views:
        lines += ["", "[[view]]", f"name = {_toml_str(view['name'])}"]
        lines += [f"{k} = {_toml_str(view.get(k, ''))}" for k in FIELDS]
    home.mkdir(parents=True, exist_ok=True)
    path = home / VIEWS_FILE
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(path)
