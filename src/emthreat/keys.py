'''
keys.py

Credentials for feeds and enrichment. Each user supplies their own; EmThreat
never ships or commits one.

A value is looked up first in an environment variable named
EMTHREAT_<FEED>_<FIELD> (for example EMTHREAT_PHISHTANK_KEY or
EMTHREAT_URLSCAN_KEY), then in keys.toml in the EmThreat home folder, which
``emthreat keys set`` and the GUI's Feeds dialog write with owner-only
permissions. Values are never printed in full: ``masked`` shows the last four
characters.
'''
import os
import re
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

from .catalog import _toml_str

NAME = re.compile(r"^[a-z][a-z0-9_]*$")


def env_name(feed, field):
    return f"EMTHREAT_{feed.upper()}_{field.upper()}"


def mask(value):
    value = str(value or "")
    if not value:
        return ""
    if len(value) <= 8:
        return "•" * len(value)
    return "•" * 8 + value[-4:]


class KeyStore:
    def __init__(self, home):
        self.path = Path(home) / "keys.toml"

    def _load(self):
        if not self.path.exists():
            return {}
        with open(self.path, "rb") as fh:
            data = tomllib.load(fh)
        return {k: dict(v) for k, v in data.items() if isinstance(v, dict)}

    def get(self, feed, field):
        value = os.environ.get(env_name(feed, field))
        if value:
            return value
        value = self._load().get(feed, {}).get(field)
        return str(value) if value else None

    def where(self, feed, field):
        '''"env", "file" or None: where a value would come from.'''
        if os.environ.get(env_name(feed, field)):
            return "env"
        if self._load().get(feed, {}).get(field):
            return "file"
        return None

    def set(self, feed, values):
        '''Saves non-empty values for a feed; an empty string removes that field.'''
        if not NAME.match(feed):
            raise ValueError(f"invalid feed name {feed!r}")
        data = self._load()
        section = data.setdefault(feed, {})
        for field, value in values.items():
            if not NAME.match(field):
                raise ValueError(f"invalid field name {field!r}")
            value = str(value or "").strip()
            if value:
                section[field] = value
            else:
                section.pop(field, None)
        if not section:
            data.pop(feed, None)
        self._write(data)

    def remove(self, feed):
        data = self._load()
        if data.pop(feed, None) is not None:
            self._write(data)

    def _write(self, data):
        lines = ["# EmThreat feed keys. Keep this file private; do not commit it."]
        for feed in sorted(data):
            lines += ["", f"[{feed}]"]
            lines += [f"{field} = {_toml_str(value)}" for field, value in sorted(data[feed].items())]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:  # pragma: no cover - e.g. some Windows file systems
            pass
