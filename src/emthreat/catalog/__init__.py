'''
Fingerprint catalog: maps URL directory paths to the software they indicate.

The catalog is a set of TOML files, one per software family. The built-in
files ship in ``emthreat/catalog/data``; a user catalog (written by the GUI
when an analyst labels a path) loads after them and can add to any family.

A family file looks like this:

    id = "joomla"
    name = "Joomla / Mambo"
    kind = "cms"
    platform = "php"

    [[fingerprint]]
    path = "administrator/components/"
    confidence = "high"

    [[fingerprint]]
    path = "components/com_{name}/"
    confidence = "high"
    child = "joomla:com_{name}"

    [[software]]
    id = "joomla:com_virtuemart"
    name = "VirtueMart"
    kind = "ecommerce"
      [[software.reference]]
      title = "..."
      url = "https://..."
      [[software.kev]]
      vendor = "VirtueMart"

``kev`` entries tie a software to the CISA Known Exploited Vulnerabilities
catalog: ``vendor`` must equal a KEV ``vendorProject`` and ``product``, when
given, must appear in its ``product`` (both compared case- and
punctuation-insensitively). ``cves = ["CVE-..."]`` lists CVE ids to link
whether or not they are in KEV.

A fingerprint path is a run of directory names. It matches a URL when the
same run appears anywhere in the URL's directories (case-insensitive), or
only at the web root when ``anchored = true``. ``{name}`` inside a segment
captures text, so one fingerprint can name every Joomla component or
WordPress plugin; with ``child`` the URL is credited to a child software
whose id is built from the captured text.
'''
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - older Pythons
    import tomli as tomllib

DATA_DIR = Path(__file__).parent / "data"

HIGH = "high"
LOW = "low"
CONFIDENCES = (HIGH, LOW)

# Kinds that describe what attackers used, not software that was exploited.
NOISE = "noise"
KIT = "kit"
KINDS = ("cms", "plugin", "theme", "ecommerce", "forum", "framework",
         "webmail", "hosting", "library", "application", KIT, NOISE)

_SLOT = re.compile(r"\{name\}")
_SAFE_NAME = re.compile(r"[^a-z0-9_.-]+")


class CatalogError(ValueError):
    pass


@dataclass(frozen=True)
class Reference:
    title: str
    url: str = ""
    date: str = ""


@dataclass
class Software:
    id: str
    name: str
    kind: str
    family: str                      # id of the top-level family
    platform: str = ""
    description: str = ""
    references: list = field(default_factory=list)
    parent: str = ""                 # "" for a family, else the family id
    user_defined: bool = False
    kev: list = field(default_factory=list)      # [(vendor, product)] for KEV matching
    cves: list = field(default_factory=list)     # CVE ids to link

    @property
    def is_family(self):
        return not self.parent

    def as_dict(self):
        return {
            "id": self.id, "name": self.name, "kind": self.kind,
            "family": self.family, "parent": self.parent,
            "platform": self.platform, "description": self.description,
            "references": [r.__dict__ for r in self.references],
            "user_defined": self.user_defined,
            "cves": list(self.cves),
        }


@dataclass(frozen=True)
class Fingerprint:
    family: str
    path: str                        # as written, e.g. "components/com_{name}/"
    segments: tuple                  # compiled regex per directory
    confidence: str = HIGH
    anchored: bool = False
    child: str = ""                  # child id template, e.g. "joomla:com_{name}"
    note: str = ""
    user_defined: bool = False

    @property
    def specificity(self):
        # Longer runs, and literal text over captured text, are more specific.
        literal = len(_SLOT.sub("", self.path))
        return (len(self.segments), literal)

    def match(self, directories):
        '''
        Returns the captured name ("" when there is no slot) for the first
        place this fingerprint matches `directories` (already lower-cased),
        or None when it does not match.
        '''
        n = len(self.segments)
        starts = [0] if self.anchored else range(len(directories) - n + 1)
        for start in starts:
            captured = ""
            for offset, regex in enumerate(self.segments):
                if start + offset >= len(directories):
                    break
                m = regex.fullmatch(directories[start + offset])
                if not m:
                    break
                if m.groupdict().get("name"):
                    captured = m.group("name")
            else:
                return captured
        return None

    def child_id(self, captured):
        if not self.child:
            return ""
        return self.child.replace("{name}", _SAFE_NAME.sub("_", captured.lower()))

    def as_dict(self):
        return {"family": self.family, "path": self.path, "confidence": self.confidence,
                "anchored": self.anchored, "child": self.child, "note": self.note,
                "user_defined": self.user_defined}


@dataclass(frozen=True)
class Match:
    software: str        # most specific software id credited (family or child)
    family: str
    fingerprint: Fingerprint
    captured: str = ""

    @property
    def confidence(self):
        return self.fingerprint.confidence


def split_path(path):
    return [s for s in path.strip().strip("/").split("/") if s]


def _compile_segment(segment):
    if segment.count("{name}") > 1:
        raise CatalogError(f"only one {{name}} slot is allowed per segment: {segment!r}")
    parts = _SLOT.split(segment.lower())
    if len(parts) == 1:
        return re.compile(re.escape(parts[0]))
    return re.compile(re.escape(parts[0]) + r"(?P<name>.+?)" + re.escape(parts[1]))


def make_fingerprint(family, path, confidence=HIGH, anchored=False, child="",
                     note="", user_defined=False):
    segments = split_path(path)
    if not segments:
        raise CatalogError(f"{family}: fingerprint path is empty")
    if confidence not in CONFIDENCES:
        raise CatalogError(f"{family}: confidence must be one of {CONFIDENCES}, got {confidence!r}")
    if child and "{name}" in child and "{name}" not in path:
        raise CatalogError(f"{family}: child {child!r} uses {{name}} but path {path!r} has no slot")
    compiled = tuple(_compile_segment(s) for s in segments)
    if sum("{name}" in s for s in segments) > 1:
        raise CatalogError(f"{family}: only one {{name}} slot is allowed per path: {path!r}")
    return Fingerprint(family, "/".join(segments) + "/", compiled, confidence,
                       bool(anchored), child, note, user_defined)


class Catalog:
    def __init__(self):
        self.software = {}       # id -> Software
        self.fingerprints = []   # list of Fingerprint

    # ---- loading -------------------------------------------------------

    @classmethod
    def load(cls, user_file=None, data_dir=DATA_DIR):
        '''Loads the built-in catalog, then the user catalog if it exists.'''
        catalog = cls()
        for path in sorted(Path(data_dir).glob("*.toml")):
            catalog.add_file(path)
        if user_file and Path(user_file).exists():
            catalog.add_file(user_file, user_defined=True)
        return catalog

    def add_file(self, path, user_defined=False):
        with open(path, "rb") as fh:
            try:
                data = tomllib.load(fh)
            except tomllib.TOMLDecodeError as error:
                raise CatalogError(f"{path}: {error}") from None
        try:
            if "family" in data:      # user catalog: a list of families
                for entry in data["family"]:
                    self.add_family(entry, user_defined)
            else:
                self.add_family(data, user_defined)
        except CatalogError as error:
            raise CatalogError(f"{path}: {error}") from None

    def add_family(self, data, user_defined=False):
        fid = data.get("id")
        if not fid:
            raise CatalogError("family is missing an id")
        existing = self.software.get(fid)
        if existing is None:
            if "name" not in data or "kind" not in data:
                raise CatalogError(f"{fid}: a new family needs a name and a kind")
            self._check_kind(fid, data["kind"])
            self.software[fid] = Software(
                id=fid, name=data["name"], kind=data["kind"], family=fid,
                platform=data.get("platform", ""), description=data.get("description", ""),
                references=_references(data), user_defined=user_defined,
                kev=_kev(data), cves=_cves(data))
        for fp in data.get("fingerprint", []):
            if "path" not in fp:
                raise CatalogError(f"{fid}: fingerprint is missing a path")
            self.fingerprints.append(make_fingerprint(
                fid, fp["path"], fp.get("confidence", HIGH), fp.get("anchored", False),
                fp.get("child", ""), fp.get("note", ""), user_defined))
        for sw in data.get("software", []):
            sid = sw.get("id")
            if not sid or "name" not in sw:
                raise CatalogError(f"{fid}: child software needs an id and a name")
            kind = sw.get("kind", self.software[fid].kind)
            self._check_kind(sid, kind)
            self.software[sid] = Software(
                id=sid, name=sw["name"], kind=kind, family=fid, parent=fid,
                platform=sw.get("platform", self.software[fid].platform),
                description=sw.get("description", ""), references=_references(sw),
                user_defined=user_defined, kev=_kev(sw), cves=_cves(sw))

    @staticmethod
    def _check_kind(sid, kind):
        if kind not in KINDS:
            raise CatalogError(f"{sid}: kind must be one of {KINDS}, got {kind!r}")

    # ---- lookup --------------------------------------------------------

    def families(self):
        return [s for s in self.software.values() if s.is_family]

    def get(self, software_id):
        '''Returns the Software for an id, inventing a child for captured names.'''
        sw = self.software.get(software_id)
        if sw is not None:
            return sw
        family_id, sep, rest = software_id.partition(":")
        family = self.software.get(family_id)
        if not sep or family is None:
            return None
        name, label, kind = rest, "extension", _child_kind(family)
        for prefix, prefix_label in _CHILD_PREFIXES:
            if rest.startswith(prefix) and len(rest) > len(prefix):
                name, label = rest[len(prefix):], prefix_label
                if label == "theme":
                    kind = "theme"
                break
        return Software(id=software_id, name=f"{name} ({family.name} {label})",
                        kind=kind, family=family_id, parent=family_id,
                        platform=family.platform)

    def fingerprints_for(self, software_id):
        sw = self.get(software_id)
        if sw is None:
            return []
        if sw.is_family:
            return [f for f in self.fingerprints if f.family == sw.id]
        return [f for f in self.fingerprints
                if f.family == sw.family and f.child
                and re.fullmatch(re.escape(f.child).replace(r"\{name\}", ".+"), software_id)]

    # ---- matching ------------------------------------------------------

    def match(self, directories):
        '''
        Returns the matches for one URL's directories: at most one per family,
        the most specific fingerprint of that family that matched.
        '''
        lowered = [d.lower() for d in directories]
        best = {}
        for fp in self.fingerprints:
            captured = fp.match(lowered)
            if captured is None:
                continue
            current = best.get(fp.family)
            if current is None or _rank(fp) > _rank(current.fingerprint):
                sid = fp.child_id(captured) or fp.family
                best[fp.family] = Match(sid, fp.family, fp, captured)
        return list(best.values())

    def covers_pattern(self, pattern):
        '''True when a noise fingerprint is exactly this pattern.'''
        dirs = [d.lower() for d in split_path(pattern)]
        for fp in self.fingerprints:
            if self.software[fp.family].kind != NOISE or len(fp.segments) != len(dirs):
                continue
            if fp.match(dirs) is not None:
                return True
        return False


def _rank(fp):
    # High confidence first, then specificity.
    return (fp.confidence == HIGH,) + fp.specificity


_CHILD_PREFIXES = (("com_", "component"), ("mod_", "module"), ("plg_", "plugin"),
                   ("plugin-", "plugin"), ("theme-", "theme"), ("module-", "module"),
                   ("ps_", "module"))


def _child_kind(family):
    return {"cms": "plugin", "ecommerce": "plugin", "forum": "plugin"}.get(family.kind, family.kind)


def _references(data):
    refs = []
    for ref in data.get("reference", []):
        if "title" not in ref:
            raise CatalogError(f"{data.get('id')}: reference is missing a title")
        refs.append(Reference(ref["title"], ref.get("url", ""), str(ref.get("date", ""))))
    return refs


_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _kev(data):
    out = []
    for entry in data.get("kev", []):
        if not isinstance(entry, dict) or not entry.get("vendor"):
            raise CatalogError(f"{data.get('id')}: kev entry needs a vendor")
        out.append((str(entry["vendor"]), str(entry.get("product", ""))))
    return out


def _cves(data):
    cves = [str(c).strip().upper() for c in data.get("cves", [])]
    bad = [c for c in cves if not _CVE.fullmatch(c)]
    if bad:
        raise CatalogError(f"{data.get('id')}: not a CVE id: {', '.join(bad)}")
    return cves


# ---- user catalog -------------------------------------------------------

def _toml_str(value):
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def add_user_label(user_file, family_id, path, *, name=None, kind=None,
                   confidence=HIGH, note=""):
    '''
    Appends a fingerprint to the user catalog, creating the family when
    `name` and `kind` are given. The file is plain TOML the analyst can edit.
    '''
    segments = split_path(path)
    if not segments:
        raise CatalogError("path is empty")
    family_id = _SAFE_NAME.sub("-", family_id.strip().lower()).strip("-")
    if not family_id:
        raise CatalogError("software id is empty")
    if kind is not None and kind not in KINDS:
        raise CatalogError(f"kind must be one of {KINDS}, got {kind!r}")
    if confidence not in CONFIDENCES:
        raise CatalogError(f"confidence must be one of {CONFIDENCES}")
    make_fingerprint(family_id, path, confidence)   # validates the path

    lines = ["", "[[family]]", f"id = {_toml_str(family_id)}"]
    if name:
        lines.append(f"name = {_toml_str(name)}")
    if kind:
        lines.append(f"kind = {_toml_str(kind)}")
    lines += ["  [[family.fingerprint]]",
              f"  path = {_toml_str('/'.join(segments) + '/')}",
              f"  confidence = {_toml_str(confidence)}"]
    if note:
        lines.append(f"  note = {_toml_str(note)}")
    user_file = Path(user_file)
    user_file.parent.mkdir(parents=True, exist_ok=True)
    new = not user_file.exists()
    with open(user_file, "a", encoding="utf-8") as fh:
        if new:
            fh.write("# EmThreat user catalog. Entries here add to the built-in catalog.\n")
        fh.write("\n".join(lines) + "\n")
    return family_id


def default_user_file():
    return data_home() / "user_catalog.toml"


def data_home():
    '''Folder for the history database, stacks and the user catalog.'''
    if os.environ.get("EMTHREAT_HOME"):
        return Path(os.environ["EMTHREAT_HOME"])
    base = os.environ.get("XDG_DATA_HOME") or (
        os.path.join(os.environ["APPDATA"]) if os.name == "nt" and os.environ.get("APPDATA")
        else os.path.join(os.path.expanduser("~"), ".local", "share"))
    return Path(base) / "emthreat"
