'''
The feed adapter interface.

An adapter knows how to download one feed (``fetch``) and how to turn what it
downloaded into UrlRecords (``parse``). Parsing never touches the network, so
a cached download can be re-parsed, and tests run on saved samples.

To add a feed, subclass Feed, fill in the class attributes, implement fetch
and parse, and add the class to FEEDS in ``emthreat/feeds/__init__.py``.
'''
from dataclasses import dataclass
from datetime import timedelta

from .. import __version__

USER_AGENT = f"EmThreat/{__version__} (+https://github.com/zbaileydev/EmThreat)"
TIMEOUT = 60


class FeedError(Exception):
    '''A feed could not be fetched; the message is shown to the analyst.'''


@dataclass
class KeyField:
    name: str                  # stored as keys.toml [feed] name, or EMTHREAT_<FEED>_<NAME>
    label: str
    required: bool = True
    secret: bool = True
    help: str = ""


@dataclass
class Fetched:
    raw: bytes
    ext: str                   # file extension the raw payload is saved with
    etag: str = ""
    note: str = ""


class Feed:
    name = ""
    title = ""
    description = ""
    homepage = ""
    paid = False
    threat_type = "phishing"
    # Free feeds that need no key are on by default; keyed feeds turn on once
    # their required fields are set.
    fields = ()
    min_interval = timedelta(hours=1)

    def __init__(self, keys):
        self.keys = keys

    def value(self, field):
        return self.keys.get(self.name, field)

    def missing(self):
        '''Labels of required fields that are not set.'''
        return [f.label for f in self.fields if f.required and not self.value(f.name)]

    def configured(self):
        return not self.missing()

    def session(self):
        import requests
        session = requests.Session()
        session.headers["User-Agent"] = USER_AGENT
        return session

    def get(self, session, url, **kwargs):
        '''GET with the errors analysts actually hit turned into FeedErrors.'''
        import requests
        try:
            response = session.get(url, timeout=TIMEOUT, **kwargs)
        except requests.RequestException as error:
            raise FeedError(f"could not reach {self.title}: {error.__class__.__name__}") from None
        if response.status_code in (401, 403):
            raise FeedError(f"{self.title} refused the request (HTTP {response.status_code}). "
                            "Check the key in Feeds.")
        if response.status_code == 429:
            raise FeedError(f"{self.title} rate limit reached (HTTP 429). Try again later.")
        if response.status_code >= 400:
            raise FeedError(f"{self.title} answered HTTP {response.status_code}.")
        return response

    def fetch(self, state):
        '''Downloads the feed. `state` is this feed's saved state (etag, last_fetch).'''
        raise NotImplementedError

    def parse(self, text):
        '''Yields UrlRecords from the decoded payload.'''
        raise NotImplementedError

    def status(self):
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "homepage": self.homepage,
            "paid": self.paid,
            "threat_type": self.threat_type,
            "configured": self.configured(),
            "missing": self.missing(),
            "min_interval_minutes": int(self.min_interval.total_seconds() // 60),
            "fields": [{"name": f.name, "label": f.label, "required": f.required,
                        "secret": f.secret, "help": f.help,
                        "set": self.keys.where(self.name, f.name)} for f in self.fields],
        }
