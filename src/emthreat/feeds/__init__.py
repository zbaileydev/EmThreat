'''
Feed adapters. FEEDS lists every feed EmThreat can fetch, in the order they
are shown; ``feeds(keys)`` builds them with the analyst's keys.
'''
from .base import Feed, FeedError, Fetched, KeyField
from .builtin import OpenPhish, OpenPhishPremium, PhishStats, PhishTank, URLhaus, Urlscan

FEEDS = [PhishTank, URLhaus, OpenPhish, PhishStats, OpenPhishPremium, Urlscan]
BY_NAME = {cls.name: cls for cls in FEEDS}


def feeds(keys):
    return [cls(keys) for cls in FEEDS]


def get_feed(name, keys):
    if name not in BY_NAME:
        raise KeyError(f"unknown feed {name!r}; known feeds: {', '.join(BY_NAME)}")
    return BY_NAME[name](keys)


__all__ = ["Feed", "FeedError", "Fetched", "KeyField", "FEEDS", "BY_NAME", "feeds", "get_feed"]
