# TechDetechtives threat intelligence.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Block lists, threat feeds and rule sets, kept in a local mirror so that
everything works without internet access, with optional online lookups.

    sources   what can be downloaded, and whether it is ready (key set, mirrored, fresh)
    sync      download the enabled sources into the mirror (needs internet)
    bundle    pack the mirror into one checked file, for a machine without internet
    import    unpack such a file into this machine's mirror
    build     turn the mirror into the platform's intel file, firewall and DNS
              block lists, and a lookup database (no internet needed)
    install   put the intel file into Security Onion (on the manager)
    lookup    is this address, domain, URL, hash or CVE known? (--online asks
              outside services too)

See intel/README.md.
"""
VERSION = "0.1.0"
