# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.nav`

The sidebar of the web UI (`base.html`), from the pages that the user
may see (`mast.web.page.Page`):

* the pages of core, each a link, in their order;
* a section for each plugin with pages, under the title of the plugin,
with its pages (and their sub-pages);
* a section for each page of core with sub-pages (Admin), last.

A section is collapsed, unless the page that is shown is in it. A box
over the sidebar finds a link by its text (`static/js/shell.js`).
"""

__all__ = ["sections"]


def _here(path, link):
    """Whether `path` is the page of `link`, or one under it."""
    return path == link or path.startswith(link.rstrip("/") + "/")


def _links(pairs, path):
    """`[{title, path, active}]`: the one link that `path` is under, by
    the longest match, is active."""
    best = max((link for _, link in pairs if _here(path, link)),
               key=len, default=None)
    return [{"title": title, "path": link, "active": link == best,
             "current": link == path} for title, link in pairs]


def sections(pages, path):
    """
    _function_: `mast.web.nav.sections(pages, path)`

    The entries of the sidebar for the pages `pages` (in their order),
    when the page at `path` is shown, as dicts:

    * a link: `{"title", "path", "active", "current"}`;
    * a section: `{"title", "key", "links": [links], "open"}`, where
    `open` is whether `path` is in it.

    `active` marks the link of the page that is shown (or of the page
    that it is under); `current` is the link that is that page itself.
    """
    single, plugins, groups = [], {}, []
    for page in pages:
        if page.provider:
            section = plugins.setdefault(page.provider, {
                "title": page.plugin or page.provider,
                "key": page.provider, "pairs": []})
            section["pairs"].append((page.title, page.path))
            section["pairs"].extend(page.nav)
        elif page.nav:
            groups.append({"title": page.title, "key": page.name,
                           "pairs": list(page.nav)})
        else:
            single.append((page.title, page.path))
    found = _links(single, path)
    # A link of core is active only when no section holds the page
    sections_ = list(plugins.values()) + groups
    for section in sections_:
        section["links"] = _links(section.pop("pairs"), path)
        section["open"] = any(link["active"] for link in section["links"])
    if any(section["open"] for section in sections_):
        for link in found:
            link["active"] = False
    return found + sections_
