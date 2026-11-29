# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.datapower.crypto.rules.native`

The native records of DataPower in a snapshot, as its rules read them:
the objects of the configuration, from the `native` of their assets
(`mast.datapower.crypto.normalize`), their links (the relations, by the
element that names the other object) and the files. Core keeps these
records and never reads them.

`Native.of(view)` makes them once for a `mast.crypto.rules.View`.
"""
__all__ = ["Native", "NativeObject", "NativeFile"]


class NativeObject(object):
    """
    _class_: `mast.datapower.crypto.rules.native.NativeObject`

    One object of the configuration, as it was collected: `domain`,
    `class_`, `name`, `attrs` (its configuration without secrets, or
    None for an object that only refers), `running`, `saved`,
    `admin_state`, `op_state`, `status_error`, `listen`,
    `has_plaintext_password`, and its `asset`. Its `id` is that of the
    asset.
    """

    def __init__(self, asset):
        native = asset.native or {}
        self.asset = asset
        self.id = asset.id
        self.domain = asset.scope
        self.class_ = asset.native_class
        self.name = asset.name
        self.attrs = native.get("attrs")
        self.running = native.get("running")
        self.saved = native.get("saved")
        for name in ("admin_state", "op_state", "status_error", "listen"):
            setattr(self, name, native.get(name))
        self.has_plaintext_password = bool(
            native.get("has_plaintext_password"))


class NativeFile(object):
    """
    _class_: `mast.datapower.crypto.rules.native.NativeFile`

    One file of `cert:`, `pubcert:` or `sharedcert:`: `domain`,
    `location`, `name`, `size`, `modified`, and `users` (the
    `domain/Class/name` of the objects of the running configuration that
    name it, or None if they were not read).
    """

    def __init__(self, asset, users):
        native = asset.native or {}
        self.asset = asset
        self.domain = asset.scope
        self.name = asset.name
        self.location = native.get("location")
        self.size = native.get("size")
        self.modified = native.get("modified")
        self.users = users


class Native(object):
    """
    _class_: `mast.datapower.crypto.rules.native.Native`

    The native records of one snapshot: `objects` (by id), `by_key` (by
    `(domain, class, name)`), `certs` (the parsed certificate of an
    object, by its id), `files`, and `uses[id]` and `used_by[id]`
    (`(other_id, via)`). An asset that the collector made for what the
    configuration names but does not have, or for an object that only
    names a file, is not an object: it was not collected.
    """

    def __init__(self, view):
        self.objects = {}
        for asset in view.assets.values():
            if asset.role != "file" and "running" in (asset.native or {}):
                self.objects[asset.id] = NativeObject(asset)
        self.by_key = {(o.domain, o.class_, o.name): o
                       for o in self.objects.values()}
        self.certs = {i: view.certificates[i] for i in self.objects
                      if i in view.certificates}
        self.uses, self.used_by = {}, {}
        for source, links in view.vias.items():
            for target, via in links:
                if source in self.objects and target in self.objects:
                    self.uses.setdefault(source, []).append((target, via))
                    self.used_by.setdefault(target, []).append(
                        (source, via))
        self.files = []
        for asset in view.assets.values():
            if asset.role != "file":
                continue
            users = None
            if "users" not in (asset.facts_missing or {}):
                # Those of the running configuration: an object that is
                # only saved uses nothing yet
                users = sorted({"{}/{}/{}".format(
                    u.scope, u.native_class or u.role, u.name)
                    for u in view.linked_to(asset)
                    if (u.native or {}).get("running") is not False})
            self.files.append(NativeFile(asset, users))
        self.files.sort(key=lambda f: (f.domain, f.name))

    @classmethod
    def of(cls, view):
        """The native records of `view`, made once."""
        found = view.__dict__.get("_datapower_native")
        if found is None:
            found = view.__dict__["_datapower_native"] = cls(view)
        return found

    def object_of(self, asset):
        return self.objects.get(asset.id) if asset is not None else None

    def crypto(self, *classes):
        """The crypto and TLS objects (those with `attrs`) of `classes`
        (all if none) that are enabled and in the running
        configuration."""
        return [o for o in self.objects.values()
                if o.attrs is not None and o.running
                and o.admin_state != "disabled"
                and (not classes or o.class_ in classes)]

    def users(self, obj, via=None):
        """The objects that refer to `obj` (through `via`, if given)."""
        return [self.objects[i] for i, v in self.used_by.get(obj.id, ())
                if i in self.objects and (via is None or v == via)]

    def describe_users(self, obj, limit=3):
        """The objects that use `obj`, in words."""
        users = sorted({"{} {}".format(u.class_, u.name)
                        for u in self.users(obj)})
        if not users:
            return "nothing in the configuration refers to it"
        text = ", ".join(users[:limit])
        if len(users) > limit:
            text += " and {} more".format(len(users) - limit)
        return "used by " + text
