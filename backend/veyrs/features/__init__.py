"""Feature packages: one sub-package per optional module.

Each sub-package's ``__init__`` exports ``MODULE = ModuleSpec(...)`` and
nothing heavy (see ``veyrs.modules``). Discovery is by directory listing, so
adding a feature never edits a shared registration file.
"""
