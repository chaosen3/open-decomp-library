"""Where the bundled data files are: ISA packs, project profiles and the agent skill.

In a source checkout they lie beside the package. An installer puts them under `share/open-decomp-library`, and where that
is depends on the kind of install: the environment's folder, the user's own folder (`pip install --user`), or the folder
given with `--target`. The record of the installed distribution says which, so that is asked first.
"""
from __future__ import annotations

import functools
import os
import pathlib
import site
import sys

DISTRIBUTION = "open-decomp-library"
_PACKAGE_PARENT = pathlib.Path(__file__).resolve().parent.parent
_SHARE = f"share/{DISTRIBUTION}/"


def _recorded(package_parent: pathlib.Path) -> pathlib.Path | None:
    """The share folder in the record of the distribution that this very package belongs to."""
    from importlib import metadata

    try:
        for dist in metadata.distributions(name=DISTRIBUTION, path=[str(package_parent)]):
            for f in dist.files or []:
                head, found, _ = f.as_posix().partition(_SHARE)
                if found:
                    root = pathlib.Path(os.path.normpath(package_parent / head / _SHARE))
                    if root.is_dir():
                        return root
    except (OSError, ValueError):  # an unreadable record: go on with the usual places
        pass
    return None


def find_share(package_parent: pathlib.Path) -> pathlib.Path:
    usual = pathlib.Path(sys.prefix) / _SHARE
    if found := _recorded(package_parent):
        return found
    user = site.getuserbase()
    for root in (package_parent / _SHARE, usual, *([pathlib.Path(user) / _SHARE] if user else [])):
        if root.is_dir():
            return root
    return usual


@functools.lru_cache(maxsize=1)
def _share() -> pathlib.Path:
    return find_share(_PACKAGE_PARENT)


def data_path(*parts: str) -> pathlib.Path:
    """`data_path("profiles", "isa")`: from the source checkout if there is one, else from the install."""
    here = _PACKAGE_PARENT.joinpath(*parts)
    return here if here.exists() else _share().joinpath(*parts)
