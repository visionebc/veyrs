"""One implementation of "parse this XML without letting it own us".

Three call sites need it — vendor scan reports, uploaded documents and the
MITRE CWE catalogue — and each used to carry its own copy of the same guard:

    parser = ElementTree.XMLParser()
    parser.parser.EntityDeclHandler = refuse        # AttributeError on 3.9+

`XMLParser.parser` was deprecated in Python 3.8 and **removed in 3.9**, and both
copies swallowed the resulting `AttributeError` with a `pass`. So from the day
this ran on a modern interpreter there was no entity defence at all, while the
module docstrings claimed there was. Measured on this fleet's 3.11.2 before the
fix: a four-level nested entity turned 200 bytes of upload into 10 kB of text,
which is 1 GB at nine levels — billion laughs, live, against any endpoint that
accepts a `.nessus`/`.xml` file.

What is and is not a risk here, probed rather than assumed:

* an **external** entity (`<!ENTITY x SYSTEM "file:///etc/passwd">`) is never
  resolved — ElementTree installs no external-reference handler and expat
  reports the reference as an undefined entity. No file disclosure, no SSRF.
* an **internal** entity IS expanded, including one whose value references
  other entities. That is the amplification vector, and it is what this module
  stops.

The defence is to refuse the *declaration*, and to look for it **only in the
prolog**. A security report legitimately quotes `<!ENTITY` in a finding
description — refusing a file because of its own example text would be a
self-inflicted outage. XML allows a declaration only before the document
element, so the check stops there.

expat itself reads the prolog. The regular expression used before could be
passed with `<!-- <x -->` in front of the doctype, or with a UTF-16 file. For the
same reason **check exactly what you will parse**: bytes honour the encoding a
document declares and text does not, so the two can disagree about one file.
"""
from __future__ import annotations

from xml.parsers import expat


class UnsafeXmlError(ValueError):
    """The document declares entities. Refused before it reaches the parser."""


class _PrologEnd(Exception):
    pass


def reject_entity_declarations(document: bytes | str) -> None:
    """Raise `UnsafeXmlError` if the document declares any entity."""
    def refuse(*_: object) -> None:
        raise UnsafeXmlError("XML entity declarations are not allowed")

    def stop(*_: object) -> None:
        raise _PrologEnd

    parser = expat.ParserCreate()
    parser.EntityDeclHandler = refuse
    parser.StartElementHandler = stop
    try:
        parser.Parse(document, True)
    except (_PrologEnd, expat.ExpatError):
        pass    # malformed XML: the real parser reports it
    except UnsafeXmlError:
        raise
    except (LookupError, ValueError):
        raise UnsafeXmlError("unknown or unsupported XML encoding") from None


__all__ = ["UnsafeXmlError", "reject_entity_declarations"]
