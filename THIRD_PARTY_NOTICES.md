# Third-party notices

VEYRS itself is licensed under the Elastic License 2.0 ([LICENSE](LICENSE)). The
parts listed here are not: each keeps its own licence, and the Elastic License 2.0
does not apply to them.

This file is in the source tree, in every release archive and in every VEYRS container
image (`/opt/veyrs` in `veyrs` and `veyrs-agent`, `/usr/share/licenses/veyrs` in
`veyrs-console`). It is an inventory, not legal advice. **Not verified** marks what
nobody has checked against the component's own files.

## Data and code in the source tree

| Component | Where | Licence | Checked against |
|---|---|---|---|
| OWASP Application Security Verification Standard 4.0.3, (c) the OWASP Foundation, <https://github.com/OWASP/ASVS> | `backend/veyrs/features/grc/catalog/generated/owasp-asvs.json` | [CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/). The generated file is distributed under the same licence. Change made: hyperlinks removed from the requirement text | the licence statement of tag v4.0.3 |
| MITRE ATT&CK Enterprise 20.1 | `backend/veyrs/data/attack_enterprise.json` | ATT&CK terms of use, below | attack.mitre.org |
| CVSS v4.0 scoring tables | `backend/veyrs/engines/cvss/v4_tables.py` | BSD-2-Clause, below | the FIRST reference implementation |
| Mermaid 11.17.2 | `site/devref/assets/mermaid-11.17.2.min.js` | MIT, `site/devref/assets/mermaid-LICENSE.txt`. The libraries inside the minified file: **not verified** | that file |
| Inter 4.0 | `frontend/console/fonts/inter-*.woff2` | SIL Open Font License 1.1, `frontend/console/fonts/LICENSE-Inter.txt` | that file |
| JetBrains Mono 2.242 | `frontend/console/fonts/jetbrains-mono-*.woff2` | Apache-2.0, `LICENSE-JetBrainsMono.txt` and `LICENSE-Apache-2.0.txt` in `frontend/console/fonts/`. Change made: subset and converted to woff2 | those files |
| NIST CSF 2.0 and SP 800-53 Rev. 5 | `backend/veyrs/features/grc/catalog/generated/` | U.S. Government works, not subject to copyright in the United States | the note in each file; NIST's own terms **not verified** |
| CIS Controls v8, ISO/IEC 27001 and 27002, PCI DSS | `backend/veyrs/features/grc/catalog/`, `backend/veyrs/data/frameworks.py` | Copyright of their publishers. VEYRS ships identifiers and descriptions of its own, not the text; the console shows the note of each | the notes in those files; publishers' terms **not verified** |

### MITRE ATT&CK

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license
> to use ATT&CK(R) for research, development, and commercial purposes. Any copy you make
> for such purposes is authorized provided that you reproduce MITRE's copyright
> designation and this license in any such copy.
>
> "(c) 2026 The MITRE Corporation. This work is reproduced and distributed with the
> permission of The MITRE Corporation."

### CVSS v4.0 scoring tables

```
Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Python packages

Installed from PyPI into the `veyrs` and `veyrs-agent` images and into the virtual
environment of a native install; the release's wheels archive carries them too.
Unmodified. The licence text of each travels inside the package, in its `.dist-info`
directory. `psycopg`, `psycopg-binary` and `ldap3` are LGPL-3.0: they are separate
packages that you can replace in that environment. `certifi` is MPL-2.0.

The compiled packages (among them `psycopg-binary`, `lxml`, `pillow` and
`cryptography`) contain further libraries. **Not verified** beyond the files they carry.

Written by `scripts/third-party-notices.py` from the metadata of the installed packages:

<!-- python packages: begin -->
| Package | Version | Licence, as the package states it | Licence files in the package |
|---|---|---|---|
| annotated-doc | 0.0.6 | MIT | LICENSE |
| annotated-types | 0.8.0 | MIT | LICENSE |
| anyio | 4.14.2 | MIT | LICENSE |
| argon2-cffi-bindings | 25.1.0 | MIT | LICENSE |
| argon2-cffi | 23.1.0 | MIT | LICENSE |
| async-timeout | 5.0.1 | Apache Software License | LICENSE |
| certifi | 2026.10.18 | Mozilla Public License 2.0 (MPL 2.0) | LICENSE |
| cffi | 2.1.1 | MIT-0 | LICENSE |
| charset-normalizer | 3.4.9 | MIT | LICENSE |
| click | 8.4.2 | BSD-3-Clause | LICENSE.txt |
| cryptography | 50.0.0 | Apache-2.0 OR BSD-3-Clause | LICENSE, LICENSE.APACHE, LICENSE.BSD |
| dnspython | 2.9.2 | ISC | LICENSE |
| email-validator | 2.3.0 | The Unlicense (Unlicense) | LICENSE |
| et_xmlfile | 2.0.0 | MIT License | LICENCE.python, LICENCE.rst |
| fastapi | 0.134.0 | MIT | LICENSE |
| greenlet | 3.5.4 | MIT AND PSF-2.0 | LICENSE, LICENSE.PSF |
| h11 | 0.16.0 | MIT License | LICENSE.txt |
| httpcore | 1.0.9 | BSD-3-Clause | LICENSE.md |
| httptools | 0.8.0 | MIT | LICENSE, LICENSE-MIT |
| httpx | 0.28.1 | BSD License | LICENSE.md |
| idna | 3.18 | BSD-3-Clause | LICENSE.md |
| ldap3 | 2.9.1 | GNU Lesser General Public License v3 (LGPLv3) | COPYING.LESSER.txt, COPYING.txt, LICENSE.txt |
| lxml | 6.1.1 | BSD-3-Clause | LICENSE.txt, LICENSES.txt |
| openpyxl | 3.1.5 | MIT License | LICENCE.rst |
| pillow | 13.0.0 | MIT-CMU | LICENSE |
| psycopg-binary | 3.2.3 | GNU Lesser General Public License v3 (LGPLv3) | LICENSE.txt |
| psycopg | 3.2.3 | GNU Lesser General Public License v3 (LGPLv3) | LICENSE.txt |
| pyasn1 | 0.6.5 | BSD-2-Clause | LICENSE.rst |
| pycparser | 3.0 | BSD-3-Clause | LICENSE |
| pydantic-settings | 2.7.0 | MIT License | LICENSE |
| pydantic | 2.10.4 | MIT | LICENSE |
| pydantic_core | 2.27.2 | MIT License | LICENSE |
| PyJWT | 2.15.1 | MIT | LICENSE |
| pypdf | 7.4.2 | BSD-3-Clause | LICENSE |
| python-docx | 1.2.0 | MIT License | LICENSE |
| python-dotenv | 1.2.2 | BSD-3-Clause | LICENSE |
| python-multipart | 0.0.31 | Apache-2.0 | LICENSE.txt |
| redis | 5.2.1 | MIT License | LICENSE |
| reportlab | 5.0.0 | BSD License | LICENSE |
| segno | 1.6.6 | BSD License | LICENSE |
| six | 1.17.0 | MIT License | LICENSE |
| SQLAlchemy | 2.0.36 | MIT License | LICENSE |
| starlette | 1.3.1 | BSD-3-Clause | LICENSE.md |
| typing-inspection | 0.4.5 | MIT | LICENSE |
| typing_extensions | 4.16.0 | PSF-2.0 | LICENSE |
| tzdata | 2026.3 | Apache-2.0 | LICENSE, LICENSE_APACHE |
| uvicorn | 0.34.0 | BSD License | LICENSE.md |
| uvloop | 0.22.1 | Apache Software License; MIT License | LICENSE-APACHE, LICENSE-MIT |
| watchfiles | 1.2.0 | MIT License | LICENSE |
| websockets | 17.0.1 | BSD-3-Clause | LICENSE |
<!-- python packages: end -->

## Container images

| Component | Image | Licence | Checked against |
|---|---|---|---|
| nuclei 3.11.1, (c) 2025 ProjectDiscovery, Inc. | `veyrs-agent` | MIT, `/usr/share/licenses/nuclei/LICENSE.md` in the image. The Go modules inside the program: **not verified** | the release archive |
| nuclei-templates | none: downloaded when a scanner first starts | MIT | the archive of 10.5.5 |
| Python 3.11.17 on Debian 13 (`python:3.11-slim-trixie`) | `veyrs`, `veyrs-agent` | PSF-2.0 for Python: **not verified**. Debian packages: mixed, GPL included; each states its own in `/usr/share/doc/<package>/copyright` | the image's configuration (versions only) |
| nginx 1.28.3 on Alpine (`nginx:1.28-alpine`) | `veyrs-console` | BSD-2-Clause for nginx. Its modules and the Alpine packages: mixed, GPL included, **not verified** one by one; `apk list --installed` in the image names them with their licences | nginx's LICENSE at 1.28.3 |

`veyrs-images-<version>-amd64.tar.gz` also carries two unmodified images that VEYRS
only talks to over the network:

| Component | Licence | Checked against |
|---|---|---|
| PostgreSQL 15.19 (`postgres:15-bookworm`, with Debian 12 packages) | PostgreSQL License, (c) 1996-2026 PostgreSQL Global Development Group; Debian packages as above | PostgreSQL's COPYRIGHT at 15.19 |
| Redis 7.4.11 (`redis:7-alpine`, with Alpine packages) | RSALv2 or SSPLv1, at your choice; Alpine packages as above. **Not BSD**: Redis left it with version 7.4 | Redis's LICENSE.txt at 7.4.11 |

The source code of the GPL and LGPL parts is published by Debian, Alpine and PyPI for
the exact versions named in the images. Whether that is enough for how you pass the
images on is **not verified**.
