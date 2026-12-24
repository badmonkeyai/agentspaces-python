# Copyright 2026 Bad Monkey, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The repository's text is public (rule B, 2026-12-22): no file cites a platform-only design document, and
none names the platform. The list of platform-only documents and the rule's wording live once, in
``platform_documents.txt`` beside this test. Every text file git lists (tracked, or new and not ignored) is
read: sources and their comments, docs, the README, the CHANGELOG and the files that ship. Build output,
binary files, the list and this test are not. Outside a git checkout (an sdist) there is nothing to check,
and the test passes."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIST = "tests/platform_documents.txt"
SELF = "tests/test_public_text.py"
SKIPPED_DIRS = {"__pycache__", "build", "dist", "target", ".git", "node_modules", ".venv", "venv",
                ".pytest_cache", ".mypy_cache", ".ruff_cache"}

#: A platform name: the ``bma`` prefix and its parts, the platform's namespaces, projects and product name.
NAMES = re.compile(r"(?<![A-Za-z0-9])[Bb][Mm][Aa](?:[-_][A-Za-z0-9]+)*(?![A-Za-z0-9])"
                   r"|badmonkey\.ai/(?:ns|console|platform|package|ucp)(?![A-Za-z0-9])|enterprise-(?:platform|runtime)"
                   r"|(?i:bad monkey agentic ai platform)|(?<![A-Za-z])Evolution(?![A-Za-z])")


def documents(list_text):
    """The platform-only document names of the list: one per line, ``#`` lines and blank lines left out."""
    return [line.strip() for line in list_text.splitlines() if line.strip() and not line.strip().startswith("#")]


def document_pattern(names):
    """A reference: ``srad/`` and a name, a name and ``.md``, ``.html`` or ``§``, or ``a2ui-remix``."""
    alt = "|".join(re.escape(name) for name in sorted(names, key=len, reverse=True))
    return re.compile(r"(?<![A-Za-z0-9_-])(?:srad/(?:bma-[A-Za-z0-9-]+|%s)(?![A-Za-z0-9_-])"
                      r"|(?:bma-[A-Za-z0-9-]+|%s)(?:\.md|\.html|\s?§)|a2ui-remix)" % (alt, alt))


def listed(root):
    """The files git lists under a root, tracked or new and not ignored; None outside a git checkout."""
    try:
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=root, capture_output=True,
                             check=True).stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError):
        return None
    return [name for name in out.split("\0") if name]


def scan(root, files, list_text, skipped=()):
    """Every platform-only document reference and platform name in the public text under a root."""
    docs = document_pattern(documents(list_text))
    found = []
    for name in files:
        if name in skipped or any(part in SKIPPED_DIRS for part in name.split("/")[:-1]):
            continue
        path = Path(root) / name
        if not path.is_file() or path.stat().st_size > 5_000_000:
            continue
        data = path.read_bytes()
        if b"\0" in data[:8192]:
            continue
        for number, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
            for pattern in (docs, NAMES):
                found.extend((name, number, match.group(0)) for match in pattern.finditer(line))
    return found


def test_the_scanner_finds_each_kind_of_platform_reference(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/a.py").write_text("# the default check (srad/a2ui-remix.md §6.8)\nOK = 1\n")
    (tmp_path / "README.md").write_text("See [person subjects](docs/person-subject.md).\n")
    (tmp_path / "pkg/b.py").write_text('"""as the bma-console does"""\n')
    (tmp_path / "pkg/c.py").write_text("# labels (kismet-life-patterns §10.13)\n")
    (tmp_path / "pkg/d.py").write_text("# the caught-up signal (srad/replica-caught-up.md §2.5)\n")
    files = ["pkg/a.py", "README.md", "pkg/b.py", "pkg/c.py", "pkg/d.py"]
    found = scan(tmp_path, files, (ROOT / LIST).read_text())
    assert found == [("pkg/a.py", 1, "srad/a2ui-remix"), ("README.md", 1, "person-subject.md"),
                     ("pkg/b.py", 1, "bma-console"), ("pkg/c.py", 1, "kismet-life-patterns §")]


def test_the_public_text_cites_no_platform_document_and_names_no_platform():
    files = listed(ROOT)
    if files is None:
        return
    found = scan(ROOT, files, (ROOT / LIST).read_text(), (LIST, SELF))
    assert found == [], "rule B (tests/platform_documents.txt): say what and why, or cite a SPEC section:\n" + \
        "\n".join("%s:%d: %s" % finding for finding in found)
