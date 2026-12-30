#!/usr/bin/env python3
"""Writes the copyright notices at the start of the modules into one file,
which goes into the archives of a release next to LICENSE and CREDITS.

    python maint/notices.py NOTICES
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def notice(path):
    """The comments before the code of a module, without its documentation."""
    lines = []
    block = False
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if block or text.startswith("/*"):
            block = "*/" not in text
            text = re.sub(r"^(/\*+|\*(?!/))|\*+/$", "", text)
        elif text.startswith("//!"):
            continue
        elif text.startswith("//") and not text.startswith("///"):
            text = text[2:]
        elif text:
            break
        lines.append(text.removeprefix(" ").rstrip())
    return "\n".join(lines).strip()


def main():
    modules = {}
    for path in sorted(ROOT.glob("crates/*/src/**/*.rs")):
        text = notice(path)
        if "Copyright" in text:
            modules.setdefault(text, []).append(path.relative_to(ROOT).as_posix())
        elif re.search(r"Copyright \(c\)", path.read_text(encoding="utf-8"), re.I):
            sys.exit(f"{path}: the notice is not at the start")
    parts = ["The program contains modules with these notices."]
    parts += ["\n".join(names) + "\n\n" + text for text, names in modules.items()]
    line = "\n\n" + "-" * 72 + "\n\n"
    with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as file:
        file.write(line.join(parts) + "\n")
    print(f"{len(modules)} notices of {sum(map(len, modules.values()))} modules")


main()
