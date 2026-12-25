"""Pack the page and all the records into one file that opens anywhere. python -m clues.build"""

import base64
import re
from pathlib import Path

from .records import pack, records

HERE = Path(__file__).resolve().parent


def page():
    read = lambda name: (HERE / name).read_text(encoding="utf-8")  # noqa: E731
    font = lambda name: base64.b64encode((HERE / "page" / name).read_bytes()).decode()  # noqa: E731
    code = re.sub(r"^export ", "", read("case.js") + read("page/page.js"), flags=re.M)
    out = read("page/source.html")
    parts = {"@@SHOW@@": font("AlfaSlab.woff2"), "@@TEXT@@": font("LibreFranklin.woff2"), "@@TYPE@@": font("CourierPrime.woff2"), "@@DATA@@": pack(list(records())), "@@CODE@@": code}
    for key, value in parts.items():
        out = out.replace(key, value)
    return out


if __name__ == "__main__":
    (HERE / "index.html").write_text(page(), encoding="utf-8", newline="\n")
