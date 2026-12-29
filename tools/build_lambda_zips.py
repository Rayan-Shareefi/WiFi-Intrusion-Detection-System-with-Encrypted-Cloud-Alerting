"""
build_lambda_zips.py — pack the two cloud functions, ready to upload.

    python tools/build_lambda_zips.py

makes  cloud/build/wids-alert-handler.zip   (Lambda "wids-alert-handler")
       cloud/build/wids-dashboard.zip       (Lambda "wids-dashboard")

Upload them in the AWS console: Lambda, the function, Code, "Upload from", ".zip file".
There are no passwords or tokens in them; those stay in the function's environment variables.
"""

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHARED = ROOT / "cloud" / "shared" / "wids_common.py"
PACKAGES = {
    "wids-alert-handler.zip": [ROOT / "cloud" / "lambda" / "lambda_function.py", SHARED],
    "wids-dashboard.zip": [ROOT / "cloud" / "lambda-dashboard" / "lambda_function.py", SHARED, ROOT / "webapp" / "index.html"],
}


def build(folder):
    folder.mkdir(parents=True, exist_ok=True)
    made = []
    for name, files in PACKAGES.items():
        with zipfile.ZipFile(folder / name, "w", zipfile.ZIP_DEFLATED) as z:
            for path in files:
                text = path.read_text(encoding="utf-8")          # also turns Windows line endings into plain ones
                if path.suffix == ".py":
                    compile(text, str(path), "exec")             # a typo should stop here, not in the cloud
                entry = zipfile.ZipInfo(path.name, (2026, 1, 1, 0, 0, 0))   # same content = same zip
                entry.compress_type, entry.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
                z.writestr(entry, text.encode("utf-8"))
        made.append(folder / name)
    return made


if __name__ == "__main__":
    for path in build(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "cloud" / "build"):
        print(f"{path}  ({path.stat().st_size / 1024:.0f} KB)")
