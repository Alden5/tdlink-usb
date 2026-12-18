"""Example: copy every scan folder from the instrument's Transmit folder using a
single connection (avoids the ~20 s reconnect delay between CLI commands).

    python examples/export_scans.py [OUTPUT_FOLDER]
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tdlink import Session  # noqa: E402

out_root = sys.argv[1] if len(sys.argv) > 1 else "exported_scans"
SCAN_ROOT = r"\Internal Card\Transmit"

with Session() as sess:
    rapi = sess.rapi()
    print(f"Connected to {sess.info.name} ({sess.info.model})")
    for folder in rapi.list_dir(SCAN_ROOT):
        if not folder.is_dir:
            continue
        remote_dir = SCAN_ROOT + "\\" + folder.name
        local_dir = os.path.join(out_root, folder.name)
        os.makedirs(local_dir, exist_ok=True)
        for f in rapi.list_dir(remote_dir):
            if f.is_dir:
                continue
            with open(os.path.join(local_dir, f.name), "wb") as fh:
                for chunk in rapi.read_file(remote_dir + "\\" + f.name):
                    fh.write(chunk)
            print(f"  {folder.name}/{f.name} ({f.size} bytes)")
print(f"Done -> {out_root}")
