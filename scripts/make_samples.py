"""Write the generated sample files to ./samples (or the folder given) for trying the tool by hand.

    python scripts/make_samples.py
    file-sanitizer scan samples
    file-sanitizer clean samples -o samples-clean
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tests.fixtures import ALL  # noqa: E402

out = Path(sys.argv[1] if len(sys.argv) > 1 else "samples")
out.mkdir(exist_ok=True)
for name, build in ALL.items():
    (out / name).write_bytes(build())
print(f"wrote {len(ALL)} samples to {out}/")
