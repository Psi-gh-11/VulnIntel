"""
ThreatIntelBuilder.py
This is the file that lives on the shared drive alongside ThreatIntel.zip
(per the "only two files" requirement). It's a thin, self-contained entry
point — the real implementation lives in build_package.py and uploaders/,
which should be distributed together with this file if run from the
shared drive rather than from a full checkout of the repo.

Usage (identical to build_package.py):
    python ThreatIntelBuilder.py --config config/builder_config.json --sign-key keys/private_key.pem
"""
from build_package import build, load_config, DEFAULT_CONFIG_PATH  # noqa: F401
import argparse
import json
import os

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None)
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--skip", nargs="*", default=[])
    ap.add_argument("--sign-key", default=None)
    ap.add_argument("--nvd-api-key", default=None)
    ap.add_argument("--no-upload", action="store_true")
    args = ap.parse_args()

    cfg = load_config(args.config)
    out_path = args.out or cfg.get("package_filename", "ThreatIntel.zip")
    nvd_key = args.nvd_api_key or cfg.get("nvd_api_key")
    sign_key_path = args.sign_key or os.environ.get("PRIVATE_KEY_PATH") or cfg.get("private_key_path")

    summary = build(out_path, skip=args.skip or cfg.get("skip_datasets", []),
                     private_key_path=sign_key_path, nvd_api_key=nvd_key,
                     config=cfg, do_upload=not args.no_upload)
    print(json.dumps(summary, indent=2))
