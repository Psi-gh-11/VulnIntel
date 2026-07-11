"""
local_folder.py
A "shared drive" that's just a local/network path — useful for testing the
Builder's upload step without configuring any real cloud provider, and a
reasonable stand-in for an internal network share in air-gapped setups.
config["folder_id"] is reused here as the destination directory path.
"""
import os
import shutil


def upload(local_path, config, logger):
    dest_dir = config["folder_id"]  # reused as a plain path for this provider
    os.makedirs(dest_dir, exist_ok=True)

    filename = config.get("package_filename", "ThreatIntel.zip")
    dest_path = os.path.join(dest_dir, filename)

    if os.path.exists(dest_path) and config.get("overwrite_existing", True):
        logger.info(f"[local_folder] Replacing existing '{dest_path}'.")
        os.remove(dest_path)

    shutil.copy2(local_path, dest_path)
    logger.info(f"[local_folder] Copied package to '{dest_path}'.")
    return dest_path
