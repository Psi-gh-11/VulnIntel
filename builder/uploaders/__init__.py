"""
builder/uploaders/
Pluggable shared-drive upload backends. Add a new provider by creating a
module here with an `upload(local_path, config, logger) -> str` function,
then registering it in UPLOADERS below. Nothing else needs to change.
"""
from . import google_drive, onedrive, sharepoint, local_folder

UPLOADERS = {
    "google_drive": google_drive.upload,
    "onedrive": onedrive.upload,
    "sharepoint": sharepoint.upload,
    "local_folder": local_folder.upload,  # useful for testing without any cloud account
}


def get_uploader(shared_drive_type):
    if shared_drive_type not in UPLOADERS:
        raise ValueError(
            f"Unknown shared_drive_type '{shared_drive_type}'. "
            f"Available: {list(UPLOADERS.keys())}"
        )
    return UPLOADERS[shared_drive_type]
