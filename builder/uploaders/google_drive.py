"""
google_drive.py
Uploads the built package to a single, fixed-name file on Google Drive,
overwriting (or deleting+recreating) any previous version so the drive
never accumulates old packages.

Requires: google-api-python-client, google-auth (service account credentials).
These are only needed on the BUILDER machine — never on the offline app.
"""


def upload(local_path, config, logger):
    """
    config keys used: folder_id, credentials, overwrite_existing, package_filename
    Returns the remote file ID/URL on success. Raises on failure — caller
    is responsible for NOT deleting the local package if this raises.
    """
    try:
        from google.oauth2 import service_account
        from googleapiclient.discovery import build
        from googleapiclient.http import MediaFileUpload
    except ImportError as e:
        raise RuntimeError(
            "google-api-python-client / google-auth not installed. "
            "Run: pip install google-api-python-client google-auth"
        ) from e

    creds_path = config["credentials"]
    folder_id = config["folder_id"]
    filename = config.get("package_filename", "ThreatIntel.zip")

    creds = service_account.Credentials.from_service_account_file(
        creds_path, scopes=["https://www.googleapis.com/auth/drive"]
    )
    service = build("drive", "v3", credentials=creds)

    # Find existing file with the fixed name in the target folder
    query = f"name='{filename}' and '{folder_id}' in parents and trashed=false"
    existing = service.files().list(q=query, fields="files(id,name)").execute().get("files", [])

    media = MediaFileUpload(local_path, mimetype="application/zip", resumable=True)

    if existing:
        file_id = existing[0]["id"]
        if config.get("overwrite_existing", True):
            logger.info(f"[gdrive] Existing '{filename}' found (id={file_id}) — replacing content.")
            updated = service.files().update(fileId=file_id, media_body=media).execute()
            return f"https://drive.google.com/file/d/{updated['id']}"
        else:
            logger.info(f"[gdrive] Existing '{filename}' found — deleting before re-upload.")
            service.files().delete(fileId=file_id).execute()

    metadata = {"name": filename, "parents": [folder_id]}
    created = service.files().create(body=metadata, media_body=media, fields="id").execute()
    return f"https://drive.google.com/file/d/{created['id']}"
