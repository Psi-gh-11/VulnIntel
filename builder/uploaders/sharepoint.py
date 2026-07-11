"""
sharepoint.py
SharePoint document libraries are also reachable via Microsoft Graph, so
this reuses the same auth flow as onedrive.py but targets a site's drive.
config["credentials"] JSON needs: {tenant_id, client_id, client_secret,
site_id, drive_id}.
"""


def upload(local_path, config, logger):
    try:
        import requests
        import msal
    except ImportError as e:
        raise RuntimeError("msal / requests not installed. Run: pip install msal requests") from e

    import json
    with open(config["credentials"]) as f:
        creds = json.load(f)

    app = msal.ConfidentialClientApplication(
        creds["client_id"],
        authority=f"https://login.microsoftonline.com/{creds['tenant_id']}",
        client_credential=creds["client_secret"],
    )
    token = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
    if "access_token" not in token:
        raise RuntimeError(f"SharePoint auth failed: {token.get('error_description')}")

    filename = config.get("package_filename", "ThreatIntel.zip")
    site_drive_id = creds["drive_id"]
    folder_id = config["folder_id"]
    url = f"https://graph.microsoft.com/v1.0/drives/{site_drive_id}/items/{folder_id}:/{filename}:/content"

    headers = {"Authorization": f"Bearer {token['access_token']}"}
    with open(local_path, "rb") as f:
        resp = requests.put(url, headers=headers, data=f.read())

    if resp.status_code not in (200, 201):
        raise RuntimeError(f"SharePoint upload failed: {resp.status_code} {resp.text}")

    logger.info(f"[sharepoint] Uploaded/replaced '{filename}'.")
    return resp.json().get("webUrl", "")
