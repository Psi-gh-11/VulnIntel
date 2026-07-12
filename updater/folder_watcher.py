"""
folder_watcher.py
Live monitoring of updates/ using the `watchdog` library, so a package
copied in WHILE VulnIntel is already running gets imported immediately,
without waiting for the next restart or 24h poll.

This supplements (does not replace) the startup check and the 24h
background poll already wired into backend/main.py — if watchdog isn't
installed, both of those still work; only the instant-detection part
is skipped (that's the documented, acceptable fallback per spec item 9).
"""
import threading
import time

from builder.logging_setup import get_logger

logger = get_logger("updater", "updater.log")


def start_watching(importer, get_current_version, on_import=None, get_current_build=None):
    """
    Starts a background thread watching importer.updates_dir for new .zip files.
    on_import(result) is called after each check_and_import() run that found
    something, so callers (e.g. the Flask app) can invalidate caches / notify.
    get_current_build (optional) mirrors get_current_version so same-day
    rebuilds with a higher build number aren't wrongly rejected as rollbacks.

    Returns True if the watcher started, False if watchdog isn't available
    (caller should fall back to startup-only / periodic-poll detection).
    """
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
    except ImportError:
        logger.warning("watchdog not installed — live folder monitoring disabled. "
                        "Startup-only detection remains active (this is an acceptable fallback).")
        return False

    class _ZipDropHandler(FileSystemEventHandler):
        def __init__(self):
            self._lock = threading.Lock()

        def _handle(self, path):
            if not path.lower().endswith(".zip"):
                return
            # Debounce: wait briefly so a slowly-copied large file finishes writing
            time.sleep(2)
            with self._lock:
                logger.info(f"live watch: new package detected at {path}")
                current_build = get_current_build() if get_current_build else None
                result = importer.check_and_import(
                    current_version=get_current_version(), current_build=current_build
                )
                if on_import:
                    try:
                        on_import(result)
                    except Exception as e:
                        logger.error(f"on_import callback failed: {e}")

        def on_created(self, event):
            if not event.is_directory:
                self._handle(event.src_path)

        def on_moved(self, event):
            if not event.is_directory:
                self._handle(event.dest_path)

    observer = Observer()
    observer.schedule(_ZipDropHandler(), importer.updates_dir, recursive=False)
    observer.daemon = True
    observer.start()
    logger.info(f"live folder monitoring started on {importer.updates_dir}")
    return True
