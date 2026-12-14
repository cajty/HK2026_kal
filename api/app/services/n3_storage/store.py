"""Read/write archived objects and manifests in MinIO N3 (WORM)."""

from app.core.storage import bind_archive_store

NODE = "n3"
bind_archive_store(globals(), NODE)
