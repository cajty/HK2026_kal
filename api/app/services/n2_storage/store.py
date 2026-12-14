"""Read/write archived objects and manifests in MinIO N2 (WORM)."""

from app.core.storage import bind_archive_store

NODE = "n2"
bind_archive_store(globals(), NODE)
