from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent.parent / "mock_data" / "file_store"

ALLOWED_FILES = {
    "research/report.txt",
    "research/summary.txt"
}


def resolve_file(resource: str):
    """Resolve an approved file path safely."""

    if not isinstance(resource, str) or resource not in ALLOWED_FILES:
        return None

    base = BASE_DIR.resolve()
    target = (base / resource).resolve()

    if not target.is_relative_to(base):
        return None

    return target


def read_file_store(resource: str):
    target = resolve_file(resource)

    if target is None:
        return {
            "success": False,
            "error": "File path is not approved."
        }

    if not target.is_file():
        return {
            "success": False,
            "error": "File does not exist."
        }

    return {
        "success": True,
        "resource": resource,
        "content": target.read_text(encoding="utf-8")
    }


def write_file_store(resource: str, content: str):
    target = resolve_file(resource)

    if target is None:
        return {
            "success": False,
            "error": "File path is not approved."
        }

    if not isinstance(content, str):
        return {
            "success": False,
            "error": "Content must be a string."
        }

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

    return {
        "success": True,
        "message": "Mock file-store write completed.",
        "resource": resource
    }
