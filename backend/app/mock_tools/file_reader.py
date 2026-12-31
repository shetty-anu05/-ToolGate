
from pathlib import Path

MOCK_FILES_DIR = (
    Path(__file__).resolve().parent.parent.parent / "mock_data"
)


def get_safe_path(resource: str):
    base_dir = MOCK_FILES_DIR.resolve()
    requested_file = (base_dir / resource).resolve()

    if not requested_file.is_relative_to(base_dir):
        return None

    return requested_file


def read_file(resource: str) -> dict:
    requested_file = get_safe_path(resource)

    if requested_file is None:
        return {
            "success": False,
            "error": "Access outside the mock directory is blocked."
        }

    if not requested_file.is_file():
        return {
            "success": False,
            "error": "Requested mock file does not exist."
        }

    try:
        return {
            "success": True,
            "resource": resource,
            "content": requested_file.read_text(encoding="utf-8")
        }
    except OSError:
        return {
            "success": False,
            "error": "Unable to read the requested mock file."
        }


def write_file(resource: str, content: str) -> dict:
    requested_file = get_safe_path(resource)

    if requested_file is None:
        return {
            "success": False,
            "error": "Access outside the mock directory is blocked."
        }

    if not requested_file.exists():
        return {
            "success": False,
            "error": "File does not exist. Creating new files is disabled."
        }

    if not requested_file.is_file():
        return {
            "success": False,
            "error": "Requested resource is not a file."
        }

    try:
        requested_file.write_text(content, encoding="utf-8")

        return {
            "success": True,
            "resource": resource,
            "message": "File updated successfully."
        }

    except OSError:
        return {
            "success": False,
            "error": "Unable to write to the requested file."
        }
