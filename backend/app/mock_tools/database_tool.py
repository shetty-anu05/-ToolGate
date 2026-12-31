MOCK_DATABASE = {
    "research_records": [
        {
            "id": 1,
            "title": "AI Security Research",
            "status": "approved"
        },
        {
            "id": 2,
            "title": "Agent Access Control",
            "status": "in_review"
        }
    ]
}


def read_records(table: str) -> dict:
    if table not in MOCK_DATABASE:
        return {
            "success": False,
            "error": "Requested mock table does not exist."
        }

    return {
        "success": True,
        "table": table,
        "records": MOCK_DATABASE[table]
    }