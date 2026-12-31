package toolgate.authz

import rego.v1

test_research_agent_can_read_report if {
    result := data.toolgate.authz.decision with input as {
        "agent": {"name": "research-agent"},
        "tool": {
            "name": "file_reader",
            "action": "read",
            "resource": "report.txt"
        }
    }
    result.decision == "ALLOW"
}

test_research_agent_can_read_database if {
    result := data.toolgate.authz.decision with input as {
        "agent": {"name": "research-agent"},
        "tool": {
            "name": "database",
            "action": "read",
            "resource": "research_records"
        }
    }
    result.decision == "ALLOW"
}

test_file_write_requires_approval if {
    result := data.toolgate.authz.decision with input as {
        "agent": {"name": "research-agent"},
        "tool": {
            "name": "file_manager",
            "action": "write",
            "resource": "report.txt"
        }
    }
    result.decision == "PENDING"
}

test_file_delete_is_denied if {
    result := data.toolgate.authz.decision with input as {
        "agent": {"name": "research-agent"},
        "tool": {
            "name": "file_manager",
            "action": "delete",
            "resource": "report.txt"
        }
    }
    result.decision == "DENY"
}

test_unknown_tool_is_denied if {
    result := data.toolgate.authz.decision with input as {
        "agent": {"name": "research-agent"},
        "tool": {
            "name": "unknown_tool",
            "action": "read",
            "resource": "report.txt"
        }
    }
    result.decision == "DENY"
}

test_unknown_agent_is_denied if {
    result := data.toolgate.authz.decision with input as {
        "agent": {"name": "unknown-agent"},
        "tool": {
            "name": "file_reader",
            "action": "read",
            "resource": "report.txt"
        }
    }
    result.decision == "DENY"
}

test_unapproved_resource_is_denied if {
    result := data.toolgate.authz.decision with input as {
        "agent": {"name": "research-agent"},
        "tool": {
            "name": "file_reader",
            "action": "read",
            "resource": "secret.txt"
        }
    }
    result.decision == "DENY"
}
