package toolgate.authz

import rego.v1

default decision := {
    "decision": "DENY",
    "reason": "No matching Rego policy. Access denied by default."
}

decision := {
    "decision": "ALLOW",
    "reason": "Research agents may read the approved research report."
} if {
    input.agent.name == "research-agent"
    input.tool.name == "file_reader"
    input.tool.action == "read"
    input.tool.resource == "report.txt"
}

decision := {
    "decision": "ALLOW",
    "reason": "Research agents may read approved research records."
} if {
    input.agent.name == "research-agent"
    input.tool.name == "database"
    input.tool.action == "read"
    input.tool.resource == "research_records"
}

decision := {
    "decision": "PENDING",
    "reason": "File modifications require administrator approval."
} if {
    input.agent.name == "research-agent"
    input.tool.name == "file_manager"
    input.tool.action == "write"
    input.tool.resource == "report.txt"
}

decision := {
    "decision": "DENY",
    "reason": "Research agents cannot delete files."
} if {
    input.agent.name == "research-agent"
    input.tool.name == "file_manager"
    input.tool.action == "delete"
}
