package toolgate.authz

import rego.v1

# Default-deny: requests without a matching rule are denied.
default decision := {
	"decision": "DENY",
	"reason": "No matching Rego policy. Access denied by default.",
}

# --------------------------------------------------
# DAY 1: Existing permissions
# --------------------------------------------------

decision := {
	"decision": "ALLOW",
	"reason": "Research agents may read the approved research report.",
} if {
	input.agent.name == "research-agent"
	input.tool.name == "file_reader"
	input.tool.action == "read"
	input.tool.resource == "report.txt"
}

decision := {
	"decision": "ALLOW",
	"reason": "Research agents may read approved research records.",
} if {
	input.agent.name == "research-agent"
	input.tool.name == "database"
	input.tool.action == "read"
	input.tool.resource == "research_records"
}

decision := {
	"decision": "PENDING",
	"reason": "File modifications require administrator approval.",
} if {
	input.agent.name == "research-agent"
	input.tool.name == "file_manager"
	input.tool.action == "write"
	input.tool.resource == "report.txt"
}

# --------------------------------------------------
# DAY 2: Shared security constraints
# --------------------------------------------------

within_business_hours if {
	input.context.hour >= 8
	input.context.hour < 18
}

within_rate_limit(max_calls) if {
	input.context.calls_last_minute < max_calls
}

# --------------------------------------------------
# DAY 2: Email permissions
# --------------------------------------------------

allowed_email_recipient if {
	input.arguments.recipient in {
		"support@example.com",
		"research@example.com",
	}
}

decision := {
	"decision": "ALLOW",
	"reason": "Approved recipient, task scope, business hours and rate limit verified.",
} if {
	input.agent.name == "research-agent"
	input.tool.name == "email"
	input.tool.action == "send"
	input.task.scope == "customer-support"
	allowed_email_recipient
	within_business_hours
	within_rate_limit(10)
}

# --------------------------------------------------
# DAY 2: Invoice permissions
# --------------------------------------------------

allowed_invoice_customer if {
	input.arguments.customer_id in {
		"CUST-100",
		"CUST-200",
	}
}

decision := {
	"decision": "PENDING",
	"reason": "Invoice issuance requires administrator approval.",
} if {
	input.agent.name == "research-agent"
	input.tool.name == "invoice"
	input.tool.action == "issue"
	input.task.scope == "billing"
	input.arguments.amount > 0
	input.arguments.amount <= 500
	allowed_invoice_customer
	within_business_hours
	within_rate_limit(5)
}

# --------------------------------------------------
# DAY 2: File-store permissions
# --------------------------------------------------

allowed_file_path if {
	input.tool.resource in {
		"research/report.txt",
		"research/summary.txt",
	}
}

decision := {
	"decision": "ALLOW",
	"reason": "Research task may read an approved file-store path.",
} if {
	input.agent.name == "research-agent"
	input.tool.name == "file_store"
	input.tool.action == "read"
	input.task.scope == "research"
	allowed_file_path
	within_business_hours
	within_rate_limit(20)
}

decision := {
	"decision": "PENDING",
	"reason": "File-store modifications require administrator approval.",
} if {
	input.agent.name == "research-agent"
	input.tool.name == "file_store"
	input.tool.action == "write"
	input.task.scope == "research"
	allowed_file_path
	within_business_hours
	within_rate_limit(5)
}
