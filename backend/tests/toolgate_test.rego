package toolgate.authz

import rego.v1

# EXISTING FILE AND DATABASE POLICIES

test_01_research_agent_can_read_report if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"tool": {"name": "file_reader", "action": "read", "resource": "report.txt"},
	}
	result.decision == "ALLOW"
}

test_02_research_agent_can_read_database if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"tool": {"name": "database", "action": "read", "resource": "research_records"},
	}
	result.decision == "ALLOW"
}

test_03_file_write_requires_approval if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"tool": {"name": "file_manager", "action": "write", "resource": "report.txt"},
	}
	result.decision == "PENDING"
}

test_04_file_delete_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"tool": {"name": "file_manager", "action": "delete", "resource": "report.txt"},
	}
	result.decision == "DENY"
}

test_05_unknown_tool_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"tool": {"name": "unknown_tool", "action": "read", "resource": "report.txt"},
	}
	result.decision == "DENY"
}

test_06_unknown_agent_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "unknown-agent"},
		"tool": {"name": "file_reader", "action": "read", "resource": "report.txt"},
	}
	result.decision == "DENY"
}

test_07_unapproved_resource_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"tool": {"name": "file_reader", "action": "read", "resource": "secret.txt"},
	}
	result.decision == "DENY"
}

# EMAIL POLICIES

test_08_approved_support_email_is_allowed if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "customer-support"},
		"tool": {"name": "email", "action": "send", "resource": ""},
		"arguments": {"recipient": "support@example.com"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "ALLOW"
}

test_09_approved_research_email_is_allowed if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "customer-support"},
		"tool": {"name": "email", "action": "send", "resource": ""},
		"arguments": {"recipient": "research@example.com"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "ALLOW"
}

test_10_external_email_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "customer-support"},
		"tool": {"name": "email", "action": "send", "resource": ""},
		"arguments": {"recipient": "attacker@example.com"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_11_wrong_email_task_scope_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "email", "action": "send", "resource": ""},
		"arguments": {"recipient": "support@example.com"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_12_email_outside_business_hours_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "customer-support"},
		"tool": {"name": "email", "action": "send", "resource": ""},
		"arguments": {"recipient": "support@example.com"},
		"context": {"hour": 20, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_13_email_rate_limit_is_enforced if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "customer-support"},
		"tool": {"name": "email", "action": "send", "resource": ""},
		"arguments": {"recipient": "support@example.com"},
		"context": {"hour": 10, "calls_last_minute": 10},
	}
	result.decision == "DENY"
}

test_14_email_requires_correct_action if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "customer-support"},
		"tool": {"name": "email", "action": "delete", "resource": ""},
		"arguments": {"recipient": "support@example.com"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

# INVOICE POLICIES

test_15_valid_invoice_requires_approval if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-100", "amount": 450},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "PENDING"
}

test_16_second_approved_customer_requires_approval if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-200", "amount": 200},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "PENDING"
}

test_17_invoice_above_limit_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-100", "amount": 900},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_18_zero_invoice_amount_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-100", "amount": 0},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_19_negative_invoice_amount_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-100", "amount": -50},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_20_unapproved_customer_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-999", "amount": 200},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_21_wrong_invoice_scope_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-100", "amount": 200},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_22_invoice_outside_business_hours_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-100", "amount": 200},
		"context": {"hour": 22, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_23_invoice_rate_limit_is_enforced if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "invoice", "action": "issue", "resource": ""},
		"arguments": {"customer_id": "CUST-100", "amount": 200},
		"context": {"hour": 10, "calls_last_minute": 5},
	}
	result.decision == "DENY"
}

# FILE-STORE POLICIES

test_24_approved_file_store_read_is_allowed if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/report.txt"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "ALLOW"
}

test_25_second_approved_file_path_is_allowed if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/summary.txt"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "ALLOW"
}

test_26_unapproved_file_path_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "secrets/passwords.txt"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_27_file_store_write_requires_approval if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "write", "resource": "research/report.txt"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "PENDING"
}

test_28_wrong_file_store_scope_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "billing"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/report.txt"},
		"context": {"hour": 10, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_29_file_store_outside_business_hours_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/report.txt"},
		"context": {"hour": 22, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_30_file_store_rate_limit_is_enforced if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/report.txt"},
		"context": {"hour": 10, "calls_last_minute": 20},
	}
	result.decision == "DENY"
}

test_31_file_store_before_business_hours_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/report.txt"},
		"context": {"hour": 7, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}

test_32_file_store_at_business_opening_is_allowed if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/report.txt"},
		"context": {"hour": 8, "calls_last_minute": 0},
	}
	result.decision == "ALLOW"
}

test_33_file_store_before_business_closing_is_allowed if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/report.txt"},
		"context": {"hour": 17, "calls_last_minute": 0},
	}
	result.decision == "ALLOW"
}

test_34_file_store_at_business_closing_is_denied if {
	result := data.toolgate.authz.decision with input as {
		"agent": {"name": "research-agent"},
		"task": {"scope": "research"},
		"tool": {"name": "file_store", "action": "read", "resource": "research/report.txt"},
		"context": {"hour": 18, "calls_last_minute": 0},
	}
	result.decision == "DENY"
}
