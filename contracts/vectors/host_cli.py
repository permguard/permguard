# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for the WP-4.8 private CLI JSON shapes."""

import json
import sys


task = {
    "version": 1,
    "task_id": "decisions",
    "type": "decisions.ship",
    "provider_role": "member",
    "consumer_role": "coordinator",
    "selector": "plane/data/*",
    "resource_types": ["decision"],
    "required": True,
    "limits": {
        "max_body_bytes": 1048576,
        "max_concurrency": 4,
        "max_rate_per_minute": 600,
        "max_batch_records": 1000,
        "retention_seconds": 86400,
    },
    "assurance_requirements": ["operations.dual_control", "custody.hsm"],
}

tasks = [task]
narrowing = {"selector": "plane/data/*", "tasks": tasks}
assurance_result = {
    "approvals": [
        {
            "control": "operations.dual_control",
            "reason": "independent golden approval",
            "expires_at": "2099-01-01T00:00:00Z",
        }
    ],
    "evidence": [
        {
            "verifier": "golden-verifier",
            "evidence": "Z29sZGVuLWF0dGVzdGF0aW9u",
        }
    ],
}


vector = {
    "coordinator_addresses": [
        {
            "administration": "https://coordinator.example:9443",
            "peer": "https://coordinator.example:9443",
        },
        {
            "administration": "grpcs://coordinator.example:9443",
            "peer": "https://coordinator.example:9443",
        },
    ],
    "membership_tasks": tasks,
    "membership_narrowing": narrowing,
    "assurance_result": assurance_result,
    "unknown_nested_fields": {
        "tasks_limits": [
            {
                **task,
                "limits": {**task["limits"], "unexpected": "refuse me"},
            }
        ],
        "narrowing_task": {
            "selector": "plane/data/*",
            "tasks": [{**task, "unexpected": "refuse me"}],
        },
        "assurance_approval": {
            **assurance_result,
            "approvals": [
                {**assurance_result["approvals"][0], "unexpected": "refuse me"}
            ],
        },
        "assurance_evidence": {
            **assurance_result,
            "evidence": [
                {**assurance_result["evidence"][0], "unexpected": "refuse me"}
            ],
        },
    },
}

documents = {
    "tasks": tasks,
    "narrow": narrowing,
    "assurance-result": assurance_result,
    "vector": vector,
}
name = sys.argv[1] if len(sys.argv) == 2 else "vector"
if name not in documents:
    raise SystemExit(f"usage: {sys.argv[0]} [tasks|narrow|assurance-result|vector]")
print(json.dumps(documents[name], indent=2))
