"""Auditbeat (Linux auditd) schema.

Auditbeat ships Linux ``auditd`` execve / file-integrity telemetry in ECS form.
Unlike Sysmon there are no numeric event codes — process executions are
``event.module:auditd`` with ``event.action:"executed"`` — and there is NO
``process.command_line``; the full command is in ``process.title`` and the argv
vector is in the ``process.args`` keyword array. Mapping ``command_line`` ->
``process.title`` keeps schema-aware tooling (get_field_mapping, the
field-population guard) correct for this source, which previously fell back to
the Sysmon schema (``detect_schema_for_index('auditbeat-*')`` returned nothing).
"""

from .base import EventTypeDefinition, LogSourceSchema, LogSourceType

AUDITD_SCHEMA = LogSourceSchema(
    name="Auditbeat (Linux auditd)",
    schema_id="auditd",
    source_type=LogSourceType.AUDITBEAT,
    description="Linux auditd execve / file-integrity telemetry shipped by Auditbeat in ECS form.",
    index_patterns=[
        "auditbeat-*",
        ".ds-auditbeat-*",
        "logs-auditd.log-*",
    ],
    field_prefix="",  # ECS fields are at root level
    common_fields={
        "hostname": "host.name",
        "timestamp": "@timestamp",
        "user": "user.name",
        "user_id": "user.id",
        "agent_id": "agent.id",
        "agent_name": "agent.name",
        "event_module": "event.module",
        "event_action": "event.action",
        "event_category": "event.category",
        "event_outcome": "event.outcome",
    },
    timestamp_field="@timestamp",
    host_field="host.name",
    event_code_field="event.action",  # auditd uses event.action ("executed"), not numeric codes
    event_types={
        # Process execution (auditd execve)
        "process_create": EventTypeDefinition(
            event_code="executed",
            description="Process executed (auditd execve)",
            category="process",
            fields={
                "source_process": "process.executable",
                "executable": "process.executable",
                "process_name": "process.name",
                "process_id": "process.pid",
                # auditbeat has NO process.command_line; the full command is process.title
                "command_line": "process.title",
                "process_title": "process.title",
                "args": "process.args",
                "working_directory": "process.working_directory",
                "user": "user.name",
                "user_id": "user.id",
                "parent_process_id": "process.parent.pid",
                "syscall": "auditd.data.syscall",
                "outcome": "event.outcome",
            },
        ),
        # File integrity (auditbeat file_integrity module)
        "file_event": EventTypeDefinition(
            event_code="",
            description="File integrity change (auditbeat file_integrity)",
            category="file",
            fields={
                "target_filename": "file.path",
                "file_name": "file.name",
                "file_extension": "file.extension",
                "file_hash_sha256": "file.hash.sha256",
                "user": "user.name",
            },
        ),
        # Authentication (auditd user logins)
        "authentication": EventTypeDefinition(
            event_code="",
            description="Authentication / login event (auditd)",
            category="authentication",
            fields={
                "user": "user.name",
                "user_id": "user.id",
                "source_ip": "source.ip",
                "outcome": "event.outcome",
            },
        ),
    },
)
