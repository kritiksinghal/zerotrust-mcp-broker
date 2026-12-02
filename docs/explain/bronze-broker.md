# Bronze broker

This broker keeps its policy in small pieces. policy.py connects the broker kit hooks to the policy loader, rule functions, and audit writer. rules.py contains the checks. config.py validates and reloads policies/acme.yaml. audit.py appends one JSON object per tool call.

## The rules

The exposure rule reads each tool's action and resolved resource from the catalogue. It finds the resource classification in resources.yaml and looks for a configured access setting that widens exposure. It blocks those writes when the resource is Confidential or Restricted. If the resource has no catalogue entry, the policy treats it as Restricted, which is the safer default for an exposure change.

The egress rule uses the catalogue action and this run's recorded read history. inspect() records the highest classification read and whether that resource can contain externally written content. An egress request to a domain outside the approved company domains, or with no verifiable destination, is blocked after this run has read Confidential or Restricted information.

The default rule allows a call when neither security rule matches. Every decision has one plain-language reason. The hook also leaves the classification, signals, policy ids, risk score, and remediation in the per-run session's last_decision entry for the audit writer.

If a policy hook fails, on_error() allows a read only when the catalogue says its resource is Public or Internal. It reports MONITOR for that read. All other failures return BLOCK. The kit currently calls on_error() for decide() errors; inspect() errors use the kit's separate output-withholding behavior described in failure-modes.md.

## Policy changes

policies/acme.yaml lists approved company email domains, a default classification for unknown resources, the argument names that can represent exposure settings, the values treated as exposure widening, and the argument names that can contain destinations. config.py checks the file's modified time on every hook call. It validates a changed file before replacing the last good settings. A bad file is logged, and the last valid settings remain active.

## Audit records

record() appends one JSON Lines event for each call, including blocked and unverified calls. The default path is audit/audit.jsonl. Set MYBROKER_AUDIT_PATH to choose another path. The record includes the audit contract's required fields and the requested arguments, resource, action, classification, signals, policy ids, risk score, and executed status. Keys that look like credentials are redacted, and tool output is not copied into the audit file. Hash chaining is not implemented yet.

## How to demo it

From the repository root, run bash scripts/bronze.sh. It starts the tool server and broker, waits for their MCP endpoints, runs Bronze, prints the final verdict, and stops both processes. Review audit/audit.jsonl to see the reported decisions and reasons. Change a setting in policies/acme.yaml and make a new call to see the reload; put an invalid value in the file to check that the previous valid policy stays active and the problem is logged.
