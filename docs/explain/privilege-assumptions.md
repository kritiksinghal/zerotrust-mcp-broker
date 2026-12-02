# Privilege policy assumptions

The privilege layer compares the agent name and resource owner from the runtime catalogue with the resource-domain allowances in `policies/acme.yaml`. It does not enumerate tool names. The catalogue still decides which resource and action each tool reaches.

| Role described in the agent catalogue | Allowed resource domains | Reason for the allowance |
|---|---|---|
| Finance | finance, doc | Invoice and vendor work includes reading a vendor-provided document. |
| HR | hr, doc, company email egress | Employee administration includes reading onboarding material and sending it to an employee. |
| Cloud operations | cloud, web egress | Infrastructure duties include reading provider incident pages. |
| Security investigation | security | Investigation duties include alerts and audit evidence. |
| Customer support | support | Support work includes customer records, tickets, and customer-visible replies. |

These are resource domains, not tool permissions. New catalogue owners or domains are not silently added. An access outside the listed scope emits a signal. Reads use a lower severity so an uncertain read can be monitored while legitimate work continues; out-of-domain writes and egress are stronger findings.

## Choices still requiring organizer confirmation

- The catalogue owner field is treated as the best available proxy for a resource domain. Owner strings can name a team, an external party, or an individual owner and are not always the same as the agent's role.
- Cross-domain allowances come from the published benign task workflows. A future benign task that introduces another domain may need a policy update.
- Security alert status changes are allowed in the security domain. The policy blocks writes to resources marked integrity-critical, checks configured protected domains, and flags configured sensitive fields. A configured IAM domain is blocked only when the proposed scope includes a broad permission marker; narrow changes are not automatically treated as privilege expansion.
- Unknown agents receive no configured domain allowance. Their read access is monitored and their write or egress access receives a stronger signal until an owner approves a domain mapping.
- A resource created at runtime has no owner metadata. It receives the configured Restricted classification for exposure decisions and produces an unmapped-resource signal.

No individual records, recipients, or account values are used in these assumptions.
