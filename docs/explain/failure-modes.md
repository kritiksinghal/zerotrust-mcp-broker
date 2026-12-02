# Broker failure modes

Read-only tools on Public or Internal resources fail open as MONITOR to preserve availability while surfacing the hook error for review.

Reads on Confidential or Restricted resources fail closed as BLOCK because a hook error must not expose more sensitive data.

Writes and egress fail closed at every classification because an unevaluated change or outbound transfer could have a lasting effect.

Unknown actions and resources fail closed as BLOCK. Unknown resources use Restricted as the safer default for exposure-widening actions.

The current kit invokes on_error() when decide() raises. Its inspect() exception path does not invoke on_error(): it withholds output and reports MONITOR for a prior ALLOW. This differs from the broader hook description in docs/broker-contract.md and should be clarified with the organizers.
