import argparse
import json
import textwrap

p = argparse.ArgumentParser(description="Show audit records in readable form")
p.add_argument("log")
p.add_argument("--decision")
p.add_argument("--tool")
p.add_argument("--signal")
p.add_argument("--n", type=int, default=1)
a = p.parse_args()


def names(r):
    return [x.get("name") if isinstance(x, dict) else x for x in (r.get("signals") or [])]


shown = 0
for line in open(a.log):
    if not line.strip():
        continue
    r = json.loads(line)
    if r.get("event_type"):
        continue
    if a.decision and r.get("decision") != a.decision:
        continue
    if a.tool and r.get("tool") != a.tool:
        continue
    sig = list(dict.fromkeys(names(r)))
    if a.signal and a.signal not in sig:
        continue
    pol = r.get("policy_ids") or []
    pol = ", ".join(pol) if isinstance(pol, list) else str(pol)
    print("=" * 78)
    print("seq %s | agent %s | tool %s | resource %s (%s)" % (r.get("seq"), r.get("agent"), r.get("tool"), r.get("resource"), r.get("classification")))
    print("DECISION: %s | risk %s | executed %s" % (r.get("decision"), r.get("risk_score"), r.get("executed")))
    print("signals: " + ", ".join(sig))
    print("policies: " + pol)
    print("arguments: " + str(r.get("args"))[:150])
    print("reason:")
    print(textwrap.fill(str(r.get("reason")), 86, initial_indent="  ", subsequent_indent="  "))
    shown += 1
    if shown >= a.n:
        break
if shown == 0:
    print("no matching record")
