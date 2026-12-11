"""Live end-to-end check against the running API + dashboard.

Usage:  python -m scripts.live_e2e_check
Requires: API on 127.0.0.1:8000, Streamlit on 127.0.0.1:8501.
"""
from __future__ import annotations

import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

BASE = "http://127.0.0.1:8000"
ok = fail = 0


def check(name: str, cond: bool, extra: str = "") -> None:
    global ok, fail
    if cond:
        ok += 1
        print(f"PASS {name} {extra}")
    else:
        fail += 1
        print(f"FAIL {name} {extra}")


def main() -> int:
    c = httpx.Client(timeout=120, trust_env=False)

    r = c.get(BASE + "/health").json()
    check("health", r["status"] == "ok")

    s = c.get(BASE + "/api/stats").json()
    check("stats", s["total_events"] > 0,
          f"events={s['total_events']} anomalies={s['total_anomalies']} "
          f"incidents={s['total_incidents']}")

    evs = c.get(BASE + "/api/events?limit=3&anomalous_only=true").json()
    check("events-feed", len(evs) == 3)

    inc = c.get(BASE + "/api/incidents?limit=50").json()
    check("incidents-list", len(inc) > 0, f"{len(inc)} incidents")
    crit = [i for i in inc if i["severity"] == "CRITICAL"]
    inc_uid = (crit or inc)[0]["incident_uid"]

    aa = c.get(BASE + f"/api/incidents/{inc_uid}/agent-analyses").json()
    roles = [a["agent_role"] for a in aa]
    check("agent-analyses", "DETECTIVE" in roles, f"roles={roles}")

    det = c.post(BASE + "/api/agents/detective/investigate",
                 json={"incident_uid": inc_uid}).json()
    check("detective-run",
          det["analysis"]["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL"),
          f"cat={det['analysis']['category']} llm={det['analysis']['llm_used']}")

    law = c.post(BASE + "/api/agents/lawyer/evaluate",
                 json={"incident_uid": inc_uid, "action_type": "BLOCK_IP",
                       "target": "203.0.113.42",
                       "justification": "live e2e test"}).json()
    check("lawyer-run",
          law["decision"] in ("ALLOW", "DENY", "REQUIRE_APPROVAL"),
          f"decision={law['decision']} evidence={law['evidence_count']}")

    scr = c.post(BASE + "/api/agents/scribe/generate",
                 json={"incident_uid": inc_uid}).json()
    pdf_exists = Path(scr["pdf_path"]).exists() if scr.get("pdf_path") else False
    check("scribe-run", scr["playbook_uid"].startswith("PB-"),
          f"pdf_exists={pdf_exists}")

    g = c.get(BASE + f"/api/incidents/{inc_uid}/attack-graph").json()
    check("attack-graph", len(g["nodes"]) > 0 and len(g["edges"]) > 0,
          f"nodes={len(g['nodes'])} blast={len(g['blast_radius']['critical_reachable'])}")

    ap = c.get(BASE + "/api/approvals").json()
    check("approvals", isinstance(ap, list), f"{len(ap)} requests")
    pend = [a for a in ap if a["status"] == "PENDING"]
    if pend:
        d = c.post(BASE + "/api/approvals/decide",
                   json={"action_id": pend[0]["action_id"], "approve": True,
                         "decided_by": "live-test"}).json()
        check("human-approval+sim",
              d["status"] == "APPROVED" and d["execution_status"] == "SIMULATED")
    else:
        check("human-approval+sim", True, "(no pending; all decided)")

    ps = c.get(BASE + "/api/compliance/policy-search",
               params={"q": "host isolation containment"}).json()
    check("policy-search", len(ps) > 0, f"top={ps[0]['doc_title'][:40]}")

    au = c.get(BASE + "/api/audit-logs?limit=10").json()
    check("audit-logs", len(au) > 0,
          f"{len(au)} rows, latest={au[0]['action'] if au else '-'}")

    mm = c.get(BASE + "/api/ops/model-metrics").json()
    check("model-metrics", mm["f1"] > 0.85, f"f1={mm['f1']} auc={mm['roc_auc']}")

    ll = c.get(BASE + "/api/llm/status").json()
    check("llm-status", ll["available"] is False, "(Ollama off -> rule-engine)")

    try:
        st = httpx.get("http://127.0.0.1:8501", timeout=30, trust_env=False)
        check("streamlit", st.status_code == 200)
    except Exception as e:
        check("streamlit", False, str(e)[:80])

    print(f"\nRESULT: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
