"""Autonomous Defense Engine.

Runs the full pipeline WITHOUT user input, cycle after cycle:
  incoming requests (synthetic live traffic) -> ingestion -> ML scoring ->
  anomaly clustering -> incident creation -> Detective investigation ->
  Lawyer compliance evaluation -> Scribe playbook -> approval/simulated
  response -> audit. Every stage records its output in pipeline_steps,
  so the dashboard can stream the agents' live process and results.

Runs as a daemon thread inside the FastAPI process.
"""
from __future__ import annotations

import datetime as dt
import logging
import random
import threading
import time
import uuid

from sqlalchemy import select

from backend.agents.detective_agent import investigate
from backend.agents.lawyer_agent import evaluate_and_store
from backend.agents.scribe_agent import generate_and_store
from backend.database.db import SessionLocal
from backend.database.models import (
    AgentAnalysis, AuditLog, Incident, PipelineRun, PipelineStep,
    SecurityEvent,
)
from backend.database.seed import ingest_events
from backend.dataset.generator import generate_dataset
from backend.detection.isolation_forest import DetectionEngine
from backend.detection.preprocessing import build_features, events_to_dataframe
from backend.response.simulation import propose_action

log = logging.getLogger(__name__)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class AutoDefenseEngine:
    def __init__(self):
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.running = False
        self.cycles = 0
        self.last_error: str | None = None
        self.interval_seconds = 12
        self.batch_size = 60
        self._engine_model = None

    # ── lifecycle ───────────────────────────────────────────────────────
    def start(self, interval_seconds: int = 12, batch_size: int = 60) -> bool:
        with self._lock:
            if self.running:
                return False
            self._stop.clear()
            self.interval_seconds = max(4, interval_seconds)
            self.batch_size = max(10, min(300, batch_size))
            self.running = True
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="auto-defense-engine")
        self._thread.start()
        log.info("Auto-defense engine started (interval=%ss batch=%s)",
                 self.interval_seconds, self.batch_size)
        return True

    def stop(self) -> bool:
        with self._lock:
            if not self.running:
                return False
            self._stop.set()
            self.running = False
        return True

    def status(self) -> dict:
        return {"running": self.running, "cycles": self.cycles,
                "interval_seconds": self.interval_seconds,
                "batch_size": self.batch_size,
                "last_error": self.last_error}

    # ── main loop ───────────────────────────────────────────────────────
    def _loop(self):
        while not self._stop.is_set():
            try:
                self._cycle()
                self.last_error = None
            except Exception as exc:  # keep the engine alive
                self.last_error = f"{type(exc).__name__}: {exc}"
                log.exception("engine cycle failed")
            self._stop.wait(self.interval_seconds)
        log.info("Auto-defense engine stopped")

    # ── one autonomous cycle ────────────────────────────────────────────
    def _cycle(self) -> str | None:
        run_uid = f"RUN-{_now().strftime('%H%M%S')}-{uuid.uuid4().hex[:4]}"
        rng = random.Random(int(time.time()))
        db = SessionLocal()
        n_step = 0

        def step(agent: str, stage: str, output: dict, status: str = "DONE"):
            nonlocal n_step
            db.add(PipelineStep(run_id=run_.id, step_order=n_step,
                                agent=agent, stage=stage, status=status,
                                output=output))
            db.commit()
            n_step += 1

        run_ = PipelineRun(run_uid=run_uid, status="RUNNING")
        db.add(run_)
        db.commit()
        self.cycles += 1

        try:
            # 1 ── incoming requests: fresh synthetic traffic, timestamped now
            attack_share = rng.choice([0.10, 0.18, 0.25])
            ds = generate_dataset(target_size=self.batch_size, seed=rng.randint(1, 10**6),
                                  attack_share=attack_share, scenario_share=0.5,
                                  days=1)
            now = _now()
            for e in ds.events:
                e["timestamp"] = now - dt.timedelta(
                    seconds=rng.uniform(0, self.interval_seconds))
                e["dataset_split"] = "live"
                e["event_uid"] = f"LIVE-{uuid.uuid4().hex[:12]}"
            n_ingested = ingest_events(db, ds.events, batch_size=500)
            run_.n_events = n_ingested
            step("engine", "REQUESTS_RECEIVED",
                 {"ingested": n_ingested, "attack_share": attack_share,
                  "note": "synthetic live traffic (replay)"})

            # 2 ── ML anomaly scoring
            evs = db.execute(
                select(SecurityEvent)
                .where(SecurityEvent.dataset_split == "live",
                       SecurityEvent.event_uid.like("LIVE-%"))
                .order_by(SecurityEvent.id.desc())
                .limit(self.batch_size)
            ).scalars().all()
            data = [dict(timestamp=e.timestamp, src_ip=e.src_ip, dst_ip=e.dst_ip,
                         src_port=e.src_port, dst_port=e.dst_port,
                         protocol=e.protocol, event_type=e.event_type,
                         auth_status=e.auth_status,
                         failed_login_count=e.failed_login_count,
                         request_count=e.request_count,
                         data_transferred_mb=e.data_transferred_mb,
                         is_attack=int(e.is_attack), id=e.id) for e in evs]
            df = events_to_dataframe(data)
            if self._engine_model is None:
                self._engine_model = DetectionEngine.load()
            X = build_features(df)
            scores = self._engine_model.score(X)
            preds = scores >= self._engine_model.threshold
            anom_ids = [int(i) for i, p in zip(df["id"].values, preds) if p]
            for ev_id, sc, p in zip(df["id"].values, scores, preds):
                db.execute(SecurityEvent.__table__.update()
                           .where(SecurityEvent.id == int(ev_id))
                           .values(anomaly_score=round(float(sc), 6),
                                   is_anomalous=bool(p)))
            db.commit()
            run_.n_anomalies = len(anom_ids)
            top = sorted(zip(df["id"].values, scores), key=lambda t: -t[1])[:3]
            step("engine", "ML_ANOMALY_DETECTION",
                 {"anomalies": len(anom_ids), "of": len(df),
                  "top_scores": [{"event": int(i), "score": round(float(s), 3)}
                                 for i, s in top]})

            # 3 ── anomaly clustering -> incident
            anom_events = [e for e in evs if e.id in set(anom_ids)]
            incident_uids = []
            if anom_events:
                groups: dict[str, list] = {}
                for e in anom_events:
                    key = e.scenario_id or f"{e.src_ip}-{e.attack_category}"
                    groups.setdefault(key, []).append(e)
                for key, members in list(groups.items())[:2]:
                    ev_ids = [m.id for m in members]
                    analysis = investigate(db, ev_ids, incident_uid=None)
                    if "error" in analysis:
                        continue
                    sev_map = {"MULTI_STAGE_INTRUSION": "CRITICAL",
                               "DATA_EXFILTRATION": "CRITICAL",
                               "BRUTE_FORCE": "HIGH", "DOS": "HIGH",
                               "UNAUTHORIZED_ACCESS": "HIGH",
                               "LATERAL_MOVEMENT": "HIGH",
                               "PRIVILEGE_ESCALATION": "CRITICAL",
                               "SUSPICIOUS_PROCESS": "HIGH",
                               "PORT_SCAN": "MEDIUM", "FAILED_LOGIN": "LOW"}
                    inc = Incident(
                        incident_uid=f"INC-{uuid.uuid4().hex[:10]}",
                        title=f"Auto-detected {analysis['category']} "
                              f"({len(members)} events)",
                        attack_category=analysis["category"],
                        severity=sev_map.get(analysis["category"], "HIGH"),
                        scenario_id=key if not key.replace("-", "").isdigit() else None,
                        event_ids=ev_ids,
                        affected_assets=[m.dst_hostname for m in members[:5]],
                        affected_users=analysis.get("affected_users", [])[:5],
                        summary=analysis["summary"])
                    db.add(inc)
                    db.flush()
                    db.add(AgentAnalysis(
                        incident_id=inc.id, agent_role="DETECTIVE",
                        input_summary=f"auto-run {run_uid}",
                        output_json=analysis,
                        model_name="llama3" if analysis["llm_used"] else "rule-engine",
                        confidence=analysis["confidence"],
                        severity_assessment=analysis["severity"]))
                    db.commit()
                    incident_uids.append(inc.incident_uid)
                    step("detective", "INVESTIGATION", {
                        "incident": inc.incident_uid,
                        "category": analysis["category"],
                        "severity": analysis["severity"],
                        "confidence": analysis["confidence"],
                        "mitre": analysis["mitre"]["techniques"][:3],
                        "llm_used": analysis["llm_used"],
                        "summary": analysis["summary"][:400],
                        "recommendations": [r["action"] for r in
                                            analysis["recommendations"]]})

                    # 4 ── Lawyer evaluates each recommendation
                    decisions = []
                    for rec in analysis["recommendations"][:3]:
                        tgt = (members[0].src_ip if rec["target_kind"] == "source_ip"
                               else members[0].username if rec["target_kind"] == "account"
                               else members[0].dst_hostname)
                        pd_ = evaluate_and_store(db, inc, rec["action"], tgt,
                                                 rec.get("note", ""))
                        decisions.append({"action": rec["action"], "target": tgt,
                                          "decision": pd_.decision,
                                          "risk": pd_.risk_level,
                                          "evidence": pd_.evidence_count})
                        # 5 ── approval / simulated execution
                        propose_action(db, inc, rec["action"], tgt,
                                       rec.get("note", ""), compliance=pd_)
                    run_.n_incidents += 1
                    step("lawyer", "COMPLIANCE_EVALUATION", {"decisions": decisions})
                    step("approval", "RESPONSE_GATE",
                         {"note": "ALLOW actions simulated; "
                                  "REQUIRE_APPROVAL awaits human decision",
                          "decisions": decisions})

                    # 6 ── Scribe playbook
                    pb = generate_and_store(db, inc)
                    step("scribe", "REPORT_AND_PLAYBOOK", {
                        "playbook": pb.playbook_uid,
                        "phases": pb.phases,
                        "pdf": pb.pdf_path,
                        "report_head": (pb.report_markdown or "")[:400]})

            run_.incident_uids = incident_uids
            run_.status = "COMPLETE"
            run_.finished_at = _now()
            run_.summary = {"events": n_ingested, "anomalies": len(anom_ids),
                            "incidents": incident_uids}
            db.add(AuditLog(actor="engine", action="AUTONOMOUS_CYCLE_COMPLETE",
                            entity_type="pipeline_run", entity_id=run_uid,
                            details={"events": n_ingested,
                                     "anomalies": len(anom_ids),
                                     "incidents": incident_uids}))
            db.commit()
            return run_uid
        finally:
            db.close()


# singleton
auto_engine = AutoDefenseEngine()
