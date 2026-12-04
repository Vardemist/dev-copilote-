from __future__ import annotations
import hashlib, json, math
from datetime import datetime, timedelta, timezone
from typing import Any
from .phase4.service import IntelligenceService
from .storage import Storage

class AdaptiveError(ValueError):
    """Invalid Phase 7 input or state."""

def _now():
    return datetime.now(timezone.utc).isoformat()

class AdaptiveService:
    """Human-gated Phase 7 memory, public CVE monitoring and model evaluation."""
    def __init__(self, storage: Storage):
        self.storage = storage

    def _setting(self, key, default):
        raw = self.storage.get_setting(key)
        try:
            return json.loads(raw) if raw is not None else default
        except (TypeError, json.JSONDecodeError):
            raise AdaptiveError(f"Invalid stored setting: {key}") from None

    def monitor_status(self):
        watch = self._setting("phase7.cve_watchlist", [])
        enabled = self.storage.get_setting("phase7.cve_monitor_enabled", "false")
        try:
            interval = int(self.storage.get_setting("phase7.cve_monitor_interval_hours", "24"))
        except (TypeError, ValueError):
            raise AdaptiveError("Invalid CVE monitor interval") from None
        if enabled not in {"true", "false"} or not 1 <= interval <= 720 or not isinstance(watch, list) or any(not isinstance(x, str) for x in watch):
            raise AdaptiveError("Invalid CVE monitor configuration")
        return {"enabled": enabled == "true", "interval_hours": interval, "watchlist": watch,
                "last_run": self.storage.get_setting("phase7.cve_monitor_last_run"),
                "network_mode": self.storage.get_setting("network_mode", "direct"),
                "scheduler": "Opt-in; schedule the run-due command with cron or Windows Task Scheduler"}

    def configure_monitor(self, enabled=None, interval_hours=None):
        if enabled is not None:
            self.storage.set_setting("phase7.cve_monitor_enabled", "true" if enabled else "false")
        if interval_hours is not None:
            if isinstance(interval_hours, bool) or not 1 <= interval_hours <= 720:
                raise AdaptiveError("Interval must be between 1 and 720 hours")
            self.storage.set_setting("phase7.cve_monitor_interval_hours", str(interval_hours))
        return self.monitor_status()

    def watch_keyword(self, keyword, remove=False):
        if not isinstance(keyword, str) or not keyword.strip() or len(keyword) > 160:
            raise AdaptiveError("Keyword must contain 1 to 160 characters")
        watch = self._setting("phase7.cve_watchlist", [])
        if not isinstance(watch, list) or any(not isinstance(x, str) for x in watch):
            raise AdaptiveError("Invalid CVE watchlist")
        if remove:
            watch = [x for x in watch if x.casefold() != keyword.strip().casefold()]
        elif keyword.strip().casefold() not in {x.casefold() for x in watch}:
            if len(watch) >= 50:
                raise AdaptiveError("Watchlist is limited to 50 keywords")
            watch.append(keyword.strip())
        self.storage.set_setting("phase7.cve_watchlist", json.dumps(watch, ensure_ascii=False))
        return self.monitor_status()

    def run_cve_monitor(self, force=False, limit=100):
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise AdaptiveError("Limit must be between 1 and 100")
        state = self.monitor_status()
        if not state["watchlist"]:
            return {"status": "empty_watchlist", "alerts": []}
        if not force:
            if not state["enabled"]:
                return {"status": "disabled", "alerts": []}
            if state["last_run"]:
                last = datetime.fromisoformat(state["last_run"])
                if last.tzinfo is None:
                    last = last.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) - last < timedelta(hours=state["interval_hours"]):
                    return {"status": "not_due", "alerts": []}
        intel = IntelligenceService(self.storage)
        alerts, errors = [], []
        for keyword in state["watchlist"]:
            try:
                known = {
                    item["cve_id"]: item.get("modified_at")
                    for item in intel.cached_cves()
                }
                for record in intel.search_cves(keyword, limit=limit):
                    previous_modified = known.get(record.cve_id)
                    if record.cve_id in known and previous_modified == record.modified_at:
                        continue
                    change_type = "new" if record.cve_id not in known else "updated"
                    evidence = {
                        "cve_id": record.cve_id,
                        "keyword": keyword,
                        "change_type": change_type,
                        "previous_modified_at": previous_modified,
                        "published_at": record.published_at,
                        "modified_at": record.modified_at,
                        "cvss_score": record.cvss_score,
                        "cvss_severity": record.cvss_severity,
                        "known_exploited": record.known_exploited,
                        "fetched_at": record.fetched_at,
                        "source": "public NVD/CISA metadata",
                    }
                    description = (
                        f"Nouvel avis public : {record.cve_id} pour {keyword}"
                        if change_type == "new"
                        else f"Avis public mis à jour : {record.cve_id} pour {keyword}"
                    )
                    self.add_experience(
                        "cve_monitor_alert",
                        description,
                        evidence=evidence,
                        human_validated=False,
                    )
                    alerts.append(evidence)
            except (OSError, ValueError, RuntimeError) as exc:
                errors.append({"keyword":keyword,"error":str(exc)[:500]})
        completed = _now()
        if not errors:
            self.storage.set_setting("phase7.cve_monitor_last_run",completed)
        self.storage.audit(tool="phase7:cve-monitor",authorization_verified=0,
            result=f"keywords={len(state['watchlist'])}:alerts={len(alerts)}:errors={len(errors)}")
        return {"status":"partial" if errors else "success","checked_at":completed,
            "keywords_checked":len(state["watchlist"]),"alerts":alerts,"errors":errors,
            "target_actions":0,"note":"Public advisory metadata only; no target requests or scans."}

    def add_experience(self, experience_type, description, evidence=None, human_validated=False):
        if not isinstance(experience_type,str) or not experience_type.strip() or len(experience_type)>80:
            raise AdaptiveError("Experience type must contain 1 to 80 characters")
        if not isinstance(description,str) or not description.strip() or len(description)>1000:
            raise AdaptiveError("Description must contain 1 to 1000 characters")
        if not isinstance(human_validated,bool):
            raise AdaptiveError("Human validation must be boolean")
        try:
            payload = json.loads(evidence) if isinstance(evidence,str) else (evidence or {})
        except json.JSONDecodeError as exc:
            raise AdaptiveError("Evidence must be valid JSON") from exc
        if not isinstance(payload,dict):
            raise AdaptiveError("Evidence must be a JSON object")
        encoded = json.dumps(payload,ensure_ascii=False,sort_keys=True,allow_nan=False)
        if len(encoded.encode("utf-8"))>8192:
            raise AdaptiveError("Evidence exceeds 8 KiB")
        now=_now()
        with self.storage.connect() as db:
            cur=db.execute("INSERT INTO learning_experiences(experience_type,description,evidence_json,validated,created_at) VALUES(?,?,?,?,?)",
                (experience_type.strip(),description.strip(),encoded,int(human_validated),now))
            identity=int(cur.lastrowid)
        self.storage.audit(tool="phase7:experience",authorization_verified=0,
            result=f"experience_recorded:{identity}:validated={int(human_validated)}")
        return {"id":identity,"experience_type":experience_type,"description":description,
            "validated":human_validated,"created_at":now}

    def list_experiences(self, validated_only=False, limit=100):
        if isinstance(limit,bool) or not 1<=limit<=500:
            raise AdaptiveError("Limit must be between 1 and 500")
        sql="SELECT * FROM learning_experiences"+(" WHERE validated=1" if validated_only else "")+" ORDER BY id DESC LIMIT ?"
        with self.storage.connect() as db:
            rows=db.execute(sql,(limit,)).fetchall()
        output=[]
        for row in rows:
            try: evidence=json.loads(row["evidence_json"])
            except (TypeError,json.JSONDecodeError): evidence={"invalid_evidence":True}
            output.append({"id":row["id"],"experience_type":row["experience_type"],
                "description":row["description"],"evidence":evidence,"validated":bool(row["validated"]),
                "created_at":row["created_at"]})
        return output

    def recommendation_performance(self):
        with self.storage.connect() as db:
            rows=db.execute("SELECT payload_json FROM learning_feedback WHERE feedback_type='recommendation_feedback' AND validation_level='human_validated' ORDER BY id").fetchall()
        grouped={}
        for row in rows:
            try: item=json.loads(row["payload_json"])
            except (TypeError,json.JSONDecodeError): continue
            if not isinstance(item,dict) or item.get("human_validated") is not True: continue
            key,label=item.get("recommendation_key"),item.get("assessment")
            if not isinstance(key,str) or not key.strip() or not isinstance(label,str) or label not in {"helpful","not_helpful","incorrect"}: continue
            bucket=grouped.setdefault(key,{"helpful":0,"not_helpful":0,"incorrect":0})
            bucket[label]+=1
        totals={"helpful":0,"not_helpful":0,"incorrect":0}; results=[]
        for key,counts in sorted(grouped.items()):
            n=sum(counts.values())
            for label in totals: totals[label]+=counts[label]
            results.append({"recommendation_key":key,**counts,"reviewed":n,
                "positive_rate":round(counts["helpful"]/n,4) if n else None})
        total=sum(totals.values())
        return {"source":"human-validated feedback only","total_reviewed":total,"totals":totals,
            "positive_rate":round(totals["helpful"]/total,4) if total else None,
            "by_recommendation":results,
            "limitations":["Operator feedback is not objective vulnerability-detection accuracy.",
                "Unvalidated and unlabelled feedback is excluded."]}

    def dashboard(self):
        tables={"programs","assets","cve_intelligence","intelligence_matches","analysis_observations",
            "analysis_runs","workflow_runs","learning_feedback","learning_experiences","training_runs"}
        with self.storage.connect() as db:
            available={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            counts={t:int(db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in sorted(tables&available)}
            workflows=[dict(r) for r in db.execute("SELECT id,program_id,status,created_at,updated_at FROM workflow_runs ORDER BY id DESC LIMIT 5")] if "workflow_runs" in available else []
            experiences=[dict(r) for r in db.execute("SELECT id,experience_type,description,validated,created_at FROM learning_experiences ORDER BY id DESC LIMIT 5")]
            pending=int(db.execute("SELECT COUNT(*) FROM learning_experiences WHERE validated=0").fetchone()[0])
        return {"generated_at":_now(),"counts":counts,"cve_monitor":self.monitor_status(),
            "recommendation_performance":self.recommendation_performance(),"pending_experience_reviews":pending,
            "recent_workflows":workflows,"recent_experiences":experiences,
            "safety":{"read_only":True,"target_actions":0,"scope_or_policy_changes":0,
                "automatic_recommendation_execution":False}}

    def approve_candidate_model(self, model_version_id: int, confirmed: bool = False):
        if isinstance(model_version_id, bool) or model_version_id < 1:
            raise AdaptiveError("Model version id must be positive")
        if confirmed is not True:
            raise AdaptiveError("Explicit human confirmation is required")
        now = _now()
        with self.storage.connect() as db:
            row = db.execute("SELECT id,status FROM model_versions WHERE id=?", (model_version_id,)).fetchone()
            if row is None:
                raise AdaptiveError(f"Unknown model version: {model_version_id}")
            if row["status"] != "candidate":
                raise AdaptiveError("Only candidate models can be reviewed")
            db.execute("UPDATE model_versions SET status='approved' WHERE id=?", (model_version_id,))
        self.storage.audit(tool="phase7:model-review", authorization_verified=0,
            result=f"candidate_approved_for_future_evaluation:{model_version_id}")
        return {"model_version_id": model_version_id, "status": "approved",
            "reviewed_at": now, "active": False,
            "note": "Human review recorded; the model is not used by ARES."}

    def train_recommendation_model(self):
        with self.storage.connect() as db:
            rows=db.execute("SELECT id,payload_json FROM learning_feedback WHERE feedback_type='recommendation_feedback' AND validation_level='human_validated' ORDER BY id").fetchall()
        examples=[]
        for row in rows:
            try: item=json.loads(row["payload_json"])
            except (TypeError,json.JSONDecodeError): continue
            if not isinstance(item,dict) or item.get("human_validated") is not True: continue
            key,label=item.get("recommendation_key"),item.get("assessment")
            if isinstance(key,str) and key.strip() and isinstance(label,str) and label in {"helpful","not_helpful","incorrect"}:
                examples.append((int(row["id"]),key.strip(),"positive" if label=="helpful" else "negative"))
        if len(examples)<20 or {x[2] for x in examples}!={"positive","negative"}:
            return {"status":"insufficient_data","examples":len(examples),"minimum":20,"model_created":False}
        train,test=[],[]
        for label in ("positive","negative"):
            group=[x for x in examples if x[2]==label]
            if len(group)<2: return {"status":"insufficient_class_balance","examples":len(examples),"model_created":False}
            for index,item in enumerate(group): (test if index%5==0 else train).append(item)
        classes=("positive","negative")
        class_counts={c:sum(1 for x in train if x[2]==c) for c in classes}
        vocab=sorted({x[1] for x in train})
        frequencies={c:{v:0 for v in vocab} for c in classes}
        for _,feature,label in train: frequencies[label][feature]+=1
        def predict(feature):
            scores={}
            for c in classes:
                prior=(class_counts[c]+1)/(len(train)+2)
                likelihood=(frequencies[c].get(feature,0)+1)/(class_counts[c]+len(vocab)+1)
                scores[c]=math.log(prior)+math.log(likelihood)
            return max(classes,key=lambda c:scores[c])
        tp=fp=tn=fn=0
        for _,feature,actual in test:
            predicted=predict(feature)
            if actual=="positive" and predicted=="positive": tp+=1
            elif actual=="negative" and predicted=="positive": fp+=1
            elif actual=="negative" and predicted=="negative": tn+=1
            else: fn+=1
        metrics={"accuracy":round((tp+tn)/len(test),4),
            "precision_positive":round(tp/(tp+fp),4) if tp+fp else 0.0,
            "recall_positive":round(tp/(tp+fn),4) if tp+fn else 0.0,
            "training_examples":len(train),"test_examples":len(test),
            "confusion_matrix":{"true_positive":tp,"false_positive":fp,"true_negative":tn,"false_negative":fn}}
        manifest={"source":"human_validated recommendation_feedback","example_ids":[x[0] for x in examples],
            "feature":"recommendation_key","labels":"helpful=positive; other reviewed assessments=negative"}
        manifest_json=json.dumps(manifest,sort_keys=True,separators=(",",":"))
        fingerprint=hashlib.sha256(manifest_json.encode()).hexdigest(); now=_now()
        with self.storage.connect() as db:
            db.execute("INSERT OR IGNORE INTO training_datasets(name,version,fingerprint,manifest_json,created_at) VALUES(?,?,?,?,?)",
                ("recommendation-feedback","1",fingerprint,manifest_json,now))
            dataset=db.execute("SELECT id FROM training_datasets WHERE fingerprint=?",(fingerprint,)).fetchone()
            cur=db.execute("INSERT INTO training_runs(dataset_id,run_type,base_model,status,configuration_json,metrics_json,started_at,completed_at) VALUES(?,?,?,?,?,?,?,?)",
                (int(dataset["id"]),"categorical-naive-bayes",None,"completed",
                 json.dumps({"feature":"recommendation_key","human_review_required":True}),
                 json.dumps(metrics,sort_keys=True),now,now))
            run_id=int(cur.lastrowid); version=f"candidate-{run_id}"
            model={"algorithm":"categorical-naive-bayes","classes":list(classes),"class_counts":class_counts,
                "feature_counts":frequencies,"vocabulary":vocab,"training_run_id":run_id,
                "not_for_automatic_decisions":True}
            db.execute("INSERT INTO model_versions(identifier,version,provider,configuration_json,evaluation_json,status,activated_at,created_at) VALUES(?,?,?,?,?,?,NULL,?)",
                ("ares-recommendation-feedback",version,"ares-local-statistical",json.dumps(model,sort_keys=True),
                 json.dumps(metrics,sort_keys=True),"candidate",now))
        self.storage.audit(tool="phase7:statistical-training",authorization_verified=0,
            result=f"candidate_model_created:{version}:examples={len(examples)}")
        return {"status":"candidate_created","training_run_id":run_id,
            "model":{"identifier":"ares-recommendation-feedback","version":version,"status":"candidate"},
            "metrics":metrics,"human_review_required":True,"model_used_for_recommendations":False}
