"""攻击假设构建与验证闭环

将 RAG/CVE/Ghidra/angr/patch diff 等白/灰盒分析产出规范化为统一 hypothesis，
并在黑盒崩溃确认后回写命中状态，形成「假设 → 验证」闭环。
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any


class HypothesisBuilder:
    """攻击假设构建器"""

    def build(
        self,
        crash: dict | None = None,
        *,
        use_rag: bool = True,
        rag_top_k: int = 5,
        cves: list[Any] | None = None,
        patches: list[dict] | None = None,
        ghidra: dict | None = None,
        angr: dict | None = None,
    ) -> list[dict]:
        """聚合多来源分析产出为去重后的假设列表"""
        hypotheses: list[dict] = []

        if use_rag and crash:
            hypotheses.extend(self.from_rag_search(crash, top_k=rag_top_k))

        for record in cves or []:
            hypotheses.append(self.from_cve(record))

        for change in patches or []:
            hypotheses.append(self.from_patch_diff(change))

        if ghidra:
            item = self.from_ghidra(ghidra)
            if item:
                hypotheses.append(item)

        if angr:
            item = self.from_angr(angr)
            if item:
                hypotheses.append(item)

        return self.merge([], hypotheses)

    def normalize(self, item: dict, source: str | None = None) -> dict:
        """将外部输入或已有假设规范化为统一结构"""
        item = item or {}
        resolved_source = source or item.get("source") or "manual"
        return self._normalize(item, resolved_source)

    # ---- 来源适配 ----

    def from_rag_search(self, crash: dict, top_k: int = 5) -> list[dict]:
        """从 RAG 知识库检索相似 CVE 并生成假设"""
        from app.analysis.rag import rag_retriever

        query = self._build_query(crash)
        hits = rag_retriever.search(query, top_k=top_k)
        return self.from_rag_hits(hits)

    def from_rag_hits(self, hits: list[dict]) -> list[dict]:
        """将 RAG 检索结果转为假设"""
        result = []
        for hit in hits or []:
            if not hit:
                continue
            raw_score = float(hit.get("score", 0.5) or 0)
            confidence = raw_score * 100 if raw_score <= 1 else raw_score
            data = dict(hit)
            data["confidence"] = confidence
            data["evidence"] = {
                "similarity": round(raw_score, 4),
                "severity": hit.get("severity", ""),
                "cwe_ids": hit.get("cwe_ids", []),
            }
            result.append(self._normalize(data, "rag"))
        return result

    def from_cve(self, record: Any) -> dict:
        """将 NVD CVERecord 或 dict 转为假设"""
        if isinstance(record, dict):
            data = dict(record)
        elif hasattr(record, "__dict__"):
            data = {k: v for k, v in vars(record).items() if not k.startswith("_")}
        else:
            data = {"cve_id": str(record)}

        data.setdefault("confidence", 60)
        description = str(data.get("description") or "")
        data["evidence"] = {
            "severity": data.get("severity", ""),
            "cvss_score": data.get("cvss_v3_score", data.get("cvss_score", 0)),
            "published": data.get("published_date", ""),
            "description": description[:500],
        }
        return self._normalize(data, "cve")

    def from_patch_diff(self, change: dict) -> dict:
        """将 patch diff / CVE 补丁分析结果转为假设"""
        data = dict(change or {})
        data.setdefault("confidence", 55)
        data.setdefault("evidence", {})
        if isinstance(data["evidence"], dict):
            if data.get("patch") and "patch" not in data["evidence"]:
                data["evidence"]["patch"] = str(data["patch"])[:1000]
        return self._normalize(data, "patch_diff")

    def from_ghidra(self, analysis: dict) -> dict:
        """将 Ghidra + LLM 反编译分析结果转为假设"""
        if not analysis or not analysis.get("success", True):
            return {}
        data = {
            "title": f"Ghidra: {analysis.get('vulnerable_function', 'unknown')}",
            "target": analysis.get("vulnerable_function"),
            "vulnerability_type": analysis.get("vulnerability_type"),
            "description": analysis.get("root_cause", ""),
            "confidence": analysis.get("confidence", 30),
            "evidence": {
                "source": analysis.get("source", "ghidra"),
                "affected_code": analysis.get("affected_code", ""),
                "fix_suggestion": analysis.get("fix_suggestion", ""),
            },
        }
        return self._normalize(data, "ghidra")

    def from_angr(self, result: dict) -> dict:
        """将 angr 符号执行结果转为假设"""
        if not result or not result.get("success", False):
            return {}
        found = result.get("found") or []
        input_hex = result.get("input_hex") or result.get("trigger_input_hex") or ""
        if not input_hex and found:
            input_hex = found[0].get("input_hex", "")

        target = result.get("crash_addr") or result.get("task_id", "angr")
        if input_hex:
            confidence = 70
        elif result.get("satisfiable"):
            confidence = 50
        else:
            confidence = 20

        data = {
            "title": f"angr symbolic path to {target}",
            "target": target,
            "vulnerability_type": "symbolic_reachable",
            "description": (
                f"angr found {len(found)} path(s) to target"
                if found
                else result.get("reason", "symbolic execution result")
            ),
            "confidence": confidence,
            "trigger_input_hex": input_hex,
            "evidence": {
                "task_id": result.get("task_id", ""),
                "path_count": len(found),
                "satisfiable": bool(result.get("satisfiable") or found),
            },
        }
        return self._normalize(data, "angr")

    def mark_verifying(self, hypotheses: list[dict], task_id: str) -> list[dict]:
        """任务启动时把待验证假设标记为 verifying"""
        updated = []
        for hypothesis in hypotheses or []:
            if not hypothesis:
                continue
            item = dict(hypothesis)
            if item.get("status") in (None, "proposed", "unverified"):
                item["status"] = "verifying"
                item["verifying_task"] = task_id
            updated.append(item)
        return updated

    def mark_task_completed(self, hypotheses: list[dict], task_id: str) -> list[dict]:
        """任务完成时，仍未命中的 verifying 假设标记为 rejected"""
        updated = []
        for hypothesis in hypotheses or []:
            if not hypothesis:
                continue
            item = dict(hypothesis)
            if item.get("status") == "verifying" and item.get("verifying_task") == task_id:
                item["status"] = "rejected"
                item["rejected_reason"] = "not_reproduced_in_task"
            updated.append(item)
        return updated

    def mark_task_failed(self, hypotheses: list[dict], task_id: str) -> list[dict]:
        """任务失败/取消时，把未完成的 verifying 假设退回 proposed"""
        updated = []
        for hypothesis in hypotheses or []:
            if not hypothesis:
                continue
            item = dict(hypothesis)
            if item.get("status") == "verifying" and item.get("verifying_task") == task_id:
                item["status"] = "proposed"
                item.pop("verifying_task", None)
            updated.append(item)
        return updated

    # ---- 合并与验证闭环 ----

    def merge(self, existing: list[dict], new: list[dict]) -> list[dict]:
        """按去重键合并假设：保留更高置信度、合并证据、不丢失确认状态"""
        merged: list[dict] = []
        index: dict[str, int] = {}

        for item in existing or []:
            if not item:
                continue
            normalized = dict(item)
            key = self._dedupe_key(normalized)
            index[key] = len(merged)
            merged.append(normalized)

        for item in new or []:
            if not item:
                continue
            key = self._dedupe_key(item)
            if key not in index:
                index[key] = len(merged)
                merged.append(dict(item))
                continue

            current = merged[index[key]]
            if float(item.get("confidence", 0)) > float(current.get("confidence", 0)):
                current["confidence"] = item["confidence"]
            if current.get("status") != "confirmed" and item.get("status") == "confirmed":
                current["status"] = "confirmed"
            if isinstance(current.get("evidence"), dict) and isinstance(item.get("evidence"), dict):
                current["evidence"] = {**current["evidence"], **item["evidence"]}
            if item.get("description") and not current.get("description"):
                current["description"] = item["description"]

        return merged

    def match_crash(self, crash: dict, hypotheses: list[dict]) -> list[dict]:
        """将黑盒崩溃与假设关联，返回按匹配分降序排列的命中项"""
        parts = [crash.get("crash_type") or ""]
        for frame in crash.get("stack_trace") or []:
            if not isinstance(frame, dict):
                continue
            for field in ("symbol", "module"):
                value = frame.get(field) or ""
                if value:
                    parts.append(value)
        text = " ".join(parts).lower()
        poc_text = str(crash.get("poc_code") or "").lower()

        matches = []
        for hypothesis in hypotheses or []:
            if not hypothesis:
                continue
            score = 0.0
            reasons: list[str] = []

            target = str(hypothesis.get("target") or "").lower()
            if target and any(tok in text for tok in self._tokens(target)):
                score += 0.5
                reasons.append(f"target:{hypothesis.get('target')}")

            symbols = hypothesis.get("symbols") or []
            if isinstance(symbols, str):
                symbols = [symbols]
            for symbol in symbols:
                if symbol and str(symbol).lower() in text:
                    score += 0.7
                    reasons.append(f"symbol:{symbol}")

            vuln_type = str(hypothesis.get("vulnerability_type") or "").lower()
            if (
                vuln_type
                and vuln_type != "unknown"
                and vuln_type not in ("symbolic_reachable",)
                and any(tok in text for tok in self._tokens(vuln_type))
            ):
                score += 0.4
                reasons.append(f"type:{hypothesis.get('vulnerability_type')}")

            trigger_hex = str(hypothesis.get("trigger_input_hex") or "").lower()
            if trigger_hex and trigger_hex in poc_text:
                score += 0.6
                reasons.append("poc_match")

            cve_id = str(hypothesis.get("cve_id") or "").lower()
            if cve_id and cve_id in text:
                score += 0.8
                reasons.append(f"cve:{hypothesis.get('cve_id')}")

            if score >= 0.4:
                matches.append({
                    "hypothesis_id": hypothesis.get("id"),
                    "score": min(round(score, 2), 1.0),
                    "reasons": reasons,
                })

        matches.sort(key=lambda m: m["score"], reverse=True)
        return matches

    def mark_verified(
        self,
        hypotheses: list[dict],
        crash: dict,
        matches: list[dict] | None = None,
    ) -> list[dict]:
        """将命中的假设标记为 confirmed 并回写验证证据"""
        if matches is None:
            matches = self.match_crash(crash, hypotheses)
        by_id = {m["hypothesis_id"]: m for m in matches}
        crash_id = crash.get("crash_id") or crash.get("id")

        updated = []
        for hypothesis in hypotheses or []:
            if not hypothesis:
                continue
            item = dict(hypothesis)
            match = by_id.get(item.get("id"))
            if match:
                item["status"] = "confirmed"
                item["confidence"] = max(
                    float(item.get("confidence", 0)),
                    round(float(match["score"]) * 100),
                )
                item["confirmed_by"] = crash_id
                item["match_score"] = match["score"]
                item["match_reasons"] = match["reasons"]
            updated.append(item)
        return updated

    # ---- 内部工具 ----

    def _normalize(self, item: dict, source: str) -> dict:
        item = item or {}
        cve_id = item.get("cve_id") or item.get("cve") or ""
        target = (
            item.get("target")
            or item.get("vulnerable_function")
            or item.get("function")
            or item.get("subsystem")
            or ""
        )
        vuln_type = item.get("vulnerability_type") or item.get("crash_type") or ""
        title = item.get("title") or self._default_title(source, cve_id, target, vuln_type)
        description = (
            item.get("description")
            or item.get("root_cause")
            or item.get("reasoning")
            or ""
        )
        evidence = item.get("evidence")
        if evidence is None:
            evidence = {}
        elif isinstance(evidence, list):
            evidence = {"items": evidence}

        normalized = {
            "id": item.get("id") or self._make_id(source, cve_id, target, vuln_type, title),
            "source": source,
            "title": title,
            "description": description,
            "vulnerability_type": vuln_type or "unknown",
            "target": target,
            "cve_id": cve_id or None,
            "confidence": self._clamp_confidence(
                item.get("confidence", item.get("score", 50))
            ),
            "evidence": evidence,
            "test_plan": item.get("test_plan") or self._default_test_plan(source, target, vuln_type),
            "status": item.get("status", "proposed"),
            "created_at": item.get("created_at") or datetime.utcnow().isoformat(),
        }
        for field in ("symbols", "trigger_input_hex", "binary_path", "task_id", "severity"):
            if field in item and field not in normalized:
                normalized[field] = item[field]
        return normalized

    @staticmethod
    def _build_query(crash: dict) -> str:
        parts = [crash.get("crash_type") or ""]
        for frame in crash.get("stack_trace") or []:
            if isinstance(frame, dict):
                symbol = frame.get("symbol") or ""
                if symbol:
                    parts.append(symbol)
                module = frame.get("module") or ""
                if module:
                    parts.append(module)
        return " ".join(p for p in parts if p) or "kernel crash"

    @staticmethod
    def _default_title(source: str, cve_id: str, target: str, vuln_type: str) -> str:
        label = cve_id or target or vuln_type or "unknown"
        return f"{source}: {label}"

    @staticmethod
    def _default_test_plan(source: str, target: str, vuln_type: str) -> dict:
        return {
            "mode": "whitebox" if source in ("ghidra", "angr", "patch_diff") else "graybox",
            "focus": target or vuln_type or "unknown",
            "validation": "blackbox_reproduce_and_evidence_gate",
        }

    @staticmethod
    def _make_id(source: str, cve_id: str, target: str, vuln_type: str, title: str) -> str:
        raw = "|".join([source, cve_id, target, vuln_type, title])
        return "h-" + hashlib.sha1(raw.encode()).hexdigest()[:10]

    @staticmethod
    def _dedupe_key(hypothesis: dict) -> str:
        source = str(hypothesis.get("source") or "")
        cve_id = str(hypothesis.get("cve_id") or "").lower()
        if cve_id:
            return f"{source}:cve:{cve_id}"
        return "|".join([
            source,
            str(hypothesis.get("target") or "").lower(),
            str(hypothesis.get("vulnerability_type") or "").lower(),
            str(hypothesis.get("title") or "").lower(),
        ])

    @staticmethod
    def _clamp_confidence(value: Any) -> float:
        try:
            number = float(value)
        except (TypeError, ValueError):
            number = 50.0
        return max(0.0, min(100.0, round(number, 2)))

    @staticmethod
    def _tokens(text: str) -> list[str]:
        return [tok for tok in re.split(r"[^a-z0-9]+", text.lower()) if len(tok) >= 3]


hypothesis_builder = HypothesisBuilder()
