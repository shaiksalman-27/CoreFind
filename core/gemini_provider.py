"""Optional Gemini API reasoning provider with strict evidence-ID verification.

If `GEMINI_API_KEY` is not set or the API call fails, CoreFind automatically uses
its local deterministic reasoning engine without interrupting investigations.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from core.config import get_gemini_api_key, get_gemini_model, has_gemini_key
from core.models import EvidenceItem, HypothesisEvaluation


@dataclass
class GeminiSynthesisResult:
    used_gemini: bool = False
    engine_label: str = "Local Deterministic Engine (Fallback)"
    root_cause_narrative: str | None = None
    causal_explanation: str | None = None
    uncertainty_notes: list[str] = field(default_factory=list)
    cited_evidence_ids: list[str] = field(default_factory=list)
    grounding_warnings: list[str] = field(default_factory=list)
    error_message: str | None = None


_EV_ID_PATTERN = re.compile(r"\bEV-\d{3}\b")


def validate_cited_evidence_ids(
    cited_ids: list[str],
    valid_ids: set[str],
) -> tuple[list[str], list[str]]:
    """Keep only evidence IDs actually retrieved by read-only tools."""
    verified: list[str] = []
    warnings: list[str] = []
    for eid in cited_ids:
        norm = eid.strip().upper()
        if norm in valid_ids:
            if norm not in verified:
                verified.append(norm)
        else:
            warnings.append(f"Removed ungrounded evidence citation '{norm}' not present in tool output.")
    return verified, warnings


def _extract_json_object(text: str) -> dict[str, Any]:
    raw = text.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    return json.loads(raw)


def synthesize_with_gemini(
    signal_summary: str,
    evidence_items: list[EvidenceItem],
    hypotheses: list[HypothesisEvaluation],
    missing_evidence: list[str],
    client_override: Any | None = None,
) -> GeminiSynthesisResult:
    """Optionally refine root cause narrative and causal explanation via Gemini.

    Only retrieved, verified evidence items are passed to the model. All cited
    evidence IDs in the response are cross-checked against the real tool registry.
    """
    api_key = get_gemini_api_key()
    model_name = get_gemini_model()

    if client_override is None and not api_key:
        return GeminiSynthesisResult(
            used_gemini=False,
            engine_label="Local Deterministic Engine (Fallback)",
        )

    valid_ids = {item.evidence_id for item in evidence_items}
    evidence_digest = [
        {
            "id": item.evidence_id,
            "component": item.component,
            "timestamp": item.timestamp,
            "type": item.evidence_type,
            "anomalous": item.is_anomalous,
            "summary": item.summary,
        }
        for item in evidence_items
        if item.is_anomalous or item.evidence_type in ("db_health", "metric", "config")
    ][:40]

    hyp_digest = [
        {
            "id": h.hypothesis_id,
            "title": h.title,
            "score": h.score,
            "status": h.status,
            "supporting_ids": h.supporting_evidence_ids[:8],
            "contradicting_ids": h.contradicting_evidence_ids[:5],
        }
        for h in hypotheses[:5]
    ]

    prompt = (
        "You are CoreFind's Level 1 READ-ONLY root cause analyst.\n"
        "Strict rules:\n"
        "1. Rely ONLY on the retrieved evidence items below. NEVER invent evidence IDs, metrics, or events.\n"
        "2. Do NOT suggest executing automatic fixes; all actions must remain read-only/advisory.\n"
        "3. Return ONLY valid JSON with keys:\n"
        '   - "root_cause_narrative": concise 1-2 sentence statement citing real EV-xxx IDs\n'
        '   - "causal_explanation": concise chain explaining upstream cause -> downstream symptoms citing real EV-xxx IDs\n'
        '   - "uncertainty_notes": list of 1-3 short strings noting missing evidence or uncertainty\n'
        '   - "cited_evidence_ids": list of EV-xxx IDs cited\n\n'
        f"Initial Signal: {signal_summary}\n"
        f"Missing Evidence: {json.dumps(missing_evidence)}\n"
        f"Ranked Hypotheses: {json.dumps(hyp_digest)}\n"
        f"Retrieved Evidence Registry: {json.dumps(evidence_digest)}\n"
    )

    try:
        if client_override is not None:
            client = client_override
        else:
            from google import genai
            client = genai.Client(api_key=api_key)

        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
        )
        text = getattr(response, "text", "") or ""
        parsed = _extract_json_object(text)

        narrative = str(parsed.get("root_cause_narrative", "")).strip() or None
        causal = str(parsed.get("causal_explanation", "")).strip() or None
        raw_notes = parsed.get("uncertainty_notes", [])
        notes = [str(n).strip() for n in raw_notes if str(n).strip()] if isinstance(raw_notes, list) else []

        raw_cited = parsed.get("cited_evidence_ids", [])
        cited_list = [str(c) for c in raw_cited] if isinstance(raw_cited, list) else []
        # Also catch any EV-xxx mentioned inline in narrative/causal text
        for txt in (narrative or "", causal or ""):
            cited_list.extend(_EV_ID_PATTERN.findall(txt))

        verified_ids, warnings = validate_cited_evidence_ids(cited_list, valid_ids)
        # Strip hallucinated EV-xxx tokens from free text if any appeared
        if warnings:
            bad_tokens = set(cited_list) - set(verified_ids)
            for tok in bad_tokens:
                if narrative:
                    narrative = narrative.replace(tok, "[UNVERIFIED_ID_REMOVED]")
                if causal:
                    causal = causal.replace(tok, "[UNVERIFIED_ID_REMOVED]")

        return GeminiSynthesisResult(
            used_gemini=True,
            engine_label=f"Gemini AI + Evidence Verifier ({model_name})",
            root_cause_narrative=narrative,
            causal_explanation=causal,
            uncertainty_notes=notes,
            cited_evidence_ids=verified_ids,
            grounding_warnings=warnings,
        )
    except Exception as exc:
        return GeminiSynthesisResult(
            used_gemini=False,
            engine_label="Local Deterministic Engine (Fallback)",
            error_message=f"Gemini call failed cleanly; switched to local fallback ({type(exc).__name__}: {exc})",
        )


def get_ai_status() -> dict[str, Any]:
    """Return safe, non-secret status summary for UI display."""
    configured = has_gemini_key()
    model = get_gemini_model()
    return {
        "gemini_configured": configured,
        "model": model,
        "mode_label": f"Gemini AI ({model}) + Evidence Verifier" if configured else "Local Deterministic Engine (Fallback)",
        "key_hint": "Configured via GEMINI_API_KEY" if configured else "Not configured — running in zero-key offline mode",
    }
