from __future__ import annotations

import json
import os
from typing import Any


def build_sanitized_incident_prompt(alert: dict[str, Any], sample_messages: list[str]) -> str:
    payload = {
        "detection_rule": alert.get("detection_rule"),
        "severity": alert.get("severity"),
        "source_ip": alert.get("source_ip") or "not recorded",
        "username": alert.get("username") or "not recorded",
        "matching_event_count": alert.get("matching_event_count"),
        "first_seen": alert.get("first_seen"),
        "last_seen": alert.get("last_seen"),
        "rule_description": alert.get("description"),
        "observed_log_excerpts": sample_messages[:8],
    }
    return (
        "Analyze the following sanitized security alert from LogWatch. "
        "Base your explanation strictly on the observed evidence provided. "
        "Do not invent facts, IP geolocation, or unrecorded log details, and do not "
        "claim an attack is confirmed unless conclusive proof exists.\n\n"
        f"{json.dumps(payload, indent=2)}"
    )


def explain_incident_with_gemini(alert: dict[str, Any], sample_messages: list[str]) -> dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "MY_GEMINI_API_KEY":
        raise RuntimeError("Gemini AI integration is not configured on the server.")

    from google import genai  # type: ignore

    client = genai.Client(api_key=api_key)
    system_instruction = (
        "You are a defensive cybersecurity analyst assisting a system administrator. "
        "Return a valid JSON object with five string keys: "
        "what_happened, why_flagged, possible_risk, investigation_steps, preventive_steps. "
        "Keep each section concise, factual, beginner-friendly, and clearly separate "
        "observed log evidence from possible hypotheses."
    )
    prompt = build_sanitized_incident_prompt(alert, sample_messages)
    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=f"{system_instruction}\n\n{prompt}",
    )
    text = (response.text or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:].strip()
    parsed = json.loads(text)
    return {
        "what_happened": str(parsed.get("what_happened", "")),
        "why_flagged": str(parsed.get("why_flagged", "")),
        "possible_risk": str(parsed.get("possible_risk", "")),
        "investigation_steps": str(parsed.get("investigation_steps", "")),
        "preventive_steps": str(parsed.get("preventive_steps", "")),
    }
