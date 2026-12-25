const express = require("express");
const axios = require("axios");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

/* ---------- SAFE JSON PARSER ---------- */
function extractJSON(text) {
  try {
    const cleaned = text
      .replace(/```json/g, "")
      .replace(/```/g, "")
      .trim();

    const start = cleaned.indexOf("{");
    const end = cleaned.lastIndexOf("}");

    return JSON.parse(cleaned.slice(start, end + 1));
  } catch (e) {
    return {
      category: "suspicious",
      severity: "medium",
      confidence: 0.5
    };
  }
}

/* ---------- OUTPUT VALIDATION LAYER ---------- */
function validateOutput(ai) {
  const validCategories = [
    "phishing",
    "malware", 
    "credential_compromise",
    "network_attack",
    "suspicious"
  ];

  const validSeverity = ["low", "medium", "high"];

  if (!validCategories.includes(ai.category)) {
    ai.category = "suspicious";
  }

  if (!validSeverity.includes(ai.severity)) {
    ai.severity = "medium";
  }

  if (typeof ai.confidence !== "number") {
    ai.confidence = 0.5;
  }

  return ai;
}

/* ---------- CLASSIFICATION ROUTE ---------- */
app.post("/classify", async (req, res) => {
  // STEP 1 — FIX NORMALIZATION (CRITICAL)
  const normalizedText = `${req.body.title || ""} ${req.body.description || ""}`.toLowerCase();

  // STEP 2 — UPGRADE PROMPT (SOC-GRADE)
  const prompt = `
You are a SOC threat classification engine.

STRICT ENFORCEMENT:
* Output ONLY valid JSON
* No explanation outside JSON
* If format is violated → response is invalid

DECISION RULES (MANDATORY):

* Password reset + email + urgency → phishing + HIGH
* Multiple failed logins / geo anomalies → credential_compromise + HIGH
* Executable + abnormal behavior → malware + HIGH
* Traffic spikes / unknown IPs → network_attack + MEDIUM or HIGH
* Weak or unclear signals → suspicious + MEDIUM or LOW

CONFIDENCE RULES:

* Strong indicators → 0.8–0.95
* Moderate → 0.6–0.8
* Weak → 0.4–0.6

Return EXACTLY:
{
  "category": "phishing | malware | credential_compromise | network_attack | suspicious",
  "severity": "low | medium | high",
  "confidence": 0.0,
  "reason": "short explanation"
}

Incident:
${normalizedText}
`;

  try {
    const response = await axios.post("http://localhost:11434/api/generate", {
      model: "qwen2.5:7b",
      prompt,
      stream: false,
      options: {
        temperature: 0.2
      }
    });

    // STEP 3 — OUTPUT VALIDATION LAYER
    const raw = response.data.response;
    let parsed;
    try {
      parsed = extractJSON(raw);
    } catch (e) {
      console.error("JSON PARSE FAILED:", raw);
      parsed = {
        category: "suspicious",
        severity: "medium",
        confidence: 0.5
      };
    }
    
    // Validate base output
    parsed = validateOutput(parsed);

    // STEP 4 — CONFIDENCE CALIBRATION
    if (parsed.confidence < 0.6) {
      parsed.category = "suspicious";
    }

    // STEP 5 — STRONG KEYWORD-BASED OVERRIDES (AFTER PARSING)
    const text = normalizedText;

    console.log("INPUT TEXT:", text);
    console.log("BEFORE OVERRIDES:", parsed);

    // PHISHING (strong detection)
    if (
      text.includes("password") ||
      text.includes("reset") ||
      text.includes("credential") ||
      text.includes("login link")
    ) {
      if (text.includes("email") || text.includes("urgent")) {
        console.log("PHISHING RULE TRIGGERED");
        parsed.category = "phishing";
        parsed.severity = "high";
        parsed.confidence = Math.max(parsed.confidence, 0.85);
      }
    }

    // CREDENTIAL COMPROMISE
    if (
      text.includes("login") &&
      (text.includes("failed") || text.includes("multiple") || text.includes("different countries"))
    ) {
      console.log("CREDENTIAL COMPROMISE RULE TRIGGERED");
      parsed.category = "credential_compromise";
      parsed.severity = "high";
      parsed.confidence = Math.max(parsed.confidence, 0.85);
    }

    // MALWARE
    if (
      text.includes(".exe") ||
      text.includes("executable") ||
      text.includes("malware") ||
      text.includes("infected")
    ) {
      console.log("MALWARE RULE TRIGGERED");
      parsed.category = "malware";
      parsed.severity = "high";
      parsed.confidence = Math.max(parsed.confidence, 0.85);
    }

    // NETWORK ATTACK
    if (
      text.includes("traffic") ||
      text.includes("requests") ||
      text.includes("ip") ||
      text.includes("spike")
    ) {
      console.log("NETWORK RULE TRIGGERED");
      if (parsed.category === "network_attack") {
        parsed.severity = "medium";
      }
    }

    // STEP 6 — FORCE REASON FIELD
    if (!parsed.reason) {
      parsed.reason = "Rule-based SOC classification applied";
    }

    console.log("AFTER OVERRIDES:", parsed);

    res.json({
      ...parsed,
      aiEngine: "qwen-local"
    });

  } catch (err) {
    console.error(err.message);
    res.status(500).json({ error: "classification failed" });
  }
});

/* ---------- START SERVER ---------- */
app.listen(3000, () => {
  console.log("AI Backend running on http://localhost:3000");
});