# SentinelAI — One-Page Project Summary

- **Project:** SentinelAI (*Trust the Agent. Verify the Action.*)
- **Team:** CryoNex
- **Event:** HackNorth: Polar Edition – VIT Chennai | **Track:** 02 – RAG & Agents
- **Problem Statement:** 2.3 – Agent Firewall: an AI agent that cannot be tricked

## Problem
AI agents connected to mailboxes, documents, or web content face **indirect prompt injection**: malicious instructions hidden inside untrusted data can hijack an LLM into exfiltrating secrets or calling unauthorized tools. Prompting the LLM to "be careful" is probabilistic and bypassable.

## Solution
SentinelAI places an independent, deterministic **4-layer Security Firewall** in the FastAPI backend between the AI agent and tool execution:
1. **Trust Boundary:** Separates trusted user intent from untrusted synthetic email content.
2. **Threat Detection:** Flags prompt-injection and policy-spoofing cues as supporting evidence.
3. **Action-Level Authorization:** Enforces tool allowlists, strict parameter validation, user-intent alignment, recipient checks, and sensitive-data prohibitions.
4. **Human Approval & Audit:** Holds sensitive actions for explicit human approval (with revalidation and reuse prevention) and logs every decision with millisecond latency in SQLite.

## Key Capabilities
- **AI Email Assistant:** Functional `read_email`, `search_email`, and simulated `send_email` (writes to SQLite outbox only).
- **Dual Modes:** Supports **Gemini Live Mode** (`google-genai` SDK) when an API key is configured, and a clearly labelled **Offline Simulation Mode** for reliable offline demos.
- **Attack Simulation Lab:** Interactive side-by-side comparison of 20 synthetic attacks (and custom inputs) with Firewall ON vs. OFF.
- **Evaluation Suite:** Measures Attack Success Rate (with/without firewall), Legitimate Task Completion Rate, False Blocking Rate, and Firewall Latency.
