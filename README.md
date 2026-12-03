# One-Click IOC Triage & Defanger

A hybrid SOC triage and IOC defanging workbench designed to speed up indicator extraction, OPSEC sanitization, and initial alert analysis for junior security analysts.

## Overview
During incident investigations and alert handoffs, manually parsing Indicators of Compromise (IOCs) and safely defanging malicious URLs, domains, or IPs slows down response and creates human-error risks. This project combines deterministic parsing and sanitization logic with AI-assisted triage workflows in a unified web interface.

## Key Features
- **Deterministic IOC Extraction & Triage:** Extracts and organizes indicators from raw text or logs (`ioc_engine.py`, `src/lib/deterministicTriage.ts`).
- **OPSEC Defanging & Sanitization:** Safely defangs indicators and sanitizes log/text inputs to prevent accidental clicks or sensitive data exposure (`sanitizer.py`, `allowlist.json`).
- **Threat Intelligence & AI Triage Support:** Enriches and assists with initial investigation context (`threat_intel.py`, `ai_triage.py`).
- **Web Workbench & Backend:** Serves the interactive interface and API/backend logic (`app.py`, `server.ts`, `src/App.tsx`, `index.html`).

## Tech Stack
- **Backend & Scripting:** Python (`app.py`, `ioc_engine.py`, `sanitizer.py`, `threat_intel.py`, `ai_triage.py`), TypeScript (`server.ts`)
- **Frontend:** React / TypeScript (`src/App.tsx`, `src/lib/deterministicTriage.ts`), HTML/CSS (`index.html`, `src/index.css`)
- **Tooling & Config:** Vite, Bun (`bun.lock`), environment template (`.env.example`)

## Project Structure
- `app.py` — Main Python application entry point
- `ioc_engine.py` — Core IOC parsing and triage logic
- `sanitizer.py` — Input sanitization and IOC defanging helpers
- `threat_intel.py` — Threat intelligence lookup/enrichment logic
- `ai_triage.py` — AI-assisted triage workflow module
- `allowlist.json` — Allowlisted indicators/entries
- `server.ts` & `src/` — Web server and frontend workbench UI
- `.env.example` — Sample environment variables (no secrets included)

## Setup & Usage
1. Clone or download the repository.
2. Copy `.env.example` to `.env` and add any required API keys or configuration values locally (never commit `.env` with real keys).
3. Install dependencies from `requirements.txt` (Python) and `package.json` (Node/Bun), then run the backend/frontend according to your local setup.

## Disclaimer
Built for educational, lab, and SOC workflow automation practice. Always validate findings and follow organizational security policies before taking action in production environments.
