# 🛡️ AndroShield

### AI-Powered APK Malware Investigation & Threat Intelligence Platform

> **CyberShield Hackathon Prototype**

---

## 📌 Overview

AndroShield is an AI-assisted Android malware investigation platform that automates APK analysis by combining static analysis, reverse engineering, behavior reconstruction, AI reasoning, and risk assessment into a single investigation workflow.

Instead of presenting only raw technical artifacts, the platform aims to answer:

* 🔍 What can the APK do?
* ⚠️ How dangerous is it?
* 🎯 What is the attacker's intent?
* 📑 What evidence supports the conclusion?

---

## ⚠️ Prototype Status

**This repository contains only a prototype developed during the CyberShield Hackathon.**

The objective was to validate the proposed architecture and demonstrate how different APK analysis modules can be integrated into a single automated investigation pipeline.This repo codebase was intended for us to check the technical feasibility of the stacks we used and to check the flow of the code.

> **This is NOT the complete MVP.**
>
> Several modules are partially implemented or use placeholder logic to demonstrate the overall workflow and project structure.

---

## 🚀 Proposed Pipeline

```text
APK Intake
    ↓
Forensic Evidence Collection
    ↓
Static Analysis
    ↓
Reverse Engineering
    ↓
Behavior Reconstruction
    ↓
AI Capability & Intent Inference
    ↓
Risk Assessment
    ↓
Investigation Report
```

---

## ✨ Planned Features

* APK Integrity Verification
* Static Analysis (Permissions, APIs, Certificates)
* Reverse Engineering using JADX
* Call Graph Generation
* Behavior Reconstruction
* AI-based Capability & Intent Inference
* Weighted Risk Scoring
* MITRE ATT&CK Mobile Mapping
* Investigation Report Generation
* Interactive Dashboard

---

## 🛠 Tech Stack

| Component           | Technology              |
| ------------------- | ----------------------- |
| Backend             | FastAPI (Python)        |
| Static Analysis     | Androguard              |
| Reverse Engineering | JADX                    |
| Graph Analysis      | NetworkX                |
| Dynamic Analysis    | MobSF *(Optional)*      |
| AI                  | Gemini API              |
| Reports             | ReportLab               |
| Frontend            | React + Vite + Tailwind |
| Deployment          | Docker                  |

---

## 📂 Repository Purpose

This repository demonstrates:

* Prototype implementation
* Modular project architecture
* Initial APK analysis workflow
* AI-assisted investigation concept
* Feasibility of the proposed system

---

## 🔮 Future Enhancements

* Full Dynamic Analysis
* Neo4j Threat Graph
* MITRE ATT&CK Integration
* Threat Intelligence Correlation
* Malware Family Classification
* IOC Extraction
* AI Investigation Chatbot
* Advanced Risk Scoring

---

## 👥 Team Cyber#Squints

* **Sneha Shaji** – Cybersecurity & Digital Forensics
* **Saloni Maijorwar** – Artificial Intelligence & Machine Learning

**VIT Bhopal University**

---

## 📄 Disclaimer

This repository is intended for **research, educational, and demonstration purposes only**. It represents a proof-of-concept developed within the limited duration of a hackathon and should not be considered a production-ready malware investigation platform.
