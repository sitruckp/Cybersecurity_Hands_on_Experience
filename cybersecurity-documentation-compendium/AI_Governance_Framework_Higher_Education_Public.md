# Artificial Intelligence Governance Framework

**Draft Version 1.1 (Public Portfolio Edition)**  
December 2026  

*Aligned with NIST AI RMF, ISO/IEC 42001, EU AI Act principles, IBM AI Governance Guidance, and Databricks AI Governance Framework*

---

## Document Control

| Field            | Details                                      |
|------------------|----------------------------------------------|
| Document Title   | Artificial Intelligence Governance Framework |
| Version          | 1.1 (Public Portfolio Edition)               |
| Date             | December 2026                                |
| Status           | Draft for educational and portfolio use      |
| Classification   | Public (redacted)                            |

> **Note:** This is a generalized, redacted version of a higher-education AI governance framework. All institution-specific names, deployment details, and internal context have been removed or generalized to protect privacy and avoid any risk to individuals or organizations. It is provided for educational and portfolio purposes only and does not represent an official policy of any institution.

---

## 1. Executive Summary

This Artificial Intelligence (AI) Governance Framework provides a higher education institution with a structured, risk-based approach to the responsible development, procurement, deployment, and use of AI systems across teaching and learning, research, student services, and administrative operations.

**Illustrative context:** Many institutions currently operate with limited formal AI governance while experiencing rapid adoption of both officially supported tools and widespread shadow AI (consumer generative AI tools used without institutional controls). This framework is designed to establish foundational governance where little or none currently exists, while supporting responsible innovation.

The framework promotes trustworthy AI while supporting the educational mission. It aligns with:

- NIST AI Risk Management Framework (AI RMF) – Govern, Map, Measure, Manage functions
- ISO/IEC 42001:2023 – Artificial Intelligence Management System (AIMS)
- Risk-based principles of the EU AI Act
- Practical implementation guidance from IBM
- Databricks AI Governance Framework pillars

Key elements include a cross-functional governance structure, centralized AI inventory that captures both official and shadow tools, risk classification, policies for academic integrity and data protection (including student privacy regulations), and a phased roadmap.

---

## 2. Purpose and Scope

### 2.1 Purpose

The purpose of this framework is to:

- Establish formal AI governance structure, policies, and processes
- Bring visibility to and manage both officially supported AI tools and shadow AI use
- Identify, assess, and manage risks associated with AI throughout the system lifecycle
- Ensure AI use supports the educational mission while protecting students, faculty, staff, and institutional data
- Promote ethical, transparent, and equitable use of AI
- Support compliance with applicable laws, regulations, and institutional expectations

### 2.2 Scope

This framework applies to all AI systems and AI-enabled tools or services developed, procured, deployed, or used by faculty, staff, students, contractors, and third parties acting on behalf of the institution. This includes:

- Officially supported generative AI tools
- Shadow AI tools in widespread use
- Generative AI used in teaching, learning, research, or administration
- Predictive analytics and decision-support systems
- AI systems used in research
- Administrative AI tools and third-party embedded AI features

Personal use of publicly available AI tools that does not involve institutional data or systems falls outside formal inventory requirements but remains subject to academic integrity and professional conduct expectations when related to institutional work or study.

---

## 3. Guiding Principles

The institution’s approach to AI is guided by the following principles (aligned with NIST AI RMF trustworthy AI characteristics):

1. **Valid and Reliable** – AI systems should perform as intended under expected conditions of use.
2. **Safe** – AI systems should not pose unreasonable risks to health, safety, or well-being.
3. **Secure and Resilient** – AI systems and supporting infrastructure should be protected against threats.
4. **Accountable and Transparent** – Clear ownership and documentation of design choices and decisions.
5. **Explainable and Interpretable** – Where feasible and material, outputs should be understandable to relevant stakeholders.
6. **Privacy-Enhanced** – Personal and sensitive data (especially student records protected by privacy regulations) must be protected. Institutional data should not be entered into public or unmanaged AI tools.
7. **Fair with Harmful Bias Managed** – Systems should be designed and monitored to avoid unfair discrimination.
8. **Human-Centric and Educational Mission Alignment** – AI should augment rather than replace human judgment in high-stakes educational decisions. Academic integrity must be preserved.
9. **Equity and Accessibility** – AI use should support equitable access and consider accessibility standards.

---

## 4. Governance Structure and Roles

Effective AI governance requires clear roles and escalation paths. This framework recommends that AI governance **not** be housed solely under the Chief Information Officer. A preferred model is a cross-functional body with executive sponsorship from Academic Affairs or the President’s office, with strong IT/security partnership but not IT ownership.

### 4.1 AI Governance Committee (recommended)

A cross-functional body with executive sponsorship responsible for strategic oversight. Recommended membership includes representatives from:

- Office of the Provost / Academic Affairs (recommended lead or co-lead)
- Faculty (teaching and research perspectives)
- Legal / Compliance
- Information Technology / Information Security (partner, not owner)
- Institutional Research / Data Governance
- Student Affairs / Enrollment Management
- Risk Management / Internal Audit (as appropriate)

Primary responsibilities include approving high-risk AI use cases, maintaining the AI policy, reviewing risk assessments, overseeing the AI inventory (including shadow AI discovery), and driving AI literacy efforts.

### 4.2 Key Roles

- **Executive Sponsor** – Senior leader outside IT (recommended: Provost or equivalent) accountable for the overall program
- **AI Governance Lead / Coordinator** – Day-to-day operational ownership
- **AI System Owner** – Business or academic unit lead responsible for a specific AI system’s lifecycle and risk acceptance
- **Technical / Security Partner** – IT/InfoSec support for secure deployment, monitoring, and controls (advisory and enablement role)
- **Risk and Compliance Partners** – Support risk assessments, privacy reviews, and regulatory mapping

---

## 5. Alignment with External Frameworks and Standards

| Framework / Standard | Key Elements Adopted | Application |
|----------------------|----------------------|-------------|
| **NIST AI RMF** | Govern, Map, Measure, Manage; trustworthy AI characteristics | Core structure; continuous risk management cycle |
| **ISO/IEC 42001** | AIMS requirements (Clauses 4–10); Annex A controls concept | Management system approach; potential future certification path |
| **EU AI Act (principles)** | Risk-based classification; transparency; human oversight | Risk tiers; elevated scrutiny for education-related high-stakes uses |
| **IBM Guidance** | Practical steps: purpose, roles, policies, inventory, risk, monitoring | Operational roadmap and process design |
| **Databricks Framework** | Five pillars: Organization; Legal; Ethics; Data/AI Ops; Security | Holistic coverage across people, process, technology, and data |

---

## 6. Risk Classification and Management

AI systems are classified into risk tiers for proportional governance. Classification considers data sensitivity, impact on individuals (especially students), degree of human oversight, and potential for harm.

### 6.1 Risk Tiers (Illustrative)

- **High Risk** – Systems that significantly affect individual rights, educational opportunities, or high-stakes decisions (e.g., automated admissions scoring, certain research involving sensitive data). Require full assessment, documented human oversight, monitoring, and Committee review.
- **Medium Risk** – Systems that influence processes or experiences but with meaningful human review (e.g., advising tools that route to humans, content generation with faculty review). Standard assessment and controls.
- **Low Risk** – Internal productivity tools or limited-impact applications with low data sensitivity. Lightweight documentation and standard controls.

Shadow AI tools that process institutional data without approved safeguards should be treated as higher risk until assessed and either approved under controls or restricted.

### 6.2 Risk Assessment Process

All new or significantly modified AI systems (and high-impact shadow tools) should undergo risk assessment before formal approval or continued use. The assessment should address:

- Intended purpose and context of use
- Data used (sources, sensitivity, privacy implications)
- Potential impacts on students, faculty, staff, and institutional reputation
- Bias, fairness, and equity considerations
- Security, privacy, and resilience requirements
- Human oversight and accountability mechanisms
- Third-party dependencies and contractual safeguards

---

## 7. AI System Inventory and Lifecycle Management

A centralized AI inventory is essential for visibility. Initial priority is to document officially supported tools and conduct discovery of shadow AI use. The inventory should track: system name/description, owner (or known user groups), risk tier, data types, deployment status, monitoring approach, and review date.

**Recommended immediate action:** Launch a shadow AI discovery and self-reporting campaign so that current use is visible before formal policies take effect.

Lifecycle stages include:

1. Ideation / Proposal
2. Design and Development (or Procurement)
3. Validation and Approval
4. Deployment
5. Operation and Monitoring
6. Review and Retirement

---

## 8. Key Policy Areas

Where no existing policies or guidelines on generative AI, AI-related academic integrity, AI-specific data classification, or research data management for AI exist, the following areas should be addressed as new or updated policies/guidelines:

### Academic Integrity and Teaching & Learning

- Faculty define permissible AI use in course syllabi and assessments.
- Students must appropriately acknowledge AI assistance when permitted.
- Submission of AI-generated work as one’s own without disclosure is an academic integrity violation.
- AI detection tools should not be solely relied upon for disciplinary decisions.

### Research

- AI use in research must comply with IRB requirements where human subjects are involved.
- Transparency regarding AI assistance in publications and grant proposals as required by journals or funders.
- Data used for training or fine-tuning must respect intellectual property and privacy obligations.

### Data Privacy and Protection

- Institutional data (especially protected student records) must not be entered into public or unmanaged AI tools without approved safeguards.
- Prefer officially supported enterprise AI deployments when institutional data is involved.
- Vendor assessments must address data processing, retention, training use of data, and subprocessors.

### Acceptable Use and Shadow AI

- Establish clear guidance on which tools are approved for which data classifications.
- Create a self-reporting or discovery process for currently used shadow AI tools.
- Define security controls and incident reporting expectations for AI-related events.

---

## 9. Implementation Roadmap (Suggested)

A phased approach is recommended:

1. **Phase 1 – Foundation (0–3 months)**  
   Establish governance body (outside pure IT ownership) with appropriate executive sponsor; designate AI Governance Lead; draft and socialize initial policy principles; launch shadow AI discovery/inventory; communicate interim guidelines to faculty and staff.

2. **Phase 2 – Operationalization (3–9 months)**  
   Implement risk assessment process; complete initial inventory; publish academic integrity and data-use guidelines; develop AI literacy training; integrate reviews into procurement and project intake.

3. **Phase 3 – Maturity and Monitoring (9–18 months)**  
   Establish ongoing monitoring and metrics; conduct internal reviews; refine based on experience; consider deeper alignment with ISO 42001 controls if desired.

---

## 10. Monitoring, Evaluation, and Continual Improvement

Recommended activities include:

- Periodic review of the AI inventory and high-risk systems
- Monitoring of key metrics (systems assessed, incidents, training completion, shadow AI formalization)
- Internal self-assessments against this framework
- Annual review of the framework itself
- Feedback mechanisms from faculty, students, and staff

---

## 11. Next Steps and Recommendations

Recommended immediate next steps:

1. Identify executive sponsor (recommended outside pure IT ownership) and convene initial working group or governance committee.
2. Launch shadow AI discovery and document any officially supported tools.
3. Customize risk tiers, roles, and policy language to fit institutional structure and culture.
4. Align with existing data governance, information security, academic integrity, and research compliance processes.
5. Develop communication and AI literacy plans for faculty, staff, and students.
6. Seek legal and compliance review before formal adoption.

---

## References and Sources

- NIST AI Risk Management Framework (AI RMF 1.0): https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023 – Information technology — Artificial intelligence — Management system
- EU AI Act (Regulation (EU) 2024/1689) – risk-based approach and key requirements
- IBM – Guide for Implementing an AI Governance Framework
- Databricks – A Practical AI Governance Framework for Enterprises

---

*Disclaimer: This document is a generalized, redacted draft framework provided for educational and portfolio purposes. It does not constitute legal advice or represent the official policy of any institution. Organizations should adapt it to their own context and seek appropriate legal and compliance review before use.*
