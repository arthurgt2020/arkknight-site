---
title: SOAR Platform Development
summary: Deployed a FortiSOAR platform for a security operations center and built playbooks that help SOC analysts analyse and triage alerts faster.
stack: [FortiSOAR, Playbooks, EDR, Detection rules, Python]
featured: true
status: completed
date: 2026-07-01
flowTitle: From detection to decision
flow:
  - label: Detections
    items:
      - { title: Custom detection rules }
      - { title: Built-in EDR detection rules }
  - label: Playbook
    numbered: true
    items:
      - { title: Pick up the alert, text: "The detection rule that fired decides which playbook runs." }
      - { title: Enrich, text: "Adds context on the user, the device and the indicators involved." }
      - { title: Analyse, text: "Brings the evidence together in one place, so the analyst does not have to switch between tools." }
  - label: Analyst
    gate: true
    items:
      - { title: Triage, text: "The SOC analyst reviews the prepared case and decides what happens next." }
  - label: Response
    items:
      - { title: Block the indicator }
      - { title: Isolate the device }
      - { title: Escalate }
      - { title: Close }
---

## The problem

SOC analysts lose time on the same first steps for every alert: collecting context, checking indicators and working out what the detection means. The aim was to have that work done before the analyst opens the case.

## What I did

- Deployed and configured FortiSOAR, replacing the previous SOAR platform, D3
- Built playbooks around the detection rules themselves, covering both custom rules and the rules built into the EDR
- Automated enrichment, phishing triage, indicator blocking and device isolation

## The result

Analysts start from a prepared case with the context already attached, which makes analysis and triage faster and more consistent.
