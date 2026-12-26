---
title: SOAR Platform Development
summary: Deployed a FortiSOAR platform for a security operations center and built playbooks from custom and built-in EDR detection rules, so SOC analysts can analyse and triage alerts faster.
stack: [FortiSOAR, Playbooks, EDR, Detection rules, Python]
featured: true
status: completed
date: 2026-07-01
flowTitle: From detection rule to triage
flow:
  - label: Detection
    note: An alert fires from one of two rule types
    items:
      - { title: Custom detection rules, text: "Rules written by the team for its own use cases." }
      - { title: Built-in EDR detection rules, text: "Rules that come with the EDR platform." }
  - label: Playbook
    note: A triage workflow built for the detection
    numbered: true
    items:
      - { title: Match, text: "The detection that fired starts the triage workflow built for it." }
      - { title: Collect, text: "Pulls the exact telemetry for that alert from the security tools through their APIs." }
      - { title: Enrich, text: "Adds context to what the telemetry shows, such as the reputation of an IP address, domain or file." }
      - { title: Analyse, text: "Compares the evidence with what the detection looks for and sets out the findings for triage." }
  - label: SOC analyst
    gate: true
    items:
      - { title: Triage, text: "Reviews the findings and decides: true positive or false positive." }
  - label: Outcome
    items:
      - { title: True positive, text: "Escalate and respond, such as blocking an indicator or isolating a device." }
      - { title: False positive, text: "Close the case with the reason recorded." }
---

## The problem

SOC analysts lose time on the same first steps for every alert: collecting context, checking indicators and working out what the detection means. The aim was to have that work done before the analyst opens the case.

## What I did

- Deployed and configured FortiSOAR, replacing the previous SOAR platform, D3
- Built triage playbooks that collect telemetry from the security tools through their APIs, enrich it and analyse it
- Covered both custom detection rules and the rules built into the EDR

## The result

Analysts start from a prepared case with the evidence already attached. That helps them decide faster, and more consistently, whether an alert is a true positive or a false positive.
