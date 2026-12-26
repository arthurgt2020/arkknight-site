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
    note: Each one follows the workflow of its detection rule
    numbered: true
    items:
      - { title: Match, text: "The rule that fired selects the playbook built for it." }
      - { title: Collect, text: "Pulls the details that rule needs: user, device, process, file and network activity." }
      - { title: Enrich, text: "Checks the indicators against threat intelligence." }
      - { title: Analyse, text: "Runs the checks an analyst would make for that detection and summarises the findings." }
  - label: SOC analyst
    gate: true
    items:
      - { title: Triage, text: "Reviews the prepared case and decides: false positive or real threat." }
  - label: Outcome
    items:
      - { title: False positive, text: "Close the case with the reason recorded." }
      - { title: Real threat, text: "Escalate and respond, such as blocking an indicator or isolating a device." }
---

## The problem

SOC analysts lose time on the same first steps for every alert: collecting context, checking indicators and working out what the detection means. The aim was to have that work done before the analyst opens the case.

## What I did

- Deployed and configured FortiSOAR, replacing the previous SOAR platform, D3
- Turned the investigation workflow of each detection rule into a playbook
- Covered both custom detection rules and the rules built into the EDR

## The result

Analysts start from a prepared case with the context already attached, which makes analysis and triage faster and more consistent.
