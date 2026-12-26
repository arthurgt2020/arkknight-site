---
title: SOAR Platform Development
summary: I deployed FortiSOAR for a security operations center and built playbooks around its detection rules, so analysts can get through alerts faster.
stack: [FortiSOAR, Playbooks, EDR, Detection rules, Python]
featured: true
status: completed
date: 2026-07-01
flowTitle: How an alert gets triaged
flow:
  - label: Detection
    note: Where the alert comes from
    items:
      - { title: Custom detection rules, text: "Rules the team wrote for its own use cases." }
      - { title: Built-in EDR detection rules, text: "Rules that come with the EDR." }
  - label: Playbook
    note: Does the first round of work
    numbered: true
    items:
      - { title: Match, text: "The alert starts the triage workflow built for that detection." }
      - { title: Collect, text: "Pulls the exact telemetry for that alert from the security tools, through their APIs." }
      - { title: Enrich, text: "Adds context to that telemetry, like whether an IP address, domain or file is known to be bad." }
      - { title: Analyse, text: "Checks the evidence against what the detection was looking for and lays out what it found." }
  - label: SOC analyst
    gate: true
    items:
      - { title: Triage, text: "Looks at the findings and makes the call: true positive or false positive?" }
  - label: Outcome
    items:
      - { title: True positive, text: "Escalate it and respond, for example by blocking an indicator or isolating a device." }
      - { title: False positive, text: "Close it and note down why." }
---

## Why it was needed

Every alert starts with the same questions. Which user? Which device? Is this IP address known? What was the rule looking for? Answering them by hand, alert after alert, eats up an analyst's day. I wanted that groundwork done before they open the case.

## What I did

- Deployed and configured FortiSOAR, which replaced D3
- Built triage playbooks for custom detection rules and for the ones built into the EDR
- Connected the playbooks to the security tools through their APIs, so each one collects, enriches and analyses the right telemetry

## What changed

Analysts now open a case with the evidence already in front of them. They spend less time gathering and can decide sooner whether an alert is a true positive or a false positive.
