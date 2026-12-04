-- Migration 0003: Register granular SOC Academy tier courses (L1, L2, L3, Lead)
-- alongside existing SOC Analyst, SIEM Engineering, GRC, CEHv13 AI, and VAPT courses.

INSERT OR IGNORE INTO courses (slug, academy, title, description, launch_url, published, created_at, updated_at)
VALUES
  (
    'soc-l1-analyst',
    'socacademy',
    'SOC L1 Analyst Foundations',
    'Level 1 SOC operations, event vs alert triage, MITRE ATT&CK foundations, and entry SOC workflows.',
    'https://socacademy.cyberbodha.com/academy/foundations',
    1,
    '2026-12-04T00:00:00.000Z',
    '2026-12-04T00:00:00.000Z'
  ),
  (
    'soc-l2-analyst',
    'socacademy',
    'SOC L2 Technical Operations',
    'Level 2 SIEM detection engineering, Sumo Logic queries, enterprise tooling labs, and Python automation.',
    'https://socacademy.cyberbodha.com/academy/siem',
    1,
    '2026-12-04T00:00:00.000Z',
    '2026-12-04T00:00:00.000Z'
  ),
  (
    'soc-l3-engineer',
    'socacademy',
    'SOC L3 Incident & Cloud Security Engineering',
    'Level 3 Incident Command, AWS/Wiz cloud risk management, and vulnerability governance.',
    'https://socacademy.cyberbodha.com/academy/incident-response',
    1,
    '2026-12-04T00:00:00.000Z',
    '2026-12-04T00:00:00.000Z'
  ),
  (
    'soc-lead-program',
    'socacademy',
    'SOC Lead Command & Delivery Program',
    'Full 6-level SOC Lead Academy, 24x7 shift management, SLA/client governance, and 12-step capstone.',
    'https://socacademy.cyberbodha.com/academy',
    1,
    '2026-12-04T00:00:00.000Z',
    '2026-12-04T00:00:00.000Z'
  );
