# Report outline (10 to 25 pages, font 14, single column, 1.0 spacing)

RULE: write every sentence in your own words. Do not use AI tools to write the report. Do not copy sentences from the RFC or any paper.

1. Introduction: problem, why phishing triage matters, what we built (P4, about 2 pages)
2. Background: DKIM, hashes, RSA signatures, DNS keys (P2, about 3 pages)
3. Design: architecture and data flow (P4, about 2 pages)
4. Parser, canonicalization and body hash (P1, about 4 pages)
5. DNS key lookup and RSA verification, including the from scratch version (P2, about 4 pages)
6. Security experiments: tampering and weak key forgery, DKIM weaknesses (P2 and P3, about 3 pages)
7. URL, attachment and sender analysis (P3, about 3 pages)
8. Scoring and dashboard (P4, about 2 pages)
9. Evaluation: DKIM match rate, triage accuracy, timings (P4, about 3 pages)
10. Limitations, conclusion, future work (all, about 1 page)
Appendix: how to run the code
