# UI design: LeakTrace + ECDAT (Sprint 1)

Sprint 1's users are technical (security engineers, auditors), and its stories are delivered through two command-line interfaces. Screens 1 and 2 are the real Sprint 1 interface, captured from the commands. Screens 3–6 are the wireframes made for the web console (US-13). A first version of the console now runs (`leaktrace start`): releases and receipts, receipt check, witness status, role-based files, reported copies and the SOC alerts. Requesting a key (screen 5) and the inventory (screen 6) are still command-line only. They use the same components and check names as the architecture document, so each panel maps to a module. Screens are rendered by `ui/build_screens.py`.

| Screen | Stories | Component (architecture) | Status |
|---|---|---|---|
| 1 End-to-end demo (terminal) | US-01 – US-06, US-09 | receipts, merkle, witness, gate | Built |
| 2 ECDAT scan (terminal) | US-07, US-08 | ecdat.scan, ecdat.cbom | Built |
| 3 Releases | US-01, US-13 | Receipt issuer, transparency log | Wireframe |
| 4 Verify a receipt | US-02, US-03, US-05 | merkle, witness | Wireframe |
| 5 Request a key | US-06 | Key-release gate | Wireframe |
| 6 Crypto inventory | US-07, US-08 | ECDAT CBOM | Wireframe |

Design choices: every check is shown as its own line with the same wording as the code's refusal reasons, so a user sees exactly which check failed; refusals are never hidden behind a generic error; quantum class is shown as text, not colour alone.

![Screen 1](ui/01_demo_cli.png)
![Screen 2](ui/02_ecdat_cli.png)
![Screen 3](ui/03_wf_releases.png)
![Screen 4](ui/04_wf_verify.png)
![Screen 5](ui/05_wf_key.png)
![Screen 6](ui/06_wf_inventory.png)
