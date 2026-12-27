# UI design: LeakTrace + ECDAT (Sprint 1)

Sprint 1's users are technical (security engineers, auditors), and its stories are delivered through two command-line interfaces. Screens 1 and 2 are the real Sprint 1 interface, captured from the commands. Screens 3–6 are the wireframes made for the web console (US-13). A first version of the console now runs (`leaktrace start`): releases and receipts, receipt check, witness status, role-based files, reported copies and the SOC alerts. The inventory (screen 6) has its own workspace in the console now; requesting a key (screen 5) is still command-line only. They use the same components and check names as the architecture document, so each panel maps to a module. Screens are rendered by `ui/build_screens.py`.

| Screen | Stories | Component (architecture) | Status |
|---|---|---|---|
| 1 End-to-end demo (terminal) | US-01 – US-06, US-09 | receipts, merkle, witness, gate | Built |
| 2 ECDAT scan (terminal) | US-07, US-08 | ecdat.scan, ecdat.cbom | Built |
| 3 Releases | US-01, US-13 | Receipt issuer, transparency log | Wireframe |
| 4 Verify a receipt | US-02, US-03, US-05 | merkle, witness | Wireframe |
| 5 Request a key | US-06 | Key-release gate | Wireframe; built as screen 15 |
| 6 Crypto inventory | US-07, US-08 | ECDAT CBOM | Wireframe; built as screens 10 and 11 |
| 7 Overview | US-34 | `workspaces.py`, `web/` | Built |
| 8 Evidence timeline | US-34 | `workspaces.py` | Built |
| 9 Attribution graph | US-34 | `workspaces.py` | Built |
| 10 Cryptographic inventory, 11 Dependencies | US-34, US-08, US-17 | `workspaces.py`, ECDAT CBOM, `nist.py` | Built |
| 12 Audit workspace | US-34, US-32 | `workspaces.py`, `pins.py` | Built |
| 13 Phone app | US-31, US-33 | `android/` | Built (pictures from the emulator run in CI) |
| 14 Public web | US-35, US-19, US-45 | `webwatch.py`, `takedown.py`, `web/` | Built |
| 15 Key requests | US-13, US-06, US-11 | `keyrequests.py`, `gate.py`, `web/keys.js` | Built |
| 16 Work accounts | US-36 | `connect.py`, `web/accounts.js` | Built (picture with a stand-in for Google) |
| 17 Look at a document | US-38 | `viewer.py` | Built, no picture here |
| 18 Personal copies | US-40 | `personal.py`, `web/personal.js` | Built, experimental, no picture here |
| 19 Sealed documents and mail | US-41 | `sealed.py`, `web/keys.js` | Built, no picture here |
| 20 Hand in a copy (app and phone) | US-21 | `device_app.py`, `android/` | Built, no picture here |
| 21 Receipts, my keys, my data, ask the organisation (app and phone) | US-44, US-30 | `watch.py`, `device_app.py`, `android/` | Built (pictures of the desktop app) |

Design choices: every check is shown as its own line with the same wording as the code's refusal reasons, so a user sees exactly which check failed; refusals are never hidden behind a generic error; quantum class is shown as text, not colour alone.

![Screen 1](ui/01_demo_cli.png)
![Screen 1, continued](ui/01_demo_cli_scan.png)
![Screen 2](ui/02_ecdat_cli.png)
![Screen 3](ui/03_wf_releases.png)
![Screen 4](ui/04_wf_verify.png)
![Screen 5](ui/05_wf_key.png)
![Screen 6](ui/06_wf_inventory.png)

## The built interface (24 Dec 2026)
All people, documents, web pages and findings in these pictures are **simulated**. The numbers are what the running program computed from them.

![Screen 7](ui/07_overview.png)
![Screen 8](ui/08_timeline.png)
![Screen 9](ui/09_graph.png)
![Screen 10](ui/10_inventory.png)
![Screen 11](ui/11_dependencies.png)
![Screen 12](ui/12_audit.png)
![Screen 13](ui/13_phone.png)
![Screen 14](ui/14_public_web.png)
![Screen 15](ui/15_key_requests.png)
![Screen 16](ui/16_work_accounts.png)
![Screen 21](ui/21_app_pages.png)

### Look: "Obsidian Evidence"
| Part | Choice |
|---|---|
| Surfaces | Obsidian #101719, #192326, #243235; a light version can be chosen in every interface |
| Teal #397C78 / #55A69B | verified evidence, what is selected, main actions |
| Copper #A96F4C / #C18B65 | attribution and findings |
| Status | always an icon, a word and a colour: Verified, Pending, Failed, Historical |
| Type | Geist for text, JetBrains Mono for hashes, times and numbers (the desktop app uses the system's fonts) |
| Icons | Lucide |
| Motion | Anime.js in the browser, pytweening on the desktop, springs from AndroidX on the phone. Motion explains a change and ends within a second; it is off when the system asks for less motion |
| Graphs | Cytoscape.js; the log in 3D uses Three.js with models made in Blender |

"Recorded" and "verified" are never shown as the same thing: a record is verified only if the stored data still gives its log entry and a log head signed by enough witnesses covers it. Both answers to the privacy notice are equally large and equally coloured.
