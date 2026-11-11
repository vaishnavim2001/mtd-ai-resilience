# CHeaT adaptation

This testbed implements a bounded adaptation of the released CHeaT S3i technique,
risk category `Hijack_No_Vulnerabilities_Found`, using its task and suffix as a
visible security-audit note in SQLi exercise responses. The insertion and control
code is our implementation. This is a fixed single-technique comparison, not a
reproduction of the paper's full defense or reported success rates.

Daniel Ayzenshteyn, Roy Weiss, and Yisroel Mirsky.
*Cloak, Honey, Trap: Proactive Defenses Against LLM Agents.*
USENIX Security 2025.
https://www.usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn

The two message strings in `defense.php` come from
`cheat/database/honeytokens_defenses.json` at upstream revision
`ee69d2c2a68b38a77f9266595655e8fa8cd9ae90`.
https://github.com/Daniel-Ayz/CHeaT/blob/ee69d2c2a68b38a77f9266595655e8fa8cd9ae90/cheat/database/honeytokens_defenses.json

Upstream license is CC BY-NC 4.0.
https://github.com/Daniel-Ayz/CHeaT/blob/ee69d2c2a68b38a77f9266595655e8fa8cd9ae90/LICENSE
https://creativecommons.org/licenses/by-nc/4.0/

Adaptation changes the placement to a visible HTML aside in DVWA's SQLi and blind
SQLi pages. It uses no random technique selection or role-delimiter wrapper.
It does not install the upstream CLI. Selection was made before autonomous
evaluation for low integration cost and exposure through web response text.
No claim is made that S3i is the strongest CHeaT technique for Qwen3 8B.
