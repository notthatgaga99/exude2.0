# Exude 2.0

Security analysis that decides what to fix, instead of dumping every match.

Exude reads a codebase and returns a short queue of actions: **act now**, **patch this sprint**, **track**, or **drop**. Each action rests on whether the finding is reachable and exploitable in this code, not on severity alone. CISA KEV and EPSS are used only when you attach them. Missing intel is labeled `not_attached`. It is not treated as "safe."

## What it offers today

- **Exploitability grading.** Python source-to-sink data flow, graded from exploitable to false positive. Test, example, and dead paths are not called live.
- **Prioritization.** A reachable exploitable sink is this-sprint work. A KEV hit on a live path is act-now. An unreachable CVE stays on the backlog.
- **Taxonomy.** Findings map to CWE, CAPEC, and ATT&CK only when the mapping is real. Unknown types stay unmapped.
- **Supply chain.** Requirements are checked for typosquats and slopsquats, unpinned dependencies, and non-default package indexes. Direct dependencies are written as a CycloneDX 1.6 SBOM.
- **AI application risks.** Review findings for OWASP LLM Top 10 2026: prompt injection (LLM01), excessive agency (LLM03), and model output reaching `eval` or a shell (LLM10). These are reviews, not confirmed exploits.
- **Hostile code.** Decoded or downloaded bytes passed to `exec`, `eval`, or a shell. Generated malware changes its bytes. That shape stays the same.
- **Scale.** Vendor folders and files over 1 MB are skipped. No model is called per file. Neo4j, Milvus, and the model are optional.

```python
from exude.scan import scan

report = scan("./your_codebase")
print(report["summary"])
```

`POST /scan` returns the same `summary` and the action on each finding. Model-backed analysis is opt-in (`include_llm_analysis=true`), and a scan does not wait on it.

Attach intel on a finding when you have it: `kev=True` and `epss=0.0-1.0`.

## What it does not do

- It does not attack a running application or call live cloud APIs.
- It does not write exploits or payloads.
- It does not invent CVE, KEV, EPSS, or weakness identifiers.
- It does not resolve transitive dependencies or replace a full taint engine.
- It does not auto-close findings.

## Direction

One direction, built only when a labeled benchmark shows it finds more real flaws without more noise:

A security graph across code, configuration, declared infrastructure, and the routes users reach. The flaws it targets are the ones no single line shows, such as a record loaded by id with no owner check, or a debug flag on a service that is published. A local model judges each graph path. Its answer may cite only nodes on that path, and anything else is rejected. Results go out as SARIF and OpenVEX.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Ollama is the default model (`llama3.1:8b`).

```bash
cd exude2.0
python -m unittest exude.tests.test_posture exude.tests.test_scan exude.tests.test_hostile -v
```

| Folder | What it is |
|---|---|
| `exude2.0/` | The scanner, posture report, and API |
| `exude2.0_maf/` | The same engines as a multi-agent workflow |

Companion project: [phantom](https://github.com/notthatgaga99/phantom), alert triage that never auto-closes high-severity findings.
