# Exude 2.0

Security analysis that decides what to fix, instead of dumping every match.

Exude parses Python, follows source-to-sink data flow, and grades whether a finding is actually exploitable. A second layer turns that into an action: **act now**, **patch this sprint**, **track**, or **drop**. The action uses reachability from the grader. CISA KEV and EPSS are applied only when you attach them. Missing intel is labeled `not_attached`. It is not treated as "safe".

That is the 2026 AppSec stack: reachability, known exploitation, and exploit likelihood. CVSS alone is not a queue.

| Folder | What it is |
|---|---|
| `exude2.0/` | Pipeline: AST, taint, exploitability, RAG, posture report |
| `exude2.0_maf/` | Same engines as a multi-agent workflow (scan, grade, dependencies, fuse) |

## What the posture report adds

- **Prioritization.** Reachable exploitable sinks are this-sprint work. A KEV hit on a live path is act-now. An unreachable CVE stays on the backlog.
- **Taxonomy.** Findings map to CWE, CAPEC, and ATT&CK only when the mapping is real. Unknown types stay unmapped.
- **Supply chain.** Requirements are checked for typosquats and slopsquats (names one or two edits from a popular package), unpinned deps, and non-default indexes. Direct deps are written as a CycloneDX 1.6 SBOM. Transitive deps are not pretended.
- **Agent risks.** Review findings for OWASP LLM Top 10 2026: prompt injection (LLM01), excessive agency (LLM03), and model output reaching `eval` or a shell (LLM10). These are reviews, not confirmed exploits.
- **Hostile code.** A shape check, not a malware model: decoded or downloaded bytes passed to `exec`, `eval`, or a shell. Generated malware changes the bytes. That shape stays. Vendor folders and files over 1MB are skipped, and no model is called per file.

```python
from exude.scan import scan

report = scan("./your_codebase")
print(report["summary"])
```

`POST /scan` returns that same `summary` and the action on each finding. The model-backed analysis stays optional (`include_llm_analysis=true`). A scan does not wait on it.

Attach intel on a finding when you have it: `kev=True` and `epss=0.0-1.0`. The report will not invent those numbers.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Ollama is the default model (`llama3.1:8b`). Neo4j and Milvus are optional.

```bash
cd exude2.0
python -m unittest exude.tests.test_posture -v
```

Companion project: [phantom](https://github.com/notthatgaga99/phantom), for alert triage that does not auto-close high-severity findings.
