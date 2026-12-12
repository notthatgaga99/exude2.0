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
- **Cross-plane paths.** Code, config, declared infrastructure, and package manifests are one graph. A path is a flaw when outside input reaches a sensitive call and the guard is missing, or when a risky config sits on a published service. Five shapes are queried: an unguarded sink, a record loaded by id with no owner check, a risky config on an exposed service, a prompt whose reply reaches a tool, and a vulnerable component that a call actually uses.
- **Grounded inference.** A local model may judge a path, and it may cite only nodes on that path. Any other answer is rejected and the path stays `under_investigation`. With no model, that is the status, and the fix hint is the action. Exposure is `confirmed` when a file publishes the service and `assumed` when the tree declares no platform at all.
- **Interchange.** Paths are returned as SARIF 2.1 and, where a weakness id is known, as OpenVEX. Direct dependencies are still a CycloneDX 1.6 SBOM.
- **Scale.** Vendor folders and files over 1 MB are skipped. No model is called per file. At most 25 paths are sent to a model. Neo4j, Milvus, and the model are optional.

```python
from exude.scan import scan

report = scan("./your_codebase")
print(report["summary"])
```

`POST /scan` returns the same `summary`, the action on each finding, and `paths`. Model-backed analysis is opt-in (`include_llm_analysis=true`), and a scan does not wait on it. With no model, every path is `under_investigation`.

Attach intel on a finding when you have it: `kev=True` and `epss=0.0-1.0`.

## What it does not do

- It does not attack a running application or call live cloud APIs.
- It does not write exploits or payloads.
- It does not invent CVE, KEV, EPSS, or weakness identifiers.
- It does not resolve transitive dependencies or replace a full taint engine.
- It does not auto-close findings.

## Direction

The graph above is the product. A labeled benchmark of twelve cases decides whether a change ships: it has to find more of the planted flaws without flagging the guarded twins. A second language is added only after that benchmark has four cases in the language. JavaScript, Go, and Java are not in the tree yet, so there is no second frontend.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Ollama is the default model (`llama3.1:8b`).

To run the same images on another machine, copy `.env.example` to `.env` and start Compose. `.env` holds keys and passwords. `.docker/` holds the Ollama weights and any image you export. Both are ignored by git and by the image build, so they stay on that machine.

```bash
cp .env.example .env
docker compose up --build
```

Ollama is on port 11434. The API is on port 8000. Set `API_KEY` in `.env` before that port is reachable by anyone else. A scan on the host, without Compose, still uses `http://localhost:11434`.

```bash
cd exude2.0
python -m unittest exude.tests.test_posture exude.tests.test_scan exude.tests.test_hostile exude.tests.test_bench exude.tests.test_graph -v
```

| Folder | What it is |
|---|---|
| `exude2.0/` | The scanner, posture report, and API |
| `exude2.0_maf/` | The same engines as a multi-agent workflow |

Companion project: [phantom](https://github.com/notthatgaga99/phantom), alert triage that never auto-closes high-severity findings.
