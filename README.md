# Exude 2.0

AI-powered security analysis for codebases: find what is actually exploitable, then suggest fixes you can ship.

Exude parses Python with an AST, follows source-to-sink data flow (optionally in **Neo4j**), grades findings by exploitability, and retrieves CVE/dependency context from **Milvus**. Remediation text comes from a local **Ollama** model (`llama3.1:8b` by default).

This repo has **two versions of the same product**:

| Folder | What it is |
|---|---|
| `exude2.0/` | Pipeline: AST, taint/data-flow, exploitability grading, RAG, learning |
| `exude2.0_maf/` | Same engines as a multi-agent workflow (scan → grade → deps → fuse) |

The MAF tree reuses Neo4j, Milvus, and the scanners in `exude2.0/`. Keep both folders together.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Run Ollama locally. Optional: Neo4j and Milvus for graph + vector features.

Pipeline scan:

```python
from exude.integrated_learning_analyzer import IntegratedLearningAnalyzer

analyzer = IntegratedLearningAnalyzer()
results = analyzer.analyze_codebase("./your_codebase")
```

MAF scan:

```python
from exude_maf.agent_framework.analyzer import ExudeMAFAnalyzer

analyzer = ExudeMAFAnalyzer()
result = analyzer.analyze_codebase("./your_codebase")
```

Companion project: [phantom](https://github.com/notthatgaga99/phantom) (false-positive reduction with XGBoost + SHAP).
