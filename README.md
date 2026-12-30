# Intelligent Cryptographic Inventory Planning for Post-Quantum Migration

An automated discovery, risk-auditing, and migration-planning pipeline for hybrid **Java / JNI / C++** ISO 8583 payment switches interacting with OASIS PKCS#11 Hardware Security Module (HSM) libraries (`libsofthsm2.so`).

This repository accompanies the research manuscript *"Intelligent Cryptographic Inventory Planning for Post-Quantum Migration"* (Aswani Kumar Cherukuri & Chaitanya Akshay Bakshi, VIT Vellore).

---

## Pipeline Architecture

```text
+-----------------------------------+     +-----------------------------------+
|  1. Static AST Extraction (SAST)  |     |  2. Dynamic Kernel Tracing (DAST) |
|  Tree-sitter (Java) + Clang (C++) |     |  Linux eBPF uprobes (PID 1503)    |
+-----------------+-----------------+     +-----------------+-----------------+
                  |                                         |
                  v                                         v
  production_sast_cbom_evidence.json        production_dast_cbom_evidence.json
        (6,988 AST declarations)              (Live PKCS#11 uprobe events)
                  |                                         |
                  +--------------------+--------------------+
                                       |
                                       v
                  +-----------------------------------------+
                  |   3. Knowledge Graph Assembly           |
                  |   build_data_driven_kg.py               |
                  |   595 Nodes | 2,387 Serialized Edges    |
                  +--------------------+--------------------+
                                       |
         +-----------------------------+-----------------------------+
         |                             |                             |
         v                             v                             v
+-----------------------+   +-----------------------+   +-----------------------+
| 4. GNN Link Prediction|   | 5. Latency & DAG Plan |   | 6. CBOM & Hazard Audit|
| benchmark_gnn_        |   | profile_execution_    |   | export_cyclonedx_     |
| rigorous_validation.py|   | latency.py            |   | cbom.py               |
| inspect_predicted_    |   | compute_migration_    |   | render_cbom_table.py  |
| links.py              |   | dag.py                |   |                       |
+-----------+-----------+   +-----------+-----------+   +-----------+-----------+
            |                           |                           |
            v                           v                           v
 benchmark_gnn_rigorous_     crypto_execution_           cyclonedx_v1.6_cbom.json
 results.json                latency_profile.json        cbom_crypto_assets_table.csv
 hgt_inductive_              pqc_migration_              cbom_memory_deficits_table.csv
 predictions.json            topological_schedule.json




System & Software Requirements :-

Host Environment
OS: 64-bit Ubuntu 22.04 LTS or 24.04 LTS (x86_64)
Linux Kernel: >= 5.15 with BPF CO-RE, BTF, and uprobe support (CONFIG_BPF=y, CONFIG_BPF_SYSCALL=y, CONFIG_BPF_EVENTS=y, CONFIG_UPROBE_EVENTS=y, CONFIG_DEBUG_INFO_BTF=y)
Privileges: root or CAP_BPF / CAP_SYS_ADMIN (required only for live eBPF uprobe capture)
Hardware: 4-core x86_64 CPU, 16 GB RAM recommended

Compilers & System Libraries :-

Python: 3.10 – 3.12
Java: OpenJDK 17 LTS or 21 LTS
C/C++: GNU gcc/g++ >= 11.4, CMake >= 3.22
Cryptographic & Tracing Stack: SoftHSM2 >= 2.6.1 (libsofthsm2.so), OpenSSL >= 3.0, BCC/libbpf >= 0.25

Python Dependencies
Install all pinned Python dependencies via requirements.txt:

In Bash :-

pip install -r requirements.txt

Core packages: torch>=2.0.1, networkx>=3.1, scikit-learn>=1.3.0, numpy>=1.24.3, tree-sitter>=0.20.2, tree-sitter-languages>=1.8.0, bcc>=0.25.0, jsonschema>=4.19.0.

Execution Order
Run the scripts in the following sequence from the repository root:

In Bash :-

Step 1: Build the 595-node Cross-Layer Cryptographic Dependency Graph (CCD-Graph)
python3 build_data_driven_kg.py

Step 2: Run 5-seed transductive & cold-start inductive link prediction benchmarks
python3 benchmark_gnn_rigorous_validation.py

Step 3: Inspect the top-20 cold-start candidate triage table
python3 inspect_predicted_links.py

Step 4: Profile OASIS PKCS#11 runtime signing latencies from eBPF telemetry
python3 profile_execution_latency.py

Step 5: Compute the three-wave migration grouping (540 software components)
python3 compute_migration_dag.py

Step 6: Export the CycloneDX v1.6 CBOM and render tabular audit CSVs
python3 export_cyclonedx_cbom.py
# Validate cyclonedx_v1.6_cbom.json against the official CycloneDX v1.6 schema
python3 validate_cbom.py
python3 render_cbom_table.py

Base Applications :-

1. jPOS Payment Switch: Open-source ISO 8583 financial transaction router (Java layer).

2. SoftHSM2 (libsofthsm2.so): Open-source OASIS PKCS#11 cryptographic token implementation (C/C++ native layer).

Script-to-Artifact Mapping (Additional Files 1–8)

Each supplementary dataset referenced in the manuscript is generated by a specific script in this repository:

Additional file 1 (`cyclonedx_v1.6_cbom.json`): Produced by `export_cyclonedx_cbom.py` (using `crypto_taxonomy.py`) 
and verified with 0 schema errors by `validate_cbom.py`. 
Contains the schema-validated ECMA-424 CycloneDX v1.6 Cryptographic Bill of Materials covering all 595 components, 
272 grouped dependency entries, and 82 cryptographic-asset components (79 audited primitives plus 3 PQC targets) 
with mechanism-aware Quantum Urgency Scores. 
All 2,387 raw edge provenance annotations  (including 474 Tier-4 candidate edges and 221 buffer-deficit records) 
are stored in the companion file `ccd_graph_edge_annotations.json` (referenced under `metadata.properties`).

Additional file 2 (`production_sast_cbom_evidence.json`): Produced by the SAST AST Parser (Tree-sitter / Clang). 
Contains the static analysis evidence ledger with 6,988 Java and C/C++ cryptographic declarations and buffer allocations.

Additional file 3 (`production_dast_cbom_evidence.json`): Produced by the eBPF Uprobe Tracer (`bcc`). 
Contains dynamic Linux kernel telemetry captured on `libsofthsm2.so` under PID 1503.

Additional file 4 (`benchmark_gnn_rigorous_results.json`): Produced by `benchmark_gnn_rigorous_validation.py`. 
Contains the five-seed transductive and cold-start inductive ROC-AUC, PR-AUC, and Precision@50 benchmark statistics.

Additional file 5 (`hgt_inductive_predictions.json`): Produced by `benchmark_gnn_rigorous_validation.py`. 
Contains the full 168-pair cold-start inductive candidate list with model confidence scores and ground-truth labels.

Additional file 6 (`crypto_execution_latency_profile.json`): Produced by `profile_execution_latency.py`. 
Contains measured OASIS PKCS#11 transition latencies (`C_SignInit` -> `C_SignFinal`: 3.74 ms baseline).

Additional file 7 (`cbom_memory_deficits_table.csv`): Produced by `render_cbom_table.py`. 
Contains the 221-row byte-level physical memory deficit audit against NIST FIPS 203, 204, and 205 payload sizes.

Additional file 8 (`cbom_crypto_assets_table.csv`): Produced by `render_cbom_table.py`. 
Contains the audited cryptographic asset inventory with Quantum Urgency Scores and NIST PQC replacement targets.

Helper & Companion Files:- 
`crypto_taxonomy.py` provides the explicit mechanism-aware urgency and CycloneDX v1.6 primitive lookup used by `export_cyclonedx_cbom.py`. 
`validate_cbom.py` validates `cyclonedx_v1.6_cbom.json` against the official CycloneDX v1.6 schema (`bom-1.6.schema.json`). 
`ccd_graph_edge_annotations.json` preserves all 2,387 raw edge provenance and buffer-deficit records outside CycloneDX's `dependencies[]` array (where edges are grouped into 272 unique source refs for schema compliance).
