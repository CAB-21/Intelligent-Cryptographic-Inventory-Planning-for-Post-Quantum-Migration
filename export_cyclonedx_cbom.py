"""
export_cyclonedx_cbom.py: Phase 6 - Schema-Valid CycloneDX v1.6 CBOM Serializer
Translates the Cross-Layer Cryptographic Dependency Graph (CCD-Graph),
scoped buffer capacity deficits, and empirical eBPF latencies into:
  1) cyclonedx_v1.6_cbom.json (schema-valid CycloneDX v1.6 manifest)
  2) ccd_graph_edge_annotations.json (edge provenance & buffer deficit companion)
"""

import os
import json
import uuid
from datetime import datetime, timezone

from build_data_driven_kg import load_evidence, construct_evidence_driven_graph
from crypto_taxonomy import classify_mechanism


def generate_cyclonedx_cbom():
    print("================================================================================")
    print("  PHASE 6: CYCLONEDX v1.6 CRYPTOGRAPHIC BILL OF MATERIALS (CBOM) EXPORTER        ")
    print("================================================================================")

    # 1. Load fused Knowledge Graph
    sast, dast = load_evidence("production_sast_cbom_evidence.json", "production_dast_cbom_evidence.json")
    G = construct_evidence_driven_graph(sast, dast)
    print(f"[*] Ingested CCD-Graph: {G.number_of_nodes()} Entities, {G.number_of_edges()} Edges")

    # Pre-compute MIGRATES_TO mappings (used only if taxonomy lacks an explicit entry)
    migrates_to_map = {}
    for u, v, d in G.edges(data=True):
        if d.get("relation") == "MIGRATES_TO":
            migrates_to_map[u] = v.replace("PQCTarget::", "")

    # 2. Load eBPF Latency Telemetry if available
    latency_profile = {}
    if os.path.exists("crypto_execution_latency_profile.json"):
        with open("crypto_execution_latency_profile.json", "r", encoding="utf-8") as f:
            latency_profile = json.load(f)
        print("[*] Integrated Authentic eBPF Dynamic Latency Telemetry")

    # 3. Base CycloneDX v1.6 Metadata Structure
    cbom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "Cross-Layer Cryptographic Dependency Graph (CCD-Graph)",
                        "version": "1.0.0",
                        "description": "Multi-modal SAST/DAST evidence fusion with GNN relational inference engine"
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": "Core Banking Switch & PKCS#11 Security Stack",
                "version": "2.4.0",
                "description": "Hybrid Java ISO-8583 switch interfacing with SoftHSM2 native cryptographic engine"
            },
            "properties": [
                {
                    "name": "ccd-graph:edge_annotations_file",
                    "value": "ccd_graph_edge_annotations.json"
                },
                {
                    "name": "ccd-graph:urgency_classifier",
                    "value": "crypto_taxonomy.py (explicit mechanism-aware lookup)"
                }
            ]
        },
        "components": [],
        "dependencies": []
    }

    # 4. Map Knowledge Graph Nodes to CycloneDX Components
    node_to_bom_ref = {}
    unmapped = []

    for node_id, data in G.nodes(data=True):
        nclass = data.get("node_class", "SourceNode")
        bom_ref = f"cbom-{uuid.uuid5(uuid.NAMESPACE_DNS, str(node_id))}"
        node_to_bom_ref[node_id] = bom_ref

        if nclass == "CryptoPrimitiveNode":
            algo_name = data.get("canonical_name") or data.get("name", str(node_id))
            info, mapped = classify_mechanism(algo_name)
            if not mapped:
                unmapped.append(algo_name)

            prim_type = info["cdx_primitive"]
            crypto_funcs = info["crypto_functions"]
            urgency = info["urgency"]
            target_replacement = (
                info["replacement"]
                if mapped
                else (migrates_to_map.get(node_id) or info["replacement"])
            )

            alg_props = {
                "primitive": prim_type,
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": crypto_funcs,
            }
            if data.get("key_size_bits") not in (None, "", "N/A"):
                alg_props["parameterSetIdentifier"] = str(data["key_size_bits"])

            crypto_props = {
                "assetType": "algorithm",
                "algorithmProperties": alg_props,
            }
            oid_val = data.get("oid")
            if oid_val and str(oid_val).lower() != "unknown":
                crypto_props["oid"] = str(oid_val)

            comp = {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": algo_name,
                "description": f"Cryptographic primitive detected via {data.get('provenance', 'SAST')}",
                "cryptoProperties": crypto_props,
                "properties": [
                    {"name": "pqc:crypto_family", "value": info["family"]},
                    {"name": "pqc:quantum_urgency_score", "value": "UNMAPPED" if urgency is None else str(urgency)},
                    {"name": "pqc:pqc_compliant", "value": str(info["pqc_compliant"]).lower()},
                    {"name": "pqc:epistemic_provenance", "value": data.get("provenance", "TIER_2_AST_STATIC")},
                    {"name": "pqc:replacement_target", "value": target_replacement},
                    {"name": "pqc:urgency_rationale", "value": info["rationale"]},
                ]
            }

            if prim_type == "signature" and "signing_pipeline_latency_us" in latency_profile:
                comp["properties"].append({
                    "name": "dast:signing_pipeline_latency_us",
                    "value": str(latency_profile["signing_pipeline_latency_us"])
                })

            cbom["components"].append(comp)

        elif nclass == "BufferNode":
            alloc_bytes = data.get("allocated_bytes", 0)
            comp = {
                "type": "data",
                "bom-ref": bom_ref,
                "name": data.get("name", str(node_id)),
                "description": f"Fixed stack/heap memory allocation buffer at {data.get('source_location', 'unknown')}",
                "properties": [
                    {"name": "memory:allocated_bytes", "value": str(alloc_bytes)},
                    {"name": "memory:scope", "value": data.get("scope", "local")}
                ]
            }
            cbom["components"].append(comp)

        elif nclass == "PQCTargetNode":
            target_name = data.get("name", str(node_id))
            info, mapped = classify_mechanism(str(node_id))
            if not mapped:
                info, mapped = classify_mechanism(target_name)
            if not mapped:
                unmapped.append(str(node_id))

            alg_props = {
                "primitive": info["cdx_primitive"],
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": info["crypto_functions"],
            }
            if data.get("nist_round"):
                alg_props["parameterSetIdentifier"] = str(data["nist_round"])

            comp = {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": target_name,
                "description": "NIST FIPS 203/204/205 Post-Quantum Replacement Standard",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": alg_props,
                },
                "properties": [
                    {"name": "pqc:crypto_family", "value": info["family"]},
                    {"name": "pqc:quantum_urgency_score", "value": "UNMAPPED" if info["urgency"] is None else str(info["urgency"])},
                    {"name": "pqc:pqc_compliant", "value": str(info["pqc_compliant"]).lower()},
                    {"name": "pqc:replacement_target", "value": info["replacement"]},
                    {"name": "pqc:standard_compliance", "value": data.get("compliance_standard", "NIST-PQC")},
                ]
            }
            cbom["components"].append(comp)

        else:
            comp = {
                "type": "application" if ".java" in str(node_id) else "library",
                "bom-ref": bom_ref,
                "name": os.path.basename(str(node_id)),
                "description": f"Source module: {node_id}",
                "properties": [
                    {"name": "source:path", "value": str(node_id)},
                    {"name": "source:language", "value": "Java" if ".java" in str(node_id) else "C/C++"}
                ]
            }
            cbom["components"].append(comp)

    # 5. Map Knowledge Graph Edges to Schema-Valid CycloneDX Dependencies
    #    (CycloneDX 1.6 forbids 'properties' inside dependencies[]; move edge metadata to companion JSON)
    dep_map = {}
    edge_annotations = []
    deficit_count = 0

    for u, v, d in G.edges(data=True):
        if u not in node_to_bom_ref or v not in node_to_bom_ref:
            continue
        rel = d.get("relation", "DEPENDS_ON")
        src_ref = node_to_bom_ref[u]
        dst_ref = node_to_bom_ref[v]
        dep_map.setdefault(src_ref, set()).add(dst_ref)

        annotation = {
            "source_id": str(u),
            "target_id": str(v),
            "source_bom_ref": src_ref,
            "target_bom_ref": dst_ref,
            "relation": rel,
            "provenance": d.get("provenance", "STATIC"),
        }
        if rel in ("BUFFER_CAPACITY_DEFICIT", "SCOPED_BUFFER_DEFICIT_HAZARD"):
            deficit_count += 1
            annotation["hazard_type"] = "BUFFER_CAPACITY_DEFICIT"
            annotation["margin_deficit_bytes"] = d.get("deficit_bytes", d.get("deficit", "N/A"))
        edge_annotations.append(annotation)

    cbom["dependencies"] = [
        {"ref": ref, "dependsOn": sorted(targets)}
        for ref, targets in sorted(dep_map.items())
    ]

    # 6. Export Serialized Documents
    out_file = "cyclonedx_v1.6_cbom.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(cbom, f, indent=2)

    edge_file = "ccd_graph_edge_annotations.json"
    with open(edge_file, "w", encoding="utf-8") as f:
        json.dump({
            "total_edges": len(edge_annotations),
            "unique_source_refs": len(cbom["dependencies"]),
            "flagged_memory_deficits": deficit_count,
            "edges": edge_annotations,
        }, f, indent=2)

    print(f"\n[+] Serialization Complete:")
    print(f"    ├── Output Specification: CycloneDX v1.6 JSON Schema")
    print(f"    ├── Serialized Components: {len(cbom['components'])} assets")
    print(f"    ├── Dependency Groups (deduped by ref): {len(cbom['dependencies'])} refs")
    print(f"    ├── Raw Edge Annotations (companion): {len(edge_annotations)} edges -> '{edge_file}'")
    print(f"    ├── Flagged Memory Deficits: {deficit_count} capacity hazards")
    print(f"    ├── Unmapped Mechanisms: {len(unmapped)}")
    if unmapped:
        print(f"    │   └── REVIEW NEEDED: {sorted(set(unmapped))}")
    print(f"    └── Output Target: '{out_file}'")


if __name__ == "__main__":
    generate_cyclonedx_cbom()
