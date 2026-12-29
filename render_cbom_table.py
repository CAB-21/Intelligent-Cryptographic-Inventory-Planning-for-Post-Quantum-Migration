"""
render_cbom_table.py: Translates schema-valid CycloneDX v1.6 CBOM JSON
and companion edge annotations into human-readable tables and CSV exports.
"""

import csv
import json
import os


def main():
    cbom_file = "cyclonedx_v1.6_cbom.json"
    edge_file = "ccd_graph_edge_annotations.json"

    if not os.path.exists(cbom_file):
        print(f"[!] File '{cbom_file}' not found. Run export_cyclonedx_cbom.py first.")
        return

    if not os.path.exists(edge_file):
        print(f"[!] File '{edge_file}' not found. Run export_cyclonedx_cbom.py first.")
        return

    with open(cbom_file, "r", encoding="utf-8") as f:
        cbom = json.load(f)

    with open(edge_file, "r", encoding="utf-8") as f:
        edge_data = json.load(f)

    components = cbom.get("components", [])
    edges = edge_data.get("edges", [])

    # Map bom-ref to component name
    ref_to_name = {c.get("bom-ref"): c.get("name", "Unknown") for c in components}

    # 1. Process Cryptographic Assets
    crypto_rows = []
    for c in components:
        if c.get("type") == "cryptographic-asset":
            props = {p.get("name"): p.get("value") for p in c.get("properties", [])}
            crypto_props = c.get("cryptoProperties", {}).get("algorithmProperties", {})
            provenance = props.get("pqc:epistemic_provenance") or props.get(
                "pqc:standard_compliance", "N/A"
            )

            crypto_rows.append({
                "Asset Name": str(c.get("name", "N/A")),
                "Type": str(crypto_props.get("primitive", "N/A")),
                "Environment": str(crypto_props.get("executionEnvironment", "N/A")),
                "Urgency": str(props.get("pqc:quantum_urgency_score", "UNMAPPED")),
                "PQC Replacement": str(props.get("pqc:replacement_target", "N/A")),
                "Provenance": str(provenance),
            })

    # 2. Process Buffer Deficit Hazards from companion edge annotations
    deficit_rows = []
    for edge in edges:
        if edge.get("hazard_type") == "BUFFER_CAPACITY_DEFICIT":
            src = ref_to_name.get(
                edge.get("source_bom_ref"), edge.get("source_id", "Unknown")
            )
            target_str = ref_to_name.get(
                edge.get("target_bom_ref"), edge.get("target_id", "N/A")
            )
            deficit_val = edge.get("margin_deficit_bytes", "0")

            try:
                numeric_def = int(deficit_val)
                hazard_level = "CRITICAL" if numeric_def < -100 else "HIGH"
            except (ValueError, TypeError):
                hazard_level = "HIGH"

            deficit_rows.append({
                "Buffer Allocation Site": src,
                "Target Primitive": target_str,
                "Margin Deficit": f"{deficit_val} B",
                "Risk": hazard_level,
            })

    # =========================================================================
    # DISPLAY TABLE 1: INVENTORIED CRYPTOGRAPHIC ASSETS
    # =========================================================================
    print("\n" + "=" * 124)
    print(f"  TABLE 1: AUDITED CRYPTOGRAPHIC ASSETS (CYCLONEDX v1.6 INVENTORY) - TOTAL: {len(crypto_rows)}")
    print("=" * 124)
    print(f"{'Asset Name':<28} | {'Type':<12} | {'Environment':<20} | {'Urgency':<8} | {'PQC Replacement':<26} | {'Provenance':<16}")
    print("-" * 124)
    for r in crypto_rows[:15]:
        print(
            f"{r['Asset Name'][:28]:<28} | {r['Type'][:12]:<12} | {r['Environment'][:20]:<20} | "
            f"{r['Urgency']:<8} | {r['PQC Replacement'][:26]:<26} | {r['Provenance'][:16]:<16}"
        )
    if len(crypto_rows) > 15:
        print(f"... and {len(crypto_rows) - 15} more cryptographic assets.")
    print("=" * 124)

    # =========================================================================
    # DISPLAY TABLE 2: BUFFER CAPACITY DEFICIT HAZARDS
    # =========================================================================
    print("\n" + "=" * 124)
    print(f"  TABLE 2: PHYSICAL MEMORY CAPACITY DEFICITS (PQC OVERFLOW HAZARDS) - TOTAL: {len(deficit_rows)}")
    print("=" * 124)
    print(f"{'Buffer Allocation Site':<48} | {'Target Primitive':<24} | {'Margin Deficit':<16} | {'Risk':<10}")
    print("-" * 124)
    for r in deficit_rows[:15]:
        print(
            f"{r['Buffer Allocation Site'][:48]:<48} | {r['Target Primitive'][:24]:<24} | "
            f"{r['Margin Deficit'][:16]:<16} | {r['Risk'][:10]:<10}"
        )
    if len(deficit_rows) > 15:
        print(f"... and {len(deficit_rows) - 15} more buffer deficit hazards.")
    print("=" * 124)

    # Export to CSV
    csv_crypto = "cbom_crypto_assets_table.csv"
    crypto_fields = ["Asset Name", "Type", "Environment", "Urgency", "PQC Replacement", "Provenance"]
    with open(csv_crypto, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=crypto_fields)
        writer.writeheader()
        writer.writerows(crypto_rows)

    csv_deficits = "cbom_memory_deficits_table.csv"
    deficit_fields = ["Buffer Allocation Site", "Target Primitive", "Margin Deficit", "Risk"]
    with open(csv_deficits, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=deficit_fields)
        writer.writeheader()
        writer.writerows(deficit_rows)

    print("\n[+] Tabular CSV exports generated successfully:")
    print(f"    ├── {csv_crypto} ({len(crypto_rows)} rows)")
    print(f"    └── {csv_deficits} ({len(deficit_rows)} rows)")


if __name__ == "__main__":
    main()
