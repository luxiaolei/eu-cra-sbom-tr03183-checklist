# EU CRA SBOM & BSI TR-03183-2 Production Checklist

A field-tested pre-flight checklist for DevSecOps engineers, embedded firmware teams, and compliance leads producing and auditing CycloneDX `1.6` and SPDX `2.3` Software Bills of Materials (SBOMs) under the EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847), German BSI TR-03183-2, and NTIA Minimum Elements.

Never upload proprietary `package-lock.json`, `Cargo.lock`, `poetry.lock`, internal package registry URLs, or private CycloneDX/SPDX manifests to third-party SaaS scanners just to verify CRA readiness or detect GPL contagion. You can audit lockfiles and SBOM JSON files, score BSI TR-03183-2 and NTIA completeness, and flag `AGPL`/`GPL` copyleft risks locally in browser RAM at **[audit.intellifin.org/sbom](https://audit.intellifin.org/sbom/?utm_source=github&utm_medium=checklist)** (zero bytes uploaded, verifiable in browser DevTools).

---

## 1. EU CRA & BSI TR-03183-2 Timeline & Format Gate

BSI TR-03183-2 defines concrete machine-readable SBOM requirements that map directly to EU CRA Annex I technical documentation obligations.

- [ ] **Format compliance:** Export in **CycloneDX `>= 1.5` (`1.6` recommended)** JSON or **SPDX `>= 2.3` (`2.3` or `3.0`)** JSON. Legacy CSV spreadsheets or PDFs without a machine-readable twin do not pass automated importer checks.
- [ ] **Top-level metadata (`metadata` in CycloneDX / `creationInfo` in SPDX):**
  - Timestamp in UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
  - Tool/generator name and version (`metadata.tools.components` or `creationInfo.creators`).
  - Document creator / manufacturer contact (`email` or `url` for vulnerability disclosure).
  - Primary product component (`metadata.component`) with exact release `name`, `version`, and `type` (`application`, `firmware`, `library`, or `device`).
- [ ] **Top-level completeness declaration:** Under CycloneDX, declare `compositions` (`complete`, `incomplete`, `incomplete_first_party_only`, etc.) rather than leaving transitive coverage ambiguous.

---

## 2. BSI TR-03183-2 & NTIA Required Component Fields

Missing a single hash, supplier string, or PURL on even one transitive dependency drops a manifest below BSI TR-03183-2 passing criteria.

| Field | CycloneDX 1.6 Path | SPDX 2.3 Path | Required? |
|---|---|---|---|
| Creator / Supplier | `components[].supplier` or `publisher` | `packages[].supplier` | Yes |
| Component Name | `components[].name` | `packages[].name` | Yes |
| Component Version | `components[].version` | `packages[].versionInfo` | Yes |
| Unique Identifier | `components[].purl` (and `cpe` if hardware/OS) | `packages[].externalRefs` (`PACKAGE-MANAGER` `purl`) | Yes |
| Dependency Graph | `dependencies[].ref` + `dependsOn[]` | `relationships[]` (`DEPENDS_ON` / `CONTAINS`) | Yes |
| Source / Download URI | `components[].externalReferences[type=distribution]` | `packages[].downloadLocation` | BSI TR-03183-2 |
| Cryptographic Hash | `components[].hashes[]` (`SHA-256` or `SHA-512`) | `packages[].checksums[]` (`SHA256` / `SHA512`) | BSI TR-03183-2 |
| Declared License | `components[].licenses[].license.id` / `expression` | `packages[].licenseDeclared` & `licenseConcluded` | BSI TR-03183-2 |

**Common Field Traps:**
- [ ] **Missing `SHA-256` / `SHA-512` hashes:** NTIA allows hashes as optional when unavailable, whereas BSI TR-03183-2 expects cryptographic hashes (`SHA-256` minimum, never `MD5` or `SHA-1` alone) on binary/source artifacts and components.
- [ ] **Unversioned or `latest` dependencies:** Reject any component with empty `version`, `latest`, `*`, or git branch refs (`main`) instead of an immutable tag or commit SHA.
- [ ] **Disconnected `dependencies` graph:** Every `bom-ref` in `components[]` should be reachable from `metadata.component.bom-ref` inside `dependencies[]` so security teams know whether a vulnerable package is direct or transitive.
- [ ] **Malformed `purl` strings:** Follow `pkg:<type>/<namespace>/<name>@<version>` (for example, `pkg:npm/%40scope/pkg@1.2.3` with `@` URL-encoded as `%40` in scoped npm namespaces).

---

## 3. Copyleft & Commercial License Contagion Audit

Customer procurement and M&A due diligence reject releases containing unreviewed strong-copyleft or network-copyleft packages in proprietary commercial builds.

- [ ] **Strong / Network Copyleft (`CRITICAL`):** Flag `AGPL-3.0-only`, `AGPL-3.0-or-later`, `GPL-2.0-only`, `GPL-3.0-only`, `GPL-3.0-or-later`, and non-OSI `SSPL-1.0` unless isolated in a separate process or licensed commercially.
- [ ] **Weak Copyleft (`REVIEW`):** Flag `LGPL-2.1`, `LGPL-3.0`, `MPL-2.0`, and `EPL-2.0` for dynamic-linking / file-level notice verification.
- [ ] **Missing or `NOASSERTION` licenses:** Audit every package showing `NOASSERTION`, `NONE`, or empty `licenses[]`. Many npm/PyPI packages omit SPDX IDs in lockfiles and require upstream `LICENSE` inspection.
- [ ] **Dual-license expressions:** Parse SPDX `OR` / `AND` expressions properly (for example, `(MIT OR GPL-2.0-only)` can be elected as `MIT`, whereas `(MIT AND GPL-3.0-only)` enforces `GPL-3.0-only`).
- [ ] **Generate `THIRD-PARTY-NOTICES.txt`:** Bundle full copyright headers and license texts for every shipped permissive and weak-copyleft dependency alongside the release binary or firmware image.

---

## 4. Vulnerability Disclosure, Retention & VEX Readiness

Under the EU CRA, generating the SBOM once at launch is insufficient; manufacturers must maintain it across the entire support period.

- [ ] **Archive SBOM per shipped version:** Retain the exact CycloneDX/SPDX file for each released tag (`v1.x.y`) for at least `10` years or the declared product support period, whichever is longer.
- [ ] **Strip internal secrets before shipping:** Confirm `externalReferences` and `purl` qualifiers do not leak private Artifactory/Verdaccio tokens, internal `.corp` hostnames, or local developer home paths (`/Users/...` or `/home/...`).
- [ ] **Pair with CSAF / OpenVEX:** Maintain a machine-readable VEX (`not_affected`, `fixed`, `under_investigation`) document referencing component `purl` / `bom-ref` IDs so false-positive CVE noise does not stall enterprise buyer reviews.

---

## 5. Quick Local Verification Commands

Check CycloneDX `1.6` component count, missing `purl`, missing `SHA-256`/`SHA-512` hashes, and copyleft licenses locally:

```bash
python3 -c '
import json, sys
bom = json.load(open(sys.argv[1]))
comps = bom.get("components", [])
no_purl = [c["name"] for c in comps if not c.get("purl")]
no_sha = [c["name"] for c in comps if not any(h.get("alg") in ("SHA-256", "SHA-512") for h in c.get("hashes", []))]
copyleft = []
for c in comps:
    for l in c.get("licenses", []):
        lid = l.get("license", {}).get("id") or l.get("expression") or ""
        if any(tag in lid.upper() for tag in ("AGPL", "GPL", "SSPL")):
            copyleft.append((c["name"], c.get("version", ""), lid))
print("Format:", bom.get("bomFormat"), bom.get("specVersion"), "Components:", len(comps))
print("Missing PURL:", len(no_purl), no_purl[:5])
print("Missing SHA-256/512:", len(no_sha), no_sha[:5])
print("Copyleft hits:", copyleft)
' samples/minimal_cyclonedx_1_6_tr03183.cdx.json
```

Verify the dependency graph has no orphan `bom-ref` entries:

```bash
python3 -c '
import json, sys
bom = json.load(open(sys.argv[1]))
refs = {c["bom-ref"] for c in bom.get("components", []) if "bom-ref" in c}
in_graph = {d["ref"] for d in bom.get("dependencies", [])}
for d in bom.get("dependencies", []):
    in_graph.update(d.get("dependsOn", []))
print("Unreferenced components:", sorted(refs - in_graph))
' samples/minimal_cyclonedx_1_6_tr03183.cdx.json
```

---

## Live Browser Workbench (Zero Upload)

Audit `package-lock.json`, `Cargo.lock`, `poetry.lock`, `go.mod`, CycloneDX `1.4-1.6`, and SPDX `2.3` files locally in your browser, score BSI TR-03183-2 and NTIA completeness, detect `AGPL`/`GPL` copyleft risks, and export `THIRD-PARTY-NOTICES` + CRA compliance summaries at **[https://audit.intellifin.org/sbom/](https://audit.intellifin.org/sbom/?utm_source=github&utm_medium=checklist)**.
