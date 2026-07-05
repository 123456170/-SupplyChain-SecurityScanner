import json
import re
from dataclasses import dataclass, asdict
from typing import Dict, List, Tuple, Optional

import streamlit as st
from packaging.version import Version, InvalidVersion
from packaging.specifiers import SpecifierSet


# -----------------------------
# Data models
# -----------------------------
@dataclass
class Dependency:
    name: str
    raw_constraint: str
    ecosystem: str
    is_direct: bool = True
    is_transitive: bool = False
    resolved_version: Optional[str] = None


@dataclass
class Vulnerability:
    cve_id: str
    affected_package: str
    affected_versions: str  # Specifier syntax: e.g. ">=1.0,<2.0"
    severity: str
    cvss_score: float
    fixed_version: str


# -----------------------------
# Helpers: version conversions
# -----------------------------
def normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def npm_constraint_to_pep440(npm_spec: str) -> str:
    """
    Best-effort conversion for common npm range syntax to PEP440-like specifiers.
    """
    s = npm_spec.strip()
    if not s or s == "*" or s.lower() == "latest":
        return ""

    # OR ranges unsupported in this simple parser
    if "||" in s:
        return s  # left as-is, handled conservatively later

    # Exact like "1.2.3"
    if re.fullmatch(r"\d+\.\d+\.\d+", s):
        return f"=={s}"

    # ^1.2.3 -> >=1.2.3,<2.0.0
    m = re.fullmatch(r"\^(\d+)\.(\d+)\.(\d+)", s)
    if m:
        major, minor, patch = map(int, m.groups())
        return f">={major}.{minor}.{patch},<{major + 1}.0.0"

    # ~1.2.3 -> >=1.2.3,<1.3.0
    m = re.fullmatch(r"~(\d+)\.(\d+)\.(\d+)", s)
    if m:
        major, minor, patch = map(int, m.groups())
        return f">={major}.{minor}.{patch},<{major}.{minor + 1}.0"

    # >= <= etc can pass through
    if any(op in s for op in [">", "<", "=", "!"]):
        return s.replace(" ", "")

    return s


def ruby_constraint_to_pep440(c: str) -> str:
    """
    requirements.txt style often already pep440-ish.
    """
    return c.strip()


def parse_specifier(spec: str) -> Optional[SpecifierSet]:
    if not spec:
        return None
    try:
        return SpecifierSet(spec)
    except Exception:
        return None


def extract_min_candidate_from_spec(spec: str) -> Optional[Version]:
    """
    Try to infer a 'lowest possible installed version' from a spec.
    """
    if not spec:
        return None

    # exact
    m = re.search(r"==\s*([0-9]+(?:\.[0-9]+){0,3})", spec)
    if m:
        try:
            return Version(m.group(1))
        except InvalidVersion:
            return None

    # >=
    m = re.search(r">=\s*([0-9]+(?:\.[0-9]+){0,3})", spec)
    if m:
        try:
            return Version(m.group(1))
        except InvalidVersion:
            return None

    # ^
    m = re.fullmatch(r"\^(\d+\.\d+\.\d+)", spec.strip())
    if m:
        try:
            return Version(m.group(1))
        except InvalidVersion:
            return None

    # ~
    m = re.fullmatch(r"~(\d+\.\d+\.\d+)", spec.strip())
    if m:
        try:
            return Version(m.group(1))
        except InvalidVersion:
            return None

    # plain x.y.z
    m = re.fullmatch(r"(\d+\.\d+\.\d+)", spec.strip())
    if m:
        try:
            return Version(m.group(1))
        except InvalidVersion:
            return None

    return None


def major(version_str: str) -> Optional[int]:
    try:
        return Version(version_str).major
    except Exception:
        return None


# -----------------------------
# Typosquatting (edit distance)
# -----------------------------
POPULAR_PACKAGES = [
    # npm
    "react", "lodash", "express", "axios", "chalk", "webpack", "typescript",
    # pypi
    "requests", "numpy", "pandas", "flask", "django", "urllib3", "pillow",
    # maven
    "spring-core", "spring-boot", "jackson-databind", "log4j-core", "guava",
]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) == 0:
        return len(b)
    if len(b) == 0:
        return len(a)

    dp = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        dp[i][0] = i
    for j in range(len(b) + 1):
        dp[0][j] = j

    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost  # substitution
            )
    return dp[-1][-1]


def detect_typosquatting(dependencies: List[Dependency]) -> List[Dict]:
    suspects = []
    for dep in dependencies:
        dep_norm = normalize_pkg_name(dep.name)
        best = None
        best_dist = 999
        for popular in POPULAR_PACKAGES:
            p_norm = normalize_pkg_name(popular)
            d = levenshtein(dep_norm, p_norm)
            if d < best_dist:
                best_dist = d
                best = popular

        if 0 < best_dist <= 2:
            suspects.append({
                "dependency": dep.name,
                "closest_popular_package": best,
                "edit_distance": best_dist,
                "reason": "Name is very similar to a popular package (possible typosquatting)."
            })
    return suspects


# -----------------------------
# Parsing dependency files
# -----------------------------
def parse_requirements_txt(content: str) -> List[Dependency]:
    deps = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-r "):
            continue

        # name==1.2.3 or name>=1.0,<2.0
        m = re.match(r"^([A-Za-z0-9._\-]+)\s*(.*)$", line)
        if m:
            name = m.group(1)
            constraint = m.group(2).strip() or ""
            deps.append(Dependency(
                name=name,
                raw_constraint=ruby_constraint_to_pep440(constraint),
                ecosystem="pypi",
                is_direct=True,
                is_transitive=False
            ))
    return deps


def parse_package_json(content: str) -> List[Dependency]:
    deps = []
    data = json.loads(content)
    sections = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]
    for sec in sections:
        sec_data = data.get(sec, {})
        if isinstance(sec_data, dict):
            for name, ver in sec_data.items():
                deps.append(Dependency(
                    name=name,
                    raw_constraint=npm_constraint_to_pep440(str(ver)),
                    ecosystem="npm",
                    is_direct=True,
                    is_transitive=False
                ))
    return deps


def parse_pom_xml(content: str) -> List[Dependency]:
    # lightweight regex parser (demo-safe), not full XML namespace handling
    deps = []
    dep_blocks = re.findall(r"<dependency>(.*?)</dependency>", content, flags=re.DOTALL)
    for block in dep_blocks:
        gid = re.search(r"<groupId>(.*?)</groupId>", block)
        aid = re.search(r"<artifactId>(.*?)</artifactId>", block)
        ver = re.search(r"<version>(.*?)</version>", block)

        if gid and aid:
            name = f"{gid.group(1).strip()}:{aid.group(1).strip()}"
            version = ver.group(1).strip() if ver else ""
            constraint = f"=={version}" if version else ""
            deps.append(Dependency(
                name=name,
                raw_constraint=constraint,
                ecosystem="maven",
                is_direct=True,
                is_transitive=False
            ))
    return deps


def parse_dependencies(ecosystem: str, dependency_file_content: str) -> List[Dependency]:
    ecosystem = ecosystem.lower().strip()
    if ecosystem == "pypi":
        return parse_requirements_txt(dependency_file_content)
    if ecosystem == "npm":
        return parse_package_json(dependency_file_content)
    if ecosystem == "maven":
        return parse_pom_xml(dependency_file_content)
    return []


# -----------------------------
# Vulnerability matching
# -----------------------------
SAMPLE_VULNS = [
    {
        "cve_id": "CVE-2024-10001",
        "affected_package": "requests",
        "affected_versions": ">=2.0.0,<2.31.0",
        "severity": "HIGH",
        "cvss_score": 8.1,
        "fixed_version": "2.31.0"
    },
    {
        "cve_id": "CVE-2023-99999",
        "affected_package": "lodash",
        "affected_versions": ">=4.0.0,<4.17.21",
        "severity": "CRITICAL",
        "cvss_score": 9.8,
        "fixed_version": "4.17.21"
    },
    {
        "cve_id": "CVE-2021-44228",
        "affected_package": "org.apache.logging.log4j:log4j-core",
        "affected_versions": ">=2.0.0,<2.17.1",
        "severity": "CRITICAL",
        "cvss_score": 10.0,
        "fixed_version": "2.17.1"
    },
]


def normalize_vuln_list(vulns_raw: List[Dict]) -> List[Vulnerability]:
    vulns = []
    for v in vulns_raw:
        try:
            vulns.append(Vulnerability(
                cve_id=v["cve_id"],
                affected_package=v["affected_package"],
                affected_versions=v["affected_versions"],
                severity=v["severity"].upper(),
                cvss_score=float(v["cvss_score"]),
                fixed_version=v.get("fixed_version", "")
            ))
        except Exception:
            continue
    return vulns


def dependency_matches_vuln(dep: Dependency, vuln: Vulnerability) -> bool:
    return normalize_pkg_name(dep.name) == normalize_pkg_name(vuln.affected_package)


def version_in_vuln_range(dep: Dependency, vuln: Vulnerability) -> Tuple[bool, str]:
    """
    Returns (is_included, explanation).
    For constraints, this is a conservative best-effort check.
    """
    dep_spec_raw = dep.raw_constraint or ""
    dep_spec = parse_specifier(dep_spec_raw)
    vuln_spec = parse_specifier(vuln.affected_versions)

    if vuln_spec is None:
        return False, "Could not parse vulnerability version range."

    min_candidate = extract_min_candidate_from_spec(dep_spec_raw)
    if min_candidate:
        included = min_candidate in vuln_spec
        return included, f"Checked candidate version {min_candidate} against {vuln.affected_versions}."

    # If exact parsing failed, fallback
    if dep_spec is None:
        return True, "Unable to resolve installed version precisely; conservatively marked as potentially affected."

    return True, "Constraint overlaps not fully resolvable from file alone; marked potentially affected."


def breaking_change_risk(dep: Dependency, fixed_version: str) -> str:
    if not fixed_version:
        return "unknown"
    dep_min = extract_min_candidate_from_spec(dep.raw_constraint or "")
    if dep_min is None:
        return "unknown"

    old_major = dep_min.major
    new_major = major(fixed_version)
    if new_major is None:
        return "unknown"
    if new_major > old_major:
        return "yes"
    return "no"


def estimate_fix_effort(severity: str, break_risk: str) -> str:
    sev = severity.upper()
    if break_risk == "yes":
        return "significant"
    if sev in ("CRITICAL", "HIGH"):
        return "moderate"
    return "trivial"


def risk_priority(severity: str, is_direct: bool) -> str:
    sev = severity.upper()
    if sev == "CRITICAL" and is_direct:
        return "URGENT"
    if sev == "CRITICAL" and not is_direct:
        return "HIGH"
    if sev == "MEDIUM" and is_direct:
        return "MEDIUM"
    if sev in ("HIGH",) and is_direct:
        return "HIGH"
    return "LOW"


def score_overall(vuln_rows: List[Dict], typo_count: int) -> int:
    score = 0
    for r in vuln_rows:
        sev = r["severity"].upper()
        direct_mult = 1.2 if r["is_direct"] else 1.0
        if sev == "CRITICAL":
            score += int(30 * direct_mult)
        elif sev == "HIGH":
            score += int(20 * direct_mult)
        elif sev == "MEDIUM":
            score += int(12 * direct_mult)
        else:
            score += int(6 * direct_mult)
    score += typo_count * 8
    return min(100, score)


def analyze(dependencies: List[Dependency], vulns: List[Vulnerability]) -> Dict:
    vulnerable_packages = []

    for dep in dependencies:
        for vuln in vulns:
            if dependency_matches_vuln(dep, vuln):
                included, inclusion_note = version_in_vuln_range(dep, vuln)
                br = breaking_change_risk(dep, vuln.fixed_version)
                effort = estimate_fix_effort(vuln.severity, br)
                priority = risk_priority(vuln.severity, dep.is_direct)

                vulnerable_packages.append({
                    "package": dep.name,
                    "constraint": dep.raw_constraint,
                    "ecosystem": dep.ecosystem,
                    "cve_id": vuln.cve_id,
                    "severity": vuln.severity,
                    "cvss_score": vuln.cvss_score,
                    "vulnerable_range": vuln.affected_versions,
                    "installed_in_range": included,
                    "inclusion_note": inclusion_note,
                    "dependency_type": "direct" if dep.is_direct else "transitive",
                    "is_direct": dep.is_direct,
                    "safe_upgrade_version": vuln.fixed_version or "unknown",
                    "breaking_change_risk": br,
                    "estimated_fix_effort": effort,
                    "priority": priority
                })

    suspects = detect_typosquatting(dependencies)

    total = len(dependencies)
    direct_count = len([d for d in dependencies if d.is_direct])
    transitive_count = len([d for d in dependencies if d.is_transitive])

    sbom_summary = {
        "total_dependencies": total,
        "direct_dependencies": direct_count,
        "transitive_dependencies": transitive_count,
        "ecosystems_present": sorted(list(set(d.ecosystem for d in dependencies))),
    }

    # Prioritized remediation plan
    order = {"URGENT": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    plan_items = sorted(vulnerable_packages, key=lambda x: (order.get(x["priority"], 9), -x["cvss_score"]))

    remediation_plan = []
    for v in plan_items:
        remediation_plan.append({
            "priority": v["priority"],
            "action": f"Upgrade {v['package']} to >= {v['safe_upgrade_version']} to remediate {v['cve_id']}.",
            "breaking_change_risk": v["breaking_change_risk"],
            "estimated_fix_effort": v["estimated_fix_effort"],
            "rationale": f"{v['severity']} ({v['cvss_score']}) in {v['dependency_type']} dependency."
        })

    overall_risk = score_overall(vulnerable_packages, len(suspects))

    return {
        "sbom_summary": sbom_summary,
        "vulnerable_packages": vulnerable_packages,
        "typosquatting_suspects": suspects,
        "prioritized_remediation_plan": remediation_plan,
        "overall_supply_chain_risk_score": overall_risk
    }


# -----------------------------
# Streamlit UI
# -----------------------------
st.set_page_config(page_title="SupplyChain SecurityScanner", page_icon="🛡️", layout="wide")
st.title("🛡️ SupplyChain SecurityScanner")
st.caption("Analyze dependencies, CVEs, typosquatting risk, and remediation priority (no API key required).")

with st.sidebar:
    st.header("Input Settings")
    ecosystem = st.selectbox("Package ecosystem", ["pypi", "npm", "maven"], index=0)

    st.markdown("### Dependency File Input")
    dep_help = {
        "pypi": "Paste requirements.txt content",
        "npm": "Paste package.json content",
        "maven": "Paste pom.xml content",
    }
    dependency_file = st.text_area(dep_help[ecosystem], height=250)

    st.markdown("### Vulnerability Source")
    use_sample = st.checkbox("Use built-in sample CVE list", value=True)
    custom_vuln_text = st.text_area(
        "Optional: Paste known_vulnerabilities JSON array",
        height=180,
        placeholder='[{"cve_id":"CVE-2024-0001","affected_package":"requests","affected_versions":">=2.0,<2.31.0","severity":"HIGH","cvss_score":8.1,"fixed_version":"2.31.0"}]'
    )

run = st.button("Run Supply Chain Scan", type="primary")

if run:
    if not dependency_file.strip():
        st.error("Please provide dependency file content.")
        st.stop()

    try:
        deps = parse_dependencies(ecosystem, dependency_file)
    except Exception as e:
        st.error(f"Failed to parse dependency file: {e}")
        st.stop()

    if not deps:
        st.warning("No dependencies parsed from the provided file.")
        st.stop()

    vuln_raw = []
    if use_sample:
        vuln_raw.extend(SAMPLE_VULNS)

    if custom_vuln_text.strip():
        try:
            parsed = json.loads(custom_vuln_text)
            if isinstance(parsed, list):
                vuln_raw.extend(parsed)
            else:
                st.warning("Custom vulnerability JSON must be a list.")
        except Exception as e:
            st.error(f"Failed to parse custom vulnerabilities JSON: {e}")
            st.stop()

    vuln_list = normalize_vuln_list(vuln_raw)
    results = analyze(deps, vuln_list)

    st.subheader("SBOM Summary")
    st.json(results["sbom_summary"])

    st.subheader("Vulnerable Packages")
    if results["vulnerable_packages"]:
        st.dataframe(results["vulnerable_packages"], use_container_width=True)
    else:
        st.success("No vulnerable package matches found in the provided CVE list.")

    st.subheader("Typosquatting Suspects")
    if results["typosquatting_suspects"]:
        st.dataframe(results["typosquatting_suspects"], use_container_width=True)
    else:
        st.info("No typosquatting suspects detected (edit distance ≤ 2 to known popular package names).")

    st.subheader("Prioritized Remediation Plan")
    if results["prioritized_remediation_plan"]:
        st.dataframe(results["prioritized_remediation_plan"], use_container_width=True)
    else:
        st.info("No remediation actions required from current findings.")

    st.subheader("Overall Supply Chain Risk Score")
    score = results["overall_supply_chain_risk_score"]
    st.metric(label="Risk Score (0–100)", value=score)
    if score >= 75:
        st.error("Overall risk: High")
    elif score >= 40:
        st.warning("Overall risk: Moderate")
    else:
        st.success("Overall risk: Low")

    # Export JSON report
    st.download_button(
        "Download JSON Report",
        data=json.dumps(results, indent=2),
        file_name="supply_chain_scan_report.json",
        mime="application/json"
    )

st.markdown("---")
st.markdown(
    "Tip: For best accuracy, provide pinned versions (e.g., `==x.y.z`) and complete known vulnerability data with fixed versions."
)