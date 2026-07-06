import requests

OSV_API_URL = "https://api.osv.dev/v1/query"

def check_package_vulnerabilities(name: str, version: str, ecosystem: str) -> list[dict]:
    """
    Ecosystem must be 'PyPI' for Python or 'npm' for Node.js
    """
    payload = {
        "version": version,
        "package": {
            "name": name,
            "ecosystem": ecosystem
        }
    }
    
    try:
        response = requests.post(OSV_API_URL, json=payload, timeout=10)
        if response.status_code == 200 and response.json():
            osv_data = response.json()
            vulns = []
            # Extract standard vulnerabilities list from response payload
            for item in osv_data.get("vulns", []):
                vulns.append({
                    "cve_id": item.get("id", "UNKNOWN-CVE"),
                    "summary": item.get("summary", "No summary provided."),
                    "details": item.get("details", "")
                })
            return vulns
    except requests.RequestException:
        pass
    return []


def calculate_levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return calculate_levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (1 if c1 != c2 else 0)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


# High target packages heavily targeted by typosquatters
POPULAR_PACKAGES = ["react", "lodash", "express", "requests", "numpy", "django", "tensorflow", "react-dom"]


def detect_typosquatting(package_name: str) -> dict | None:
    if package_name in POPULAR_PACKAGES:
        return None  # Legitimate match
        
    for popular in POPULAR_PACKAGES:
        distance = calculate_levenshtein_distance(package_name, popular)
        # If distance is small, it indicates high probability of a structural typo
        if distance == 1 or distance == 2:
            return {
                "flagged": True,
                "suspected_target": popular,
                "distance": distance
            }
    return None
