import re
import json

# Regular expression to isolate package name and exact version flags
REQUIREMENT_REGEX = re.compile(r"^([a-zA-Z0-9_\-\[\]]+)\s*==\s*([a-zA-Z0-9_\-\.]+)")

def parse_requirements_txt(file_content: str) -> list[dict]:
    dependencies = []
    lines = file_content.splitlines()
    
    for line in lines:
        line = line.strip()
        # Skip empty lines or configuration comments
        if not line or line.startswith("#") or line.startswith("-r"):
            continue
            
        match = REQUIREMENT_REGEX.match(line)
        if match:
            package_name = match.group(1).lower()
            version = match.group(2)
            dependencies.append({
                "name": package_name,
                "version": version,
                "is_transitive": False
            })
    return dependencies


def parse_package_json(file_content: str) -> list[dict]:
    dependencies = []
    try:
        data = json.loads(file_content)
        # Scan both direct and development dependencies
        for section in ["dependencies", "devDependencies"]:
            if section in data:
                for name, version_range in data[section].items():
                    # Clean up common semver range prefixes like ^ or ~
                    clean_version = version_range.lstrip("^~>=")
                    dependencies.append({
                        "name": name.lower(),
                        "version": clean_version,
                        "is_transitive": False
                    })
    except json.JSONDecodeError:
        pass
    return dependencies