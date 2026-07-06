from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from app.parser import parse_requirements_txt, parse_package_json
from app.scanner import check_package_vulnerabilities, detect_typosquatting

app = FastAPI(title="Software Supply Chain Gatekeeper")

# Enable Cross-Origin Resource Sharing (CORS) for frontend connection
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/api/scan")
async def scan_config_file(file: UploadFile = File(...)):
    filename = file.filename
    content = (await file.read()).decode("utf-8")
    
    # UPDATE: Check extensions instead of exact names
    if filename.endswith(".json"):
        dependencies = parse_package_json(content)
        ecosystem = "npm"
    elif filename.endswith(".txt"):
        dependencies = parse_requirements_txt(content)
        ecosystem = "PyPI"
    else:
        raise HTTPException(status_code=400, detail="Unsupported config format file.")
        
    compiled_results = []
    total_deductions = 0
    
    # 2. Process each package dynamically
    for dep in dependencies:
        name = dep["name"]
        version = dep["version"]
        
        # Analyze threats
        vulnerabilities = check_package_vulnerabilities(name, version, ecosystem)
        typo_threat = detect_typosquatting(name)
        
        # Calculate risk scores
        score_penalty = (len(vulnerabilities) * 10) + (15 if typo_threat else 0)
        total_deductions += score_penalty
        
        compiled_results.append({
            "package": name,
            "version": version,
            "typosquatting_warning": typo_threat,
            "vulnerabilities": vulnerabilities,
            "risk_score_deduction": score_penalty
        })
        
    # Standardize a baseline dynamic metric out of 100 points
    final_health_score = max(0, 100 - total_deductions)
    
    return {
        "filename": filename,
        "health_score": final_health_score,
        "findings": compiled_results
    }