// File: frontend/src/pages/Dashboard.tsx
import React, { useState } from 'react';

// Defining the TypeScript structure for our backend JSON response
interface Finding {
  package: string;
  version: string;
  risk_score_deduction: number;
  typosquatting_warning: { flagged: boolean; suspected_target: string; distance: number } | null;
  vulnerabilities: Array<{ cve_id: string; summary: string }>;
}

interface ScanReport {
  filename: string;
  health_score: number;
  findings: Finding[];
}

export default function Dashboard() {
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [report, setReport] = useState<ScanReport | null>(null);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) setFile(e.target.files[0]);
  };

  const executeScan = async () => {
    if (!file) return;
    setLoading(true);
    
    const formData = new FormData();
    formData.append("file", file);

    try {
      // Sending the file to your running FastAPI server
      const response = await fetch("http://127.0.0.1:8000/api/scan", {
        method: "POST",
        body: formData,
      });
      const data = await response.json();
      setReport(data);
    } catch (error) {
      console.error("Scan analysis failed. Is your backend running?", error);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ maxWidth: '1000px', margin: '0 auto', padding: '2rem', fontFamily: 'sans-serif' }}>
      <h1 style={{ color: '#333' }}>Supply Chain Security Gatekeeper</h1>
      <p style={{ color: '#666' }}>Upload a package.json or requirements.txt to scan for supply chain vulnerabilities.</p>
      
      {/* Upload Zone */}
      <div style={{ margin: '2rem 0', padding: '2rem', border: '2px dashed #ccc', borderRadius: '8px', backgroundColor: '#fafafa' }}>
        <input type="file" accept=".json,.txt" onChange={handleFileChange} />
        <button 
          onClick={executeScan} 
          disabled={!file || loading} 
          style={{ 
            marginLeft: '15px', padding: '8px 16px', backgroundColor: loading || !file ? '#ccc' : '#0070f3', 
            color: '#fff', border: 'none', borderRadius: '4px', cursor: loading || !file ? 'not-allowed' : 'pointer' 
          }}
        >
          {loading ? "Analyzing Environment..." : "Run Security Scan"}
        </button>
      </div>

      {/* Results Dashboard */}
      {report && (
        <div>
          <div style={{ display: 'flex', alignItems: 'center', marginBottom: '1rem' }}>
            <h2 style={{ margin: 0 }}>Project Health Score: </h2>
            <span style={{ 
              fontSize: '1.5rem', fontWeight: 'bold', marginLeft: '10px',
              color: report.health_score > 80 ? 'green' : report.health_score > 50 ? 'orange' : 'red'
            }}>
              {report.health_score} / 100
            </span>
          </div>

          <table style={{ width: '100%', borderCollapse: 'collapse', marginTop: '1rem', boxShadow: '0 4px 6px rgba(0,0,0,0.1)' }}>
            <thead>
              <tr style={{ backgroundColor: '#2d3748', color: 'white', textAlign: 'left' }}>
                <th style={{ padding: '12px' }}>Package</th>
                <th style={{ padding: '12px' }}>Version</th>
                <th style={{ padding: '12px' }}>Typosquat Intelligence</th>
                <th style={{ padding: '12px' }}>OSV Vulnerabilities</th>
              </tr>
            </thead>
            <tbody>
              {report.findings.map((item, index) => (
                <tr key={index} style={{ borderBottom: '1px solid #e2e8f0', backgroundColor: index % 2 === 0 ? '#fff' : '#f8fafc' }}>
                  <td style={{ padding: '12px', fontWeight: 'bold', color: '#4a5568' }}>{item.package}</td>
                  <td style={{ padding: '12px', color: '#4a5568' }}>{item.version}</td>
                  
                  {/* Typosquatting Column */}
                  <td style={{ padding: '12px' }}>
                    {item.typosquatting_warning ? (
                      <span style={{ color: '#e53e3e', fontWeight: 'bold', display: 'flex', alignItems: 'center', gap: '5px' }}>
                        ⚠️ Matches "{item.typosquatting_warning.suspected_target}"
                      </span>
                    ) : (
                      <span style={{ color: '#38a169' }}>Clear</span>
                    )}
                  </td>
                  
                  {/* CVE Vulnerability Column */}
                  <td style={{ padding: '12px' }}>
                    {item.vulnerabilities.length > 0 ? (
                      <div style={{ color: '#dd6b20', fontWeight: 'bold' }}>
                        {item.vulnerabilities.length} CVEs Detected
                        <ul style={{ margin: '5px 0 0 0', paddingLeft: '20px', fontSize: '0.85rem', fontWeight: 'normal' }}>
                          {item.vulnerabilities.map(v => <li key={v.cve_id}>{v.cve_id}</li>)}
                        </ul>
                      </div>
                    ) : (
                      <span style={{ color: '#38a169' }}>Clear</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}