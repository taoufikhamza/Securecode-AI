# Script de lancement rapide de la demonstration SecureCode AI (Windows PowerShell)
param(
    [ValidateSet("ui", "api", "test", "notebook")]
    [string]$Mode = "ui"
)

switch ($Mode) {
    "ui" {
        Write-Host "Lancement de l'interface Streamlit SecureCode AI..." -ForegroundColor Green
        py -m streamlit run src/app.py
    }
    "api" {
        Write-Host "Lancement de l'API FastAPI SecureCode AI (http://127.0.0.1:8000/docs)..." -ForegroundColor Green
        py -m uvicorn src.api:app --reload --port 8000
    }
    "test" {
        Write-Host "Execution de la suite pytest..." -ForegroundColor Cyan
        py -m pytest tests/test_securecode_engine.py -v
        Write-Host "`nTests securite sur lab_project/safe_app.py (attendu: PASS):" -ForegroundColor Green
        $env:SECURECODE_LAB_MODE = "safe"
        py -m pytest tests/test_lab_security.py -v
        Write-Host "`nTests securite sur lab_project/vulnerable_app.py (attendu: FAIL pour prouver les failles):" -ForegroundColor Yellow
        $env:SECURECODE_LAB_MODE = "vulnerable"
        py -m pytest tests/test_lab_security.py -v
    }
    "notebook" {
        Write-Host "Execution du notebook d'evaluation..." -ForegroundColor Cyan
        py -m nbconvert --to notebook --execute --inplace --ExecutePreprocessor.timeout=300 notebooks/securecode_ai_evaluation.ipynb
    }
}
