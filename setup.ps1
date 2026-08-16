# One-time setup for attested-inference-receipts

Write-Host "== checking your TPM ==" -ForegroundColor Cyan
tpmtool getdeviceinformation | Select-String "TPM Present|TPM Version|Ready For Attestation"

Write-Host "`n== installing python dependencies ==" -ForegroundColor Cyan
pip install cryptography scikit-learn numpy joblib

Write-Host "`n== fetching TSS.MSR (Microsoft TPM library, not on PyPI) ==" -ForegroundColor Cyan
if (Test-Path "vendor\TSS.MSR") {
    Write-Host "already present, skipping"
} else {
    New-Item -ItemType Directory -Force -Path vendor | Out-Null
    git clone --depth 1 --filter=blob:none --sparse `
        https://github.com/microsoft/TSS.MSR.git vendor\TSS.MSR
    Push-Location vendor\TSS.MSR
    git sparse-checkout set TSS.Py
    Pop-Location
}

Write-Host "`n== ready ==" -ForegroundColor Green
Write-Host "  python enroll.py        # once - writes trusted_aik.json"
Write-Host "  python test_parser.py   # checks the verifier against TSS.Py"
Write-Host "  python demo.py          # the four rounds"
