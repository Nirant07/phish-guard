from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from analyzer import PhishingAnalyzer

app = FastAPI(title="PhishGuard API", version="1.0.0")

# Allow requests from Netlify, GitHub Pages, and local dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

analyzer = PhishingAnalyzer()


class ScanRequest(BaseModel):
    url: str


@app.get("/")
def health_check():
    return {"status": "ok", "service": "PhishGuard API"}


@app.post("/api/scan")
def scan_url(req: ScanRequest):
    url = (req.url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    try:
        return analyzer.analyze(url)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}")