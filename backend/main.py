from fastapi import FastAPI, UploadFile, File, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

from backend.audit import (
    audit_cisco_config,
    audit_juniper_config,
    audit_arista_config,
    audit_fortinet_config,
)

from backend.pdf_report import generate_pdf_report
from backend.ai_learning import interpret_unknown, learn_mapping, interpret_config
from backend.parsers.cisco_parser import analyze_config_lines as analyze_cisco_lines
from backend.parsers.juniper_parser import analyze_config_lines as analyze_juniper_lines
from backend.parsers.arista_parser import analyze_config_lines as analyze_arista_lines
from backend.parsers.fortinet_parser import analyze_config_lines as analyze_fortinet_lines
from backend.remediation_simulation import simulate_remediation


app = FastAPI(title="SIH26155 Backend")


# ---------------------------------------------------------
# CORS
# ---------------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------
# Optional Frontend Static Serving
# ---------------------------------------------------------
import os
from fastapi.staticfiles import StaticFiles

frontend_dist = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "frontend", "dist")
if os.path.exists(frontend_dist):
    app.mount("/app", StaticFiles(directory=frontend_dist, html=True), name="static_frontend")



# =========================================================
# AI-ASSISTED UNKNOWN CONFIGURATION / LEARNING
# =========================================================

class UnknownConfigRequest(BaseModel):
    config_line: str


class LearnMappingRequest(BaseModel):
    config_line: str
    category: str


class InterpretConfigRequest(BaseModel):
    vendor: str
    config_text: str


class RemediationSimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vendor: str
    config_text: str
    rule_ids: list[str] = Field(min_length=1)


# ---------------------------------------------------------
# Allowed file extensions
# ---------------------------------------------------------

CISCO_ALLOWED = (".cfg", ".txt")
JUNIPER_ALLOWED = (".conf", ".txt")
ARISTA_ALLOWED = (".cfg", ".txt")
FORTINET_ALLOWED = (".conf", ".txt")


# ---------------------------------------------------------
# Root endpoint
# ---------------------------------------------------------

@app.get("/")
def root():
    return {
        "message": "SIH26155 Backend Running"
    }


# ---------------------------------------------------------
# Read uploaded configuration file
# ---------------------------------------------------------

async def read_file(file: UploadFile):
    data = await file.read()

    if not data:
        raise HTTPException(
            status_code=400,
            detail="Empty file."
        )

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="File must be UTF-8."
        )

    return text


# =========================================================
# CISCO AUDIT
# =========================================================

@app.post("/audit/cisco")
async def audit_cisco(file: UploadFile = File(...)):

    if not file.filename.lower().endswith(CISCO_ALLOWED):
        raise HTTPException(
            status_code=400,
            detail="Cisco config must be .cfg or .txt"
        )

    config_text = await read_file(file)

    return audit_cisco_config(config_text)


# =========================================================
# JUNIPER AUDIT
# =========================================================

@app.post("/audit/juniper")
async def audit_juniper(file: UploadFile = File(...)):

    if not file.filename.lower().endswith(JUNIPER_ALLOWED):
        raise HTTPException(
            status_code=400,
            detail="Juniper config must be .conf or .txt"
        )

    config_text = await read_file(file)

    return audit_juniper_config(config_text)


# =========================================================
# ARISTA AUDIT
# =========================================================

@app.post("/audit/arista")
async def audit_arista(file: UploadFile = File(...)):

    if not file.filename.lower().endswith(ARISTA_ALLOWED):
        raise HTTPException(
            status_code=400,
            detail="Arista config must be .cfg or .txt"
        )

    config_text = await read_file(file)

    return audit_arista_config(config_text)


# =========================================================
# FORTINET AUDIT
# =========================================================

@app.post("/audit/fortinet")
async def audit_fortinet(file: UploadFile = File(...)):

    if not file.filename.lower().endswith(FORTINET_ALLOWED):
        raise HTTPException(
            status_code=400,
            detail="Fortinet config must be .conf or .txt"
        )

    config_text = await read_file(file)

    return audit_fortinet_config(config_text)


# =========================================================
# AI INTERPRET UNKNOWN CONFIGURATION
# =========================================================

@app.post("/ai/interpret")
async def ai_interpret(request: UnknownConfigRequest):

    try:
        return interpret_unknown(request.config_line)

    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )


# =========================================================
# SAVE HUMAN-CONFIRMED LEARNING
# =========================================================

@app.post("/ai/learn")
async def ai_learn(request: LearnMappingRequest):

    try:
        return learn_mapping(
            request.config_line,
            request.category
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )


# =========================================================
# INTERPRET FULL CONFIGURATION
# =========================================================

@app.post("/ai/interpret-config")
async def ai_interpret_config(request: InterpretConfigRequest):

    try:
        vendor = request.vendor.strip().lower()
        analyzers = {
            "cisco": analyze_cisco_lines,
            "juniper": analyze_juniper_lines,
            "arista": analyze_arista_lines,
            "fortinet": analyze_fortinet_lines,
        }
        if vendor not in analyzers:
            raise ValueError("Unsupported vendor. Choose cisco, juniper, arista, or fortinet.")
        line_analysis = analyzers[vendor](request.config_text)
        interpretations = interpret_config(
            request.config_text,
            vendor=vendor,
            candidate_lines=line_analysis["candidate_lines"],
        )

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

    return {
        "vendor": vendor,
        "line_analysis": line_analysis,
        "interpretations": interpretations,
    }


# =========================================================
# IN-MEMORY REMEDIATION SIMULATION
# =========================================================

@app.post("/simulate-remediation")
async def remediation_simulation_endpoint(request: RemediationSimulationRequest):
    try:
        return simulate_remediation(
            request.vendor,
            request.config_text,
            request.rule_ids,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# =========================================================
# PDF REPORT
# =========================================================

@app.post("/audit/{vendor}/pdf")
async def audit_pdf(
    vendor: str,
    file: UploadFile = File(...)
):

    vendor = vendor.lower()

    # -----------------------------------------------------
    # Run the appropriate vendor audit
    # -----------------------------------------------------

    if vendor == "cisco":

        if not file.filename.lower().endswith(CISCO_ALLOWED):
            raise HTTPException(
                status_code=400,
                detail="Cisco config must be .cfg or .txt"
            )

        config_text = await read_file(file)
        report = audit_cisco_config(config_text)

    elif vendor == "juniper":

        if not file.filename.lower().endswith(JUNIPER_ALLOWED):
            raise HTTPException(
                status_code=400,
                detail="Juniper config must be .conf or .txt"
            )

        config_text = await read_file(file)
        report = audit_juniper_config(config_text)

    elif vendor == "arista":

        if not file.filename.lower().endswith(ARISTA_ALLOWED):
            raise HTTPException(
                status_code=400,
                detail="Arista config must be .cfg or .txt"
            )

        config_text = await read_file(file)
        report = audit_arista_config(config_text)

    elif vendor == "fortinet":

        if not file.filename.lower().endswith(FORTINET_ALLOWED):
            raise HTTPException(
                status_code=400,
                detail="Fortinet config must be .conf or .txt"
            )

        config_text = await read_file(file)
        report = audit_fortinet_config(config_text)

    else:

        raise HTTPException(
            status_code=400,
            detail="Unsupported vendor. Use cisco, juniper, arista, or fortinet."
        )

    # -----------------------------------------------------
    # Generate PDF
    # -----------------------------------------------------

    try:
        pdf_bytes = generate_pdf_report(report)

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"PDF generation failed: {str(exc)}"
        )

    # -----------------------------------------------------
    # Filename
    # -----------------------------------------------------

    hostname = report.get("hostname") or "network-device"

    filename = f"{hostname}-compliance-report.pdf"

    # -----------------------------------------------------
    # Return PDF
    # -----------------------------------------------------

    return Response(
        content=pdf_bytes.getvalue(),
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{filename}"'
            )
        },
    )
