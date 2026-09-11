from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

from audit import (
    audit_cisco_config,
    audit_juniper_config,
    audit_arista_config,
)

from pdf_report import generate_pdf_report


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
# Allowed file extensions
# ---------------------------------------------------------

CISCO_ALLOWED = (".cfg", ".txt")
JUNIPER_ALLOWED = (".conf", ".txt")
ARISTA_ALLOWED = (".cfg", ".txt")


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

    else:

        raise HTTPException(
            status_code=400,
            detail="Unsupported vendor. Use cisco, juniper, or arista."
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

    hostname = report.get(
        "hostname",
        "network-device"
    )

    filename = (
        f"{hostname}-compliance-report.pdf"
    )

    # -----------------------------------------------------
    # Return PDF
    # -----------------------------------------------------

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{filename}"'
            )
        },
    )