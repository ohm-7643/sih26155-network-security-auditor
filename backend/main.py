from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from audit import (
    audit_cisco_config,
    audit_juniper_config,
    audit_arista_config,
)

app = FastAPI(title="SIH26155 Backend")

# Allow the frontend to communicate with the backend.
# For the SIH prototype, we allow all origins.
# In production, this can be restricted to the frontend domain.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

CISCO_ALLOWED = (".cfg", ".txt")
JUNIPER_ALLOWED = (".conf", ".txt")
ARISTA_ALLOWED = (".cfg", ".txt")


@app.get("/")
def root():
    return {"message": "SIH26155 Backend Running"}


async def read_file(file: UploadFile):
    data = await file.read()

    if not data:
        raise HTTPException(400, "Empty file.")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "File must be UTF-8.")

    return text


@app.post("/audit/cisco")
async def audit_cisco(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(CISCO_ALLOWED):
        raise HTTPException(
            400,
            "Cisco config must be .cfg or .txt"
        )

    return audit_cisco_config(await read_file(file))


@app.post("/audit/juniper")
async def audit_juniper(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(JUNIPER_ALLOWED):
        raise HTTPException(
            400,
            "Juniper config must be .conf or .txt"
        )

    return audit_juniper_config(await read_file(file))


@app.post("/audit/arista")
async def audit_arista(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(ARISTA_ALLOWED):
        raise HTTPException(
            400,
            "Arista config must be .cfg or .txt"
        )

    return audit_arista_config(await read_file(file))