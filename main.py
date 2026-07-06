import os
import requests
import shutil
import zipfile
from dotenv import load_dotenv
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import JSONResponse

load_dotenv()

from model import SourceCodeDetails
from util.core import (
    build_source_code_details,
    get_validated_zip_filename,
    validate_zip_magic_bytes,
    validate_zip_security,
)


def get_required_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


app = FastAPI(title=get_required_env("APP_TITLE"))

UPLOAD_DIR = Path(get_required_env("UPLOAD_DIR"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
LMSTUDIO_BASE_URL = get_required_env("LMSTUDIO_BASE_URL")
LMSTUDIO_MODEL_ID = get_required_env("LMSTUDIO_MODEL_ID")
LMSTUDIO_TIMEOUT_SECONDS = float(get_required_env("LMSTUDIO_TIMEOUT_SECONDS"))

CHUNK_SIZE = int(get_required_env("UPLOAD_CHUNK_SIZE_BYTES"))


@app.get('/')
def root():
    return {"message": "Welcome to Codenyx AI Scanner!"}

@app.get("/health")
def health_check():
    try:
        response = requests.get(f"{LMSTUDIO_BASE_URL}/v1/models", timeout=LMSTUDIO_TIMEOUT_SECONDS)
        response.raise_for_status()
    except requests.RequestException as exc:
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "lmstudio": {
                    "running": False,
                    "model_loaded": False,
                    "model": LMSTUDIO_MODEL_ID,
                    "detail": str(exc),
                },
            },
        )

    payload = response.json()
    models = payload.get("data", []) if isinstance(payload, dict) else []
    model_ids = {
        model.get("id")
        for model in models
        if isinstance(model, dict) and model.get("id")
    }
    model_loaded = LMSTUDIO_MODEL_ID in model_ids

    if not model_loaded:
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "lmstudio": {
                    "running": True,
                    "model_loaded": False,
                    "model": LMSTUDIO_MODEL_ID,
                    "available_models": sorted(model_ids),
                },
            },
        )

    return JSONResponse(
        content={
            "status": "healthy",
            "lmstudio": {
                "running": True,
                "model_loaded": True,
                "model": LMSTUDIO_MODEL_ID,
            },
        }
    )



@app.post("/upload", response_model=SourceCodeDetails)
async def upload_file(file: UploadFile = File(...)):
    try:
        safe_filename = get_validated_zip_filename(file.filename)

        target_path = UPLOAD_DIR / safe_filename
        extract_root = UPLOAD_DIR / Path(safe_filename).stem

        # Stream the file in chunks to handle infinite file sizes safely
        with open(target_path, "wb") as buffer:
            while chunk := await file.read(CHUNK_SIZE):
                buffer.write(chunk)

        validate_zip_magic_bytes(target_path)

        if extract_root.exists():
            shutil.rmtree(extract_root)
        extract_root.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(target_path, "r") as zip_ref:
            validate_zip_security(zip_ref, extract_root)
            zip_ref.extractall(extract_root)

        source_code_details = build_source_code_details(Path(safe_filename).stem, extract_root)

        return source_code_details

    except Exception as e:
        if isinstance(e, HTTPException):
            raise e
        if isinstance(e, zipfile.BadZipFile):
            raise HTTPException(status_code=400, detail="Invalid zip archive")
        # Ensure proper cleanup or logging in production
        raise HTTPException(status_code=500, detail=f"Upload failed: {str(e)}")
    
    finally:
        # Always close the FastAPI file object to free up resources
        await file.close()


