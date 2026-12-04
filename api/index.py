"""Vercel FastAPI entrypoint exposing independent Email, URL, and Screenshot detectors."""

from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.email_analyzer import METADATA_COLUMNS
from src.ml_worker import (
    ClientInputError,
    get_health,
    get_url_performance,
    list_url_models,
    predict_email,
    predict_screenshot,
    predict_url,
    predict_url_batch,
)
from src.screenshot_analyzer import MAX_IMAGE_BYTES

try:
    from bson import ObjectId
    from pymongo import MongoClient
except Exception:  # pragma: no cover - optional runtime dependency fallback
    ObjectId = None
    MongoClient = None

TMP_HISTORY_PATH = Path("/tmp/scamshield_scan_history.json")
VALID_MODALITIES = {"email", "url", "screenshot"}


class ApiError(Exception):
    """HTTP error serialized as ``{"error": ...}`` to match frontend expectations."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = int(status)
        self.message = str(message)


_MONGO_CLIENT: dict[str, Any] = {"uri": "", "client": None}


def _get_mongo_collection(uri: str) -> tuple[Any, str | None]:
    if not uri or MongoClient is None:
        return None, "MONGO_URI not configured"
    try:
        if _MONGO_CLIENT["uri"] != uri or _MONGO_CLIENT["client"] is None:
            client = MongoClient(uri, serverSelectionTimeoutMS=2000)
            client.admin.command("ping")
            _MONGO_CLIENT["uri"] = uri
            _MONGO_CLIENT["client"] = client
        db = _MONGO_CLIENT["client"].get_default_database(default="scamshield_mern")
        return db["scanrecords"], None
    except Exception as exc:
        _MONGO_CLIENT["client"] = None
        return None, str(exc)


def _get_db_handle() -> tuple[Any, dict[str, Any]]:
    uri = os.environ.get("MONGO_URI", "").strip()
    if not uri:
        return None, {
            "connected": False,
            "mode": "tmp-json-fallback",
            "uriConfigured": False,
            "lastError": "MONGO_URI not configured",
        }
    collection, err = _get_mongo_collection(uri)
    if collection is not None:
        return collection, {
            "connected": True,
            "mode": "mongodb",
            "uriConfigured": True,
            "lastError": None,
        }
    return None, {
        "connected": False,
        "mode": "tmp-json-fallback",
        "uriConfigured": True,
        "lastError": err,
    }


def _read_tmp_history() -> list[dict[str, Any]]:
    try:
        raw = TMP_HISTORY_PATH.read_text(encoding="utf-8")
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _write_tmp_history(records: list[dict[str, Any]]) -> None:
    try:
        TMP_HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
        TMP_HISTORY_PATH.write_text(json.dumps(records, indent=2), encoding="utf-8")
    except Exception:
        pass


def _serialize_mongo_doc(doc: dict[str, Any]) -> dict[str, Any]:
    out = dict(doc)
    if "_id" in out:
        out["_id"] = str(out["_id"])
    for key in ("createdAt", "updatedAt"):
        val = out.get(key)
        if isinstance(val, datetime):
            out[key] = val.isoformat()
    return out


def _save_scan_record(record: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    payload = {
        "modality": record["modality"],
        "inputPreview": str(record.get("inputPreview") or "")[:240],
        "modelName": record["modelName"],
        "schemaType": record["schemaType"],
        "featureCount": int(record.get("featureCount") or 0),
        "predictionId": int(record["predictionId"]),
        "label": record["label"],
        "phishingProbability": float(record["phishingProbability"]),
        "legitimateProbability": float(record["legitimateProbability"]),
        "riskLevel": record["riskLevel"],
        "signals": list(record.get("signals") or []),
        "details": record.get("details") or {},
    }

    collection, _ = _get_db_handle()
    if collection is not None:
        try:
            doc = {**payload, "createdAt": now, "updatedAt": now}
            res = collection.insert_one(doc)
            doc["_id"] = str(res.inserted_id)
            return _serialize_mongo_doc(doc)
        except Exception:
            pass

    fallback_doc = {
        "_id": str(uuid.uuid4()),
        **payload,
        "createdAt": now.isoformat(),
        "updatedAt": now.isoformat(),
    }
    existing = _read_tmp_history()
    _write_tmp_history([fallback_doc, *existing][:200])
    return fallback_doc


def _list_scan_records(modality: str | None = None, limit: int = 50) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    safe_limit = min(max(int(limit or 50), 1), 200)
    query: dict[str, Any] = {}
    if modality in VALID_MODALITIES:
        query["modality"] = modality

    collection, db_status = _get_db_handle()
    if collection is not None:
        docs = list(collection.find(query).sort("createdAt", -1).limit(safe_limit))
        return [_serialize_mongo_doc(doc) for doc in docs], db_status

    items = _read_tmp_history()
    if modality in VALID_MODALITIES:
        items = [item for item in items if item.get("modality") == modality]
    return items[:safe_limit], db_status


def _delete_scan_record(item_id: str) -> bool:
    if not item_id:
        return False
    collection, _ = _get_db_handle()
    if collection is not None:
        if ObjectId is None or not ObjectId.is_valid(item_id):
            return False
        res = collection.delete_one({"_id": ObjectId(item_id)})
        return res.deleted_count > 0

    items = _read_tmp_history()
    remaining = [item for item in items if str(item.get("_id")) != str(item_id)]
    if len(remaining) == len(items):
        return False
    _write_tmp_history(remaining)
    return True


def _clear_scan_records(modality: str | None = None) -> int:
    valid_modality = modality if modality in VALID_MODALITIES else None
    collection, _ = _get_db_handle()
    if collection is not None:
        filt = {"modality": valid_modality} if valid_modality else {}
        res = collection.delete_many(filt)
        return int(res.deleted_count or 0)

    items = _read_tmp_history()
    if not valid_modality:
        _write_tmp_history([])
        return len(items)
    remaining = [item for item in items if item.get("modality") != valid_modality]
    removed = len(items) - len(remaining)
    _write_tmp_history(remaining)
    return removed


async def _read_json_object(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except Exception as exc:
        raise ApiError(400, "Invalid JSON request body.") from exc
    if not isinstance(body, dict):
        raise ApiError(400, "Invalid JSON request body.")
    return body


def _parse_cors_origins() -> list[str]:
    raw = os.environ.get("CORS_ORIGIN", "*").strip()
    if not raw or raw == "*":
        return ["*"]
    return [origin.strip() for origin in raw.split(",") if origin.strip()] or ["*"]


app = FastAPI(title="ScamShield API", redirect_slashes=False)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_parse_cors_origins(),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(ApiError)
async def _handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
    return JSONResponse(status_code=exc.status, content={"error": exc.message})


@app.exception_handler(ClientInputError)
async def _handle_client_input_error(_request: Request, exc: ClientInputError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"error": str(exc)})


@app.exception_handler(HTTPException)
async def _handle_http_exception(_request: Request, exc: HTTPException) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"error": str(exc.detail)})


@app.exception_handler(Exception)
async def _handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content={"error": str(exc) or "Internal server error"})


router = APIRouter()


@router.get("/health")
def system_health() -> dict[str, Any]:
    _, db_status = _get_db_handle()
    return {**get_health(), "database": db_status}


@router.post("/email/check")
async def check_email(request: Request) -> dict[str, Any]:
    body = await _read_json_object(request)
    email = body.get("email")
    if not isinstance(email, str) or not email.strip():
        raise ApiError(400, "Please enter an email address or sender header to check.")

    raw_meta = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
    metadata: dict[str, Any] = {}
    for key in METADATA_COLUMNS:
        if key in raw_meta and raw_meta[key] not in ("", None):
            metadata[key] = raw_meta[key]
        elif key in body and body[key] not in ("", None):
            metadata[key] = body[key]

    result = predict_email(email, metadata=metadata or None)
    saved = _save_scan_record(
        {
            "modality": "email",
            "inputPreview": result["input"],
            "modelName": result["model_name"],
            "schemaType": result["schema"],
            "featureCount": result["feature_count"],
            "predictionId": result["prediction_id"],
            "label": result["label"],
            "phishingProbability": result["phishing_probability"],
            "legitimateProbability": result["legitimate_probability"],
            "riskLevel": result["risk_level"],
            "signals": result["signals"],
            "details": {"features": result["features"]},
        }
    )
    return {**result, "recordId": saved["_id"]}


@router.post("/url/check")
async def check_url(request: Request) -> dict[str, Any]:
    body = await _read_json_object(request)
    url = body.get("url")
    raw_model = body.get("url_model")
    url_model = str(raw_model) if raw_model else None
    if not isinstance(url, str) or not url.strip():
        raise ApiError(400, "Please enter a website URL to check.")

    result = predict_url(url, url_model=url_model)
    saved = _save_scan_record(
        {
            "modality": "url",
            "inputPreview": result["input"],
            "modelName": result["model_name"],
            "schemaType": result["schema"],
            "featureCount": result["feature_count"],
            "predictionId": result["prediction_id"],
            "label": result["label"],
            "phishingProbability": result["phishing_probability"],
            "legitimateProbability": result["legitimate_probability"],
            "riskLevel": result["risk_level"],
            "signals": result["signals"],
            "details": {"features": result["features"]},
        }
    )
    return {**result, "recordId": saved["_id"]}


@router.post("/url/batch")
async def check_url_batch(request: Request) -> dict[str, Any]:
    body = await _read_json_object(request)
    text = body.get("text")
    raw_model = body.get("url_model")
    url_model = str(raw_model) if raw_model else None
    if not isinstance(text, str) or not text.strip():
        raise ApiError(400, "Please provide one or more URLs for batch checking.")
    return predict_url_batch(text, url_model=url_model)


@router.get("/url/models")
def get_available_url_models() -> list[dict[str, Any]]:
    return list_url_models()


@router.get("/url/performance")
def get_url_model_performance() -> dict[str, Any]:
    return get_url_performance()


@router.post("/screenshot/check")
async def check_screenshot(request: Request) -> dict[str, Any]:
    content_type = (request.headers.get("content-type") or "").lower()
    image_payload: bytes | str = ""
    file_name = "screenshot-upload"

    if "multipart/form-data" in content_type:
        form = await request.form()
        upload = form.get("screenshot")
        if upload is not None and hasattr(upload, "read"):
            raw_bytes = await upload.read()
            if len(raw_bytes) > MAX_IMAGE_BYTES:
                raise ApiError(400, "File too large. Maximum screenshot size is 15 MB.")
            if raw_bytes:
                image_payload = raw_bytes
                file_name = getattr(upload, "filename", None) or file_name
    else:
        body = await _read_json_object(request)
        raw_b64 = body.get("image_base64")
        if isinstance(raw_b64, str) and raw_b64.strip():
            image_payload = raw_b64.strip()
            raw_name = body.get("file_name")
            if isinstance(raw_name, str) and raw_name.strip():
                file_name = raw_name.strip()

    if not image_payload:
        raise ApiError(400, "Please upload a screenshot image or provide image_base64.")

    result = predict_screenshot(image_payload)
    saved = _save_scan_record(
        {
            "modality": "screenshot",
            "inputPreview": file_name,
            "modelName": result["model_name"],
            "schemaType": result["schema"],
            "featureCount": result["feature_count"],
            "predictionId": result["prediction_id"],
            "label": result["label"],
            "phishingProbability": result["phishing_probability"],
            "legitimateProbability": result["legitimate_probability"],
            "riskLevel": result["risk_level"],
            "signals": result["signals"],
            "details": {"summary": result.get("summary")},
        }
    )
    return {**result, "file_name": file_name, "recordId": saved["_id"]}


@router.get("/history")
def get_history(modality: str | None = None, limit: int = 50) -> dict[str, Any]:
    clean_modality = modality.strip().lower() if modality else None
    if clean_modality and clean_modality not in VALID_MODALITIES:
        raise ApiError(400, f"Invalid history modality filter: {clean_modality}")
    records, db_status = _list_scan_records(modality=clean_modality, limit=limit)
    return {"database": db_status, "count": len(records), "records": records}


@router.delete("/history/{item_id}")
def remove_history_item(item_id: str) -> dict[str, Any]:
    if not _delete_scan_record(item_id):
        raise ApiError(404, "Scan history record not found.")
    return {"deleted": True, "id": item_id}


@router.delete("/history")
def clear_history(modality: str | None = None) -> dict[str, Any]:
    clean_modality = modality.strip().lower() if modality else None
    if clean_modality and clean_modality not in VALID_MODALITIES:
        raise ApiError(400, f"Invalid history modality filter: {clean_modality}")
    return {"deletedCount": _clear_scan_records(clean_modality)}


app.include_router(router, prefix="/api")
app.include_router(router, prefix="")


@app.get("/")
@app.get("/api")
def api_root() -> dict[str, Any]:
    return {
        "name": "ScamShield ML API",
        "endpoints": [
            "GET /api/health",
            "POST /api/email/check",
            "POST /api/url/check",
            "POST /api/url/batch",
            "GET /api/url/models",
            "GET /api/url/performance",
            "POST /api/screenshot/check",
            "GET /api/history",
        ],
    }


@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def api_not_found(path: str) -> JSONResponse:
    del path
    return JSONResponse(status_code=404, content={"error": "API endpoint not found."})
