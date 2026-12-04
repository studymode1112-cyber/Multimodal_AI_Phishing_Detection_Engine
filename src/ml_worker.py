"""Independent ML inference worker bridging the MERN MVC controllers to Python models.

Each model is called completely independently via the shared project feature extractors
and calling functions (Email -> ``src.email_analyzer``, URL -> ``src.feature_extractor`` +
``src.inference``, Screenshot -> ``src.screenshot_analyzer``). There is deliberately NO
combined cross-model inference route or function.
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, precision_score, recall_score

warnings.filterwarnings("ignore")

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.data_pipeline import CLASS_NAMES
from src.email_analyzer import (
    EMAIL_POLICY_FEATURE_COLUMNS,
    METADATA_COLUMNS,
    resolve_default_email_model_path,
    score_email_input,
    validate_email_model_schema,
)
from src.feature_extractor import (
    FEATURE_COLUMNS,
    FEATURE_DESCRIPTIONS,
    extract_batch_features,
    extract_url_features,
    get_url_risk_signals,
)
from src.inference import TEXT_URL_MODEL_NAME, is_text_url_model, phishing_probabilities, validate_model_schema
from src.screenshot_analyzer import (
    EXPECTED_IMAGE_FEATURES,
    analyze_screenshot_input,
    inspect_image_model,
    unpack_artifact,
)

MODELS_DIR = ROOT_DIR / "models"
MODELS_ARCHIVE_DIR = ROOT_DIR / "models.00"
REPORTS_DIR = ROOT_DIR / "reports"

EMAIL_MODEL_PATH = resolve_default_email_model_path(MODELS_DIR, ROOT_DIR)
TEXT_URL_MODEL_PATH = MODELS_DIR / "msg_phish_model.joblib"
ROOT_TEXT_URL_MODEL_PATH = ROOT_DIR / "msg_phish_model.joblib"
URL_MODEL_PATH = TEXT_URL_MODEL_PATH
IMAGE_MODEL_PATH = (
    MODELS_ARCHIVE_DIR / "scamshield_model.pkl"
    if (MODELS_ARCHIVE_DIR / "scamshield_model.pkl").exists()
    else MODELS_DIR / "scamshield_model.pkl"
)
MODEL_COMPARISON_PATH = REPORTS_DIR / "model_comparison.csv"
PIPELINE_REPORT_PATH = REPORTS_DIR / "pipeline_report.json"

MAX_BATCH_URLS = 500
SAMPLE_TEST_LINKS = "\n".join(
    [
        "https://www.google.com,0",
        "https://github.com/login,0",
        "https://www.wikipedia.org,0",
        "https://stackoverflow.com/questions/12345/python-url-parsing,0",
        "http://192.168.1.1/paypal/login.php,1",
        "http://secure-login.paypal.com.verify-account.tk/webscr?cmd=_login-run,1",
        "http://www.google.com.security-check.xyz/login.html,1",
        "http://bankofamerica-alert-confirm.info/update//verify,1",
    ]
)


class ClientInputError(ValueError):
    """Input validation failure mapped to HTTP 400 by the Express controller."""


@lru_cache(maxsize=8)
def _load_joblib_cached(path_str: str, mtime_ns: int) -> tuple[Any, float, list[str] | None]:
    del mtime_ns
    return unpack_artifact(joblib.load(path_str))


def _load_artifact(path: Path) -> tuple[Any, float, list[str] | None]:
    if not path.exists():
        raise FileNotFoundError(f"Model artifact not found: {path}")
    return _load_joblib_cached(str(path.resolve()), path.stat().st_mtime_ns)


def _risk_level(probability: float, threshold: float) -> str:
    if probability >= max(threshold, 0.70):
        return "High"
    if probability >= threshold:
        return "Elevated"
    if probability >= max(0.25, threshold * 0.65):
        return "Moderate"
    return "Low"


def inspect_email_model() -> dict[str, Any]:
    email_path = EMAIL_MODEL_PATH
    if not email_path.exists():
        email_path = resolve_default_email_model_path(MODELS_DIR, ROOT_DIR)
    if not email_path.exists():
        return {"available": False, "reason": f"{email_path.name} not found for Email Detection"}

    try:
        estimator, threshold, expected_columns = _load_artifact(email_path)
        schema_kind = validate_email_model_schema(
            estimator,
            saved_columns=expected_columns,
            model_label=email_path.name,
        )
    except Exception as exc:
        return {"available": False, "reason": str(exc)}

    schema = (
        "email-24"
        if schema_kind == "email_24"
        else ("email-tfidf" if schema_kind == "email_tfidf" else "email-19")
    )
    feature_count = len(FEATURE_COLUMNS) if schema_kind == "email_24" else len(EMAIL_POLICY_FEATURE_COLUMNS)
    return {
        "available": True,
        "path": str(email_path),
        "file_name": email_path.name,
        "estimator_name": type(estimator).__name__,
        "schema": schema,
        "threshold": threshold,
        "feature_count": feature_count,
        "estimator": estimator,
        "expected_columns": expected_columns,
    }


def _resolve_text_url_model_path() -> Path | None:
    for candidate in (TEXT_URL_MODEL_PATH, ROOT_TEXT_URL_MODEL_PATH):
        if candidate.exists():
            return candidate
    return None


def _resolve_url_model_candidates(url_model: str | None = None) -> list[Path]:
    choice = (url_model or "").strip().lower()
    if not choice or choice in {
        "default",
        "auto",
        "msg_phish_model",
        "msg_phish_model.joblib",
        "message phishing (tf-idf)",
        "tfidf",
        "text",
    }:
        text_path = _resolve_text_url_model_path()
        return [text_path] if text_path is not None else [TEXT_URL_MODEL_PATH]
    raise ClientInputError(
        f"Unsupported URL model {url_model!r}: only models/msg_phish_model.joblib is configured for URL detection."
    )


def inspect_url_model(url_model: str | None = None) -> dict[str, Any]:
    candidates = _resolve_url_model_candidates(url_model)
    for candidate in candidates:
        if not candidate.exists():
            continue
        try:
            estimator, threshold, expected_columns = _load_artifact(candidate)
            text_mode = is_text_url_model(estimator)
            if not text_mode:
                raise ValueError(f"{candidate.name} is not a msg_phish_model TF-IDF URL pipeline.")
            validate_model_schema(estimator, candidate.name)
        except Exception as exc:
            return {"available": False, "reason": str(exc)}

        return {
            "available": True,
            "path": str(candidate),
            "file_name": candidate.name,
            "estimator_name": type(estimator).__name__,
            "schema": "text-tfidf",
            "threshold": threshold,
            "feature_count": len(FEATURE_COLUMNS),
            "estimator": estimator,
            "expected_columns": None,
        }

    return {"available": False, "reason": "models/msg_phish_model.joblib not found"}


def list_url_models() -> list[dict[str, Any]]:
    text_path = _resolve_text_url_model_path()
    if text_path is None:
        return []
    info = inspect_url_model("msg_phish_model")
    if not info.get("available"):
        return []
    return [
        {
            "id": "msg_phish_model",
            "label": TEXT_URL_MODEL_NAME,
            "file_name": info["file_name"],
            "estimator_name": info["estimator_name"],
            "schema": info["schema"],
        }
    ]


def predict_email(raw_email: str, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    info = inspect_email_model()
    if not info["available"]:
        raise RuntimeError(info["reason"])

    try:
        scored = score_email_input(
            raw_email,
            estimator=info["estimator"],
            threshold=float(info["threshold"]),
            saved_columns=info["expected_columns"],
            model_label=info["file_name"],
            metadata=metadata,
        )
    except ValueError as exc:
        raise ClientInputError(str(exc)) from exc

    phishing_prob = float(scored["probability"])
    threshold = float(info["threshold"])
    prediction_id = int(scored["prediction"])
    return {
        "modality": "email",
        "input": raw_email.strip(),
        "model_name": f"{info['file_name']} ({info['estimator_name']})",
        "schema": info["schema"],
        "feature_count": len(EMAIL_POLICY_FEATURE_COLUMNS),
        "prediction_id": prediction_id,
        "label": CLASS_NAMES[prediction_id],
        "phishing_probability": round(phishing_prob, 6),
        "legitimate_probability": round(1.0 - phishing_prob, 6),
        "threshold": threshold,
        "risk_level": _risk_level(phishing_prob, threshold),
        "signals": scored["signals"],
        "notes": scored.get("notes", []),
        "canonical_email": scored.get("canonical_email", ""),
        "account_type": scored.get("account_type", ""),
        "features": scored["features"],
    }


def predict_url(raw_url: str, url_model: str | None = None) -> dict[str, Any]:
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ClientInputError("Please enter a URL to analyze.")

    info = inspect_url_model(url_model)
    if not info["available"]:
        raise RuntimeError(info["reason"])

    try:
        features = extract_url_features(cleaned)
        frame = pd.DataFrame([[features[col] for col in FEATURE_COLUMNS]], columns=FEATURE_COLUMNS)
        phishing_prob = float(phishing_probabilities(info["estimator"], frame, urls=[cleaned])[0])
    except ValueError as exc:
        raise ClientInputError(str(exc)) from exc

    threshold = float(info["threshold"])
    prediction_id = int(phishing_prob >= threshold)
    signals = get_url_risk_signals(features, raw_url=cleaned)
    feature_rows = [
        {"feature": col, "value": int(features[col]), "description": FEATURE_DESCRIPTIONS[col]}
        for col in FEATURE_COLUMNS
    ]

    return {
        "modality": "url",
        "input": cleaned,
        "model_name": f"{info['file_name']} ({info['estimator_name']})",
        "schema": info["schema"],
        "feature_count": info["feature_count"],
        "prediction_id": prediction_id,
        "label": CLASS_NAMES[prediction_id],
        "phishing_probability": round(phishing_prob, 6),
        "legitimate_probability": round(1.0 - phishing_prob, 6),
        "threshold": threshold,
        "risk_level": _risk_level(phishing_prob, threshold),
        "signals": signals,
        "features": features,
        "feature_details": feature_rows,
    }


def _parse_batch_lines(raw_text: str) -> tuple[list[str], list[int | None]]:
    urls: list[str] = []
    labels: list[int | None] = []
    label_map = {"0": 0, "legit": 0, "legitimate": 0, "1": 1, "phish": 1, "phishing": 1}

    for raw_line in (raw_text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if len(urls) >= MAX_BATCH_URLS:
            raise ClientInputError(f"Batch input is limited to {MAX_BATCH_URLS} URLs per request.")
        if "," in line:
            maybe_url, maybe_label = line.rsplit(",", 1)
            parsed_label = label_map.get(maybe_label.strip().lower())
            if parsed_label is not None and maybe_url.strip():
                urls.append(maybe_url.strip())
                labels.append(parsed_label)
                continue
        urls.append(line)
        labels.append(None)

    if not urls:
        raise ClientInputError("Please provide at least one URL in the batch input.")
    return urls, labels


def predict_url_batch(raw_text: str, url_model: str | None = None) -> dict[str, Any]:
    info = inspect_url_model(url_model)
    if not info["available"]:
        raise RuntimeError(info["reason"])

    urls, true_labels = _parse_batch_lines(raw_text)
    features_df, errors = extract_batch_features(urls)
    error_indices = {int(item["index"]) for item in errors}
    valid_entries = [
        (urls[idx], true_labels[idx]) for idx in range(len(urls)) if idx not in error_indices
    ]
    if not valid_entries:
        first_error = errors[0]["error"] if errors else "No valid URLs found in batch input."
        raise ClientInputError(first_error)

    valid_urls = [entry[0] for entry in valid_entries]
    probs = phishing_probabilities(info["estimator"], features_df, urls=valid_urls)
    threshold = float(info["threshold"])
    feature_dicts = [
        {col: int(val) for col, val in record.items()}
        for record in features_df.to_dict(orient="records")
    ]

    rows: list[dict[str, Any]] = []
    pred_labels: list[int] = []
    valid_labels: list[int | None] = []
    for (url, expected), prob, feat in zip(valid_entries, probs, feature_dicts):
        prob_val = float(prob)
        pred_id = int(prob_val >= threshold)
        pred_labels.append(pred_id)
        valid_labels.append(expected)
        rows.append(
            {
                "url": url,
                "prediction_id": pred_id,
                "prediction": CLASS_NAMES[pred_id],
                "phishing_probability": round(prob_val, 6),
                "risk_level": _risk_level(prob_val, threshold),
                "signals": get_url_risk_signals(feat, raw_url=url),
                "actual_label": CLASS_NAMES[expected] if expected is not None else None,
                "actual_id": expected,
                "correct": (pred_id == expected) if expected is not None else None,
            }
        )

    metrics: dict[str, Any] | None = None
    labeled_pairs = [
        (y_true, y_pred)
        for y_true, y_pred in zip(valid_labels, pred_labels)
        if y_true is not None
    ]
    if labeled_pairs:
        y_true_arr = [pair[0] for pair in labeled_pairs]
        y_pred_arr = [pair[1] for pair in labeled_pairs]
        cm = confusion_matrix(y_true_arr, y_pred_arr, labels=[0, 1])
        metrics = {
            "labeled_count": len(labeled_pairs),
            "accuracy": round(float(accuracy_score(y_true_arr, y_pred_arr)), 6),
            "precision": round(float(precision_score(y_true_arr, y_pred_arr, zero_division=0)), 6),
            "recall": round(float(recall_score(y_true_arr, y_pred_arr, zero_division=0)), 6),
            "confusion_matrix": cm.tolist(),
        }

    return {
        "model_name": f"{info['file_name']} ({info['estimator_name']})",
        "total_urls": len(rows),
        "phishing_count": sum(pred_labels),
        "legitimate_count": len(pred_labels) - sum(pred_labels),
        "metrics": metrics,
        "results": rows,
        "errors": errors,
    }


def predict_screenshot(image_input: Any) -> dict[str, Any]:
    try:
        return analyze_screenshot_input(image_input, model_path=IMAGE_MODEL_PATH)
    except ValueError as exc:
        raise ClientInputError(str(exc)) from exc


def get_url_performance() -> dict[str, Any]:
    report_data = (
        json.loads(PIPELINE_REPORT_PATH.read_text(encoding="utf-8"))
        if PIPELINE_REPORT_PATH.exists()
        else None
    )
    comparison_rows = (
        json.loads(pd.read_csv(MODEL_COMPARISON_PATH).to_json(orient="records"))
        if MODEL_COMPARISON_PATH.exists()
        else []
    )
    return {
        "available": bool(report_data or comparison_rows),
        "pipeline_report": report_data,
        "model_comparison": comparison_rows,
    }


def get_health() -> dict[str, Any]:
    def _public(info: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in info.items() if k not in {"estimator", "expected_columns", "path"}}

    email_info = _public(inspect_email_model())
    url_info = _public(inspect_url_model())
    screenshot_info = _public(inspect_image_model(IMAGE_MODEL_PATH))
    return {
        "status": "ok",
        "separated_models": True,
        "models": {
            "email": email_info,
            "url": url_info,
            "screenshot": screenshot_info,
        },
        "url_models": list_url_models(),
        "sample_test_links": SAMPLE_TEST_LINKS,
        "feature_count_email": int(email_info.get("feature_count") or len(FEATURE_COLUMNS)),
        "feature_count_url": len(FEATURE_COLUMNS),
        "feature_count_image": EXPECTED_IMAGE_FEATURES,
    }


def handle_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Dispatch an isolated request for one of the three independent models."""
    action = str(payload.get("action") or "").strip().lower()
    if action == "health":
        return {"ok": True, "status": 200, "data": get_health()}
    if action == "email":
        raw_meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        merged_meta = {
            **{k: payload[k] for k in METADATA_COLUMNS if k in payload},
            **{k: raw_meta[k] for k in METADATA_COLUMNS if k in raw_meta},
        }
        return {
            "ok": True,
            "status": 200,
            "data": predict_email(str(payload.get("email") or ""), metadata=merged_meta or None),
        }
    if action == "url":
        url_model = payload.get("url_model")
        return {
            "ok": True,
            "status": 200,
            "data": predict_url(str(payload.get("url") or ""), url_model=str(url_model) if url_model else None),
        }
    if action == "url_batch":
        url_model = payload.get("url_model")
        return {
            "ok": True,
            "status": 200,
            "data": predict_url_batch(str(payload.get("text") or ""), url_model=str(url_model) if url_model else None),
        }
    if action == "url_models":
        return {"ok": True, "status": 200, "data": {"url_models": list_url_models()}}
    if action == "url_performance":
        return {"ok": True, "status": 200, "data": get_url_performance()}
    if action == "screenshot":
        image_source = payload.get("image_path") or payload.get("image_base64")
        return {"ok": True, "status": 200, "data": predict_screenshot(image_source)}
    raise ClientInputError(f"Unsupported worker action: {action!r}")


def _process_payload(payload: dict[str, Any]) -> dict[str, Any]:
    req_id = payload.get("id")
    try:
        response = handle_request(payload)
        if req_id is not None:
            response["id"] = req_id
        return response
    except ClientInputError as exc:
        out: dict[str, Any] = {"ok": False, "status": 400, "error": str(exc)}
        if req_id is not None:
            out["id"] = req_id
        return out
    except Exception as exc:
        out = {"ok": False, "status": 500, "error": str(exc)}
        if req_id is not None:
            out["id"] = req_id
        return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Independent Python ML worker for MERN MVC backend.")
    parser.add_argument("--once", help="Optional single JSON request string instead of stdio loop.")
    args = parser.parse_args()

    if args.once is not None:
        payload = json.loads(args.once)
        sys.stdout.write(json.dumps(_process_payload(payload)) + "\n")
        sys.stdout.flush()
        return

    for line in sys.stdin:
        trimmed = line.strip()
        if not trimmed:
            continue
        try:
            payload = json.loads(trimmed)
        except json.JSONDecodeError as exc:
            resp = {"ok": False, "status": 400, "error": f"Invalid JSON line: {exc}"}
        else:
            resp = _process_payload(payload)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
