"""Deterministic 1,087-feature website screenshot feature extraction and ML inference."""

from __future__ import annotations

import base64
import binascii
import re
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from PIL import Image, ImageFilter, ImageOps, UnidentifiedImageError

from src.data_pipeline import CLASS_NAMES

IMAGE_RESIZE = (32, 32)
EXPECTED_IMAGE_FEATURES = 1087
MAX_IMAGE_BYTES = 15 * 1024 * 1024


def unpack_artifact(artifact: Any) -> tuple[Any, float, list[str] | None]:
    """Unpack either a raw estimator or a model dictionary bundle."""
    if isinstance(artifact, dict) and "model" in artifact:
        estimator = artifact["model"]
        threshold = float(artifact.get("threshold", 0.5))
        columns = artifact.get("feature_columns")
        expected_columns = [str(col) for col in columns] if columns is not None else None
        return estimator, threshold, expected_columns

    expected_columns = (
        [str(col) for col in artifact.feature_names_in_]
        if hasattr(artifact, "feature_names_in_")
        else None
    )
    return artifact, 0.5, expected_columns


def _expected_feature_count(estimator: Any, expected_columns: list[str] | None) -> int | None:
    """Resolve expected input dimensionality from estimator or metadata."""
    if expected_columns is not None:
        return len(expected_columns)
    if hasattr(estimator, "n_features_in_"):
        return int(estimator.n_features_in_)
    return None


@lru_cache(maxsize=8)
def _load_joblib_cached(path_str: str, mtime_ns: int) -> tuple[Any, float, list[str] | None]:
    """Load and cache a joblib/pickle artifact keyed by path and file mtime."""
    del mtime_ns
    raw = joblib.load(path_str)
    return unpack_artifact(raw)


def load_image_artifact(path: Path) -> tuple[Any, float, list[str] | None]:
    """Load the screenshot model artifact with automatic mtime invalidation."""
    if not path.exists():
        raise FileNotFoundError(f"Model artifact not found: {path}")
    stat = path.stat()
    return _load_joblib_cached(str(path.resolve()), stat.st_mtime_ns)


def _decode_base64_image(encoded: str) -> Image.Image:
    """Decode base64 image content after validating its byte size."""
    cleaned = re.sub(r"\s+", "", encoded)
    if not cleaned:
        raise ValueError("Empty base64 image payload.")
    if len(cleaned) * 3 // 4 > MAX_IMAGE_BYTES:
        raise ValueError("Image exceeds the 15 MB size limit.")
    try:
        raw_bytes = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64-encoded image data.") from exc
    return Image.open(BytesIO(raw_bytes))


def _open_image_source(image_input: Any) -> Image.Image:
    """Decode a Path, bytes, file-like object, or base64 data URI into a PIL Image."""
    if image_input is None:
        raise ValueError("Please upload a screenshot image to analyze.")

    if isinstance(image_input, Path):
        if not image_input.exists():
            raise FileNotFoundError(f"Image file not found: {image_input}")
        return Image.open(image_input)

    if isinstance(image_input, (bytes, bytearray)):
        if len(image_input) > MAX_IMAGE_BYTES:
            raise ValueError("Image exceeds the 15 MB size limit.")
        return Image.open(BytesIO(image_input))

    if isinstance(image_input, str):
        candidate = image_input.strip()
        if not candidate:
            raise ValueError("Please upload a screenshot image to analyze.")

        if candidate.startswith("data:"):
            if "," not in candidate:
                raise ValueError("Invalid base64 image data URI.")
            _, encoded = candidate.split(",", 1)
            return _decode_base64_image(encoded)

        looks_like_path = len(candidate) < 512 and Path(candidate).exists()
        if looks_like_path:
            return Image.open(Path(candidate))

        return _decode_base64_image(candidate)

    if hasattr(image_input, "seek"):
        image_input.seek(0)
    if hasattr(image_input, "read"):
        return Image.open(image_input)

    raise ValueError("Unsupported screenshot input format.")


def extract_image_features_with_summary(image_input: Any) -> tuple[np.ndarray, dict[str, Any]]:
    """Extract the exact 1,087-value visual feature vector plus summary metrics."""
    try:
        with _open_image_source(image_input) as source:
            image = ImageOps.exif_transpose(source).convert("RGB")
    except UnidentifiedImageError as exc:
        raise ValueError("Uploaded file is not a recognized image (use PNG, JPG, WEBP, or BMP).") from exc

    width, height = image.size
    if width < 2 or height < 2:
        raise ValueError("The uploaded image is too small to analyze.")

    analysis_image = image.copy()
    analysis_image.thumbnail((1600, 1600))
    array = np.asarray(analysis_image, dtype=np.float32)

    features: list[float] = []

    # 3 color channels x 16 histogram bins = 48 values.
    for channel in range(3):
        histogram, _ = np.histogram(array[:, :, channel], bins=16, range=(0, 256))
        histogram = histogram.astype(np.float32)
        histogram /= max(float(histogram.sum()), 1.0)
        features.extend(histogram.tolist())

    # 32 x 32 grayscale pixels = 1,024 values.
    gray = image.convert("L").resize(IMAGE_RESIZE)
    gray_array = np.asarray(gray, dtype=np.float32)
    features.extend((gray_array.flatten() / 255.0).tolist())

    # 3 channels x 4 statistics = 12 values.
    for channel in range(3):
        channel_array = array[:, :, channel]
        features.extend(
            [
                float(channel_array.mean() / 255.0),
                float(channel_array.std() / 255.0),
                float(channel_array.min() / 255.0),
                float(channel_array.max() / 255.0),
            ]
        )

    # 3 final image statistics.
    edge_array = np.asarray(gray.filter(ImageFilter.FIND_EDGES), dtype=np.float32) / 255.0
    edge_density = float(edge_array.mean())
    aspect_ratio = float(min(width / height, 10.0))
    gray_contrast = float(gray_array.std() / 255.0)
    features.extend([edge_density, aspect_ratio, gray_contrast])

    vector = np.asarray(features, dtype=np.float32)

    if vector.size != EXPECTED_IMAGE_FEATURES:
        raise ValueError(
            f"Image feature extractor produced {vector.size} features; "
            f"expected {EXPECTED_IMAGE_FEATURES}."
        )

    summary = {
        "width": int(width),
        "height": int(height),
        "aspect_ratio": round(aspect_ratio, 3),
        "edge_density": round(edge_density, 4),
        "mean_brightness": round(float(gray_array.mean() / 255.0), 4),
        "grayscale_contrast": round(gray_contrast, 4),
        "feature_count": int(vector.size),
    }
    return vector, summary


def extract_image_features(image_input: Any) -> np.ndarray:
    """Return only the 1,087-value visual feature vector for a screenshot."""
    vector, _ = extract_image_features_with_summary(image_input)
    return vector


def inspect_image_model(model_path: str | Path) -> dict[str, Any]:
    """Inspect ``models/scamshield_model.pkl`` (1,087-feature image classifier)."""
    path = Path(model_path)
    if not path.exists():
        return {"available": False, "reason": f"{path.name} not found"}

    try:
        estimator, threshold, expected_columns = load_image_artifact(path)
    except Exception as exc:
        return {"available": False, "reason": f"Could not load image model: {exc}"}

    count = _expected_feature_count(estimator, expected_columns)
    if count != EXPECTED_IMAGE_FEATURES:
        return {
            "available": False,
            "reason": (
                f"Image model expects {count} features instead of {EXPECTED_IMAGE_FEATURES}"
            ),
        }

    return {
        "available": True,
        "path": str(path),
        "file_name": path.name,
        "estimator_name": type(estimator).__name__,
        "schema": "image-1087",
        "threshold": threshold,
        "feature_count": EXPECTED_IMAGE_FEATURES,
        "estimator": estimator,
        "expected_columns": expected_columns,
    }


def _risk_level(probability: float, threshold: float) -> str:
    if probability >= max(threshold, 0.70):
        return "High"
    if probability >= threshold:
        return "Elevated"
    if probability >= max(0.25, threshold * 0.65):
        return "Moderate"
    return "Low"


def analyze_screenshot_input(image_input: Any, model_path: str | Path) -> dict[str, Any]:
    """Run 1,087-feature visual extraction and ML classification on a screenshot."""
    info = inspect_image_model(model_path)
    if not info["available"]:
        raise RuntimeError(info["reason"])

    vector, summary = extract_image_features_with_summary(image_input)
    estimator = info["estimator"]
    expected_columns = info["expected_columns"]

    arr = np.asarray(vector, dtype=np.float32).reshape(1, -1)
    model_input: Any = (
        pd.DataFrame(arr, columns=expected_columns)
        if expected_columns is not None and hasattr(estimator, "feature_names_in_")
        else arr
    )

    if hasattr(estimator, "predict_proba"):
        probs = np.asarray(estimator.predict_proba(model_input))
        classes = list(getattr(estimator, "classes_", [0, 1]))
        pos_idx = classes.index(1) if 1 in classes else -1
        phishing_prob = float(np.clip(probs[0, pos_idx], 0.0, 1.0))
    else:
        pred = int(estimator.predict(model_input)[0])
        phishing_prob = 1.0 if pred == 1 else 0.0

    threshold = float(info["threshold"])
    prediction_id = int(phishing_prob >= threshold)

    signals: list[str] = []
    if phishing_prob >= threshold:
        signals.append(
            f"Visual layout matches phishing screenshot patterns above {threshold:.0%} threshold"
        )
    if summary["edge_density"] > 0.14:
        signals.append(f"High visual edge density ({summary['edge_density']:.3f})")
    if summary["aspect_ratio"] > 2.2 or summary["aspect_ratio"] < 0.45:
        signals.append(f"Unusual aspect ratio ({summary['aspect_ratio']:.2f})")

    return {
        "modality": "screenshot",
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
        "summary": summary,
    }
