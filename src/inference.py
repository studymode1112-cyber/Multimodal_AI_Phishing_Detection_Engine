"""Shared helpers for model schema validation, feature alignment, and multi-model inference."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np
import pandas as pd

from src.data_pipeline import select_model_features
from src.feature_extractor import (
    FEATURE_COLUMNS,
    evaluate_url_obfuscation_guard,
    extract_batch_features,
    extract_url_feature_frame,
    normalize_url,
)

TEXT_URL_MODEL_NAME = "Message Phishing (TF-IDF)"


def is_text_url_model(model: Any) -> bool:
    """Return True if ``model`` is a text-vectorizing pipeline expecting raw strings."""
    if getattr(model, "n_features_in_", None) is not None:
        return False
    if hasattr(model, "build_tokenizer") or hasattr(model, "vocabulary_"):
        return True
    steps = getattr(model, "steps", None)
    if steps:
        for _, step in steps:
            if hasattr(step, "build_tokenizer") or hasattr(step, "vocabulary_"):
                return True
    return False


def validate_model_schema(model: Any, model_name: str = "Model") -> None:
    """Ensure a fitted classifier matches either the 24-feature URL schema or a TF-IDF URL pipeline."""
    if not is_text_url_model(model):
        feature_count = getattr(model, "n_features_in_", None)
        if feature_count != len(FEATURE_COLUMNS):
            raise ValueError(
                f"{model_name} expects {feature_count} features, but this project uses "
                f"{len(FEATURE_COLUMNS)} URL features ({FEATURE_COLUMNS[0]}..{FEATURE_COLUMNS[-1]}). "
                "Retrain or export the model on the 24-feature schema via `python -m src.train`."
            )

        feature_names = getattr(model, "feature_names_in_", None)
        if feature_names is not None and list(feature_names) != FEATURE_COLUMNS:
            raise ValueError(
                f"{model_name} feature names/order do not match FEATURE_COLUMNS."
            )

    classes = list(getattr(model, "classes_", []))
    if 1 not in classes:
        raise ValueError(f"{model_name} does not expose phishing class 1: {classes}")

    if not hasattr(model, "predict_proba"):
        raise ValueError(f"{model_name} must implement predict_proba().")


def align_model_features(features: pd.DataFrame | Mapping[str, Any]) -> pd.DataFrame:
    """Align a DataFrame or feature dict onto the exact ordered 24-feature schema."""
    frame = pd.DataFrame([dict(features)]) if isinstance(features, Mapping) else features
    return select_model_features(frame)


def phishing_probabilities(
    model: Any,
    features: pd.DataFrame | Sequence[str] | None = None,
    urls: Sequence[str] | None = None,
) -> np.ndarray:
    """Return P(class=1) for TF-IDF or 24-feature URL models with obfuscation guards."""
    classes = list(getattr(model, "classes_", []))
    if 1 not in classes:
        raise ValueError(f"Model does not expose phishing class 1: {classes}")

    if is_text_url_model(model):
        raw_urls = urls
        if raw_urls is None and isinstance(features, (list, tuple, pd.Series)):
            raw_urls = list(features)
        if raw_urls is None:
            raise ValueError("Text URL model requires raw URL strings via `urls=`.")
        normalized_urls = [normalize_url(str(u)) for u in raw_urls]
        probabilities = np.asarray(model.predict_proba(normalized_urls))
    else:
        if features is None or not isinstance(features, pd.DataFrame):
            raise ValueError("Tabular URL model requires a DataFrame of 24 extracted URL features.")
        feature_count = getattr(model, "n_features_in_", None)
        if feature_count is not None:
            validate_model_schema(model)
            features = select_model_features(features)
        probabilities = np.asarray(model.predict_proba(features))
        normalized_urls = [normalize_url(str(u)) for u in urls] if urls is not None else None

    if probabilities.ndim != 2 or probabilities.shape[1] != len(classes):
        raise ValueError(
            "Model probability output does not match its declared classes: "
            f"shape={probabilities.shape}, classes={classes}"
        )

    result = np.asarray(probabilities[:, classes.index(1)], dtype=float)
    if normalized_urls is not None:
        feat_rows_ok = isinstance(features, pd.DataFrame) and len(normalized_urls) == len(features) and set(FEATURE_COLUMNS) <= set(features.columns)
        for idx, norm_url in enumerate(normalized_urls):
            row_feats = (
                {col: int(features.iloc[idx][col]) for col in FEATURE_COLUMNS}
                if feat_rows_ok
                else None
            )
            min_prob, _ = evaluate_url_obfuscation_guard(norm_url, row_feats)
            if min_prob > 0.0:
                result[idx] = max(result[idx], min_prob)
    return result


def load_compatible_model(model_path: str | Path, model_name: str | None = None) -> Any:
    """Load a serialized estimator (or model bundle dict) and validate its schema."""
    path = Path(model_path)
    artifact = joblib.load(path)
    label = model_name or path.stem
    if isinstance(artifact, dict):
        estimator = artifact.get("model") or artifact.get("pipeline") or artifact.get("classifier")
        if estimator is None:
            raise ValueError(f"{label} bundle does not contain a 'model' estimator.")
        saved_columns = artifact.get("feature_columns")
        if saved_columns is not None and list(saved_columns) != FEATURE_COLUMNS:
            raise ValueError(f"{label} feature_columns do not match FEATURE_COLUMNS.")
        model = estimator
    else:
        model = artifact
    validate_model_schema(model, label)
    return model


def load_project_models(
    models_dir: str | Path,
    best_model_name: str | None = None,
    include_suite: bool = False,
    include_text_models: bool = False,
) -> dict[str, Any]:
    """Load and validate compatible project URL models from ``models_dir``."""
    base_dir = Path(models_dir)
    models: dict[str, Any] = {}

    if include_text_models:
        for candidate in (base_dir / "msg_phish_model.joblib", base_dir.parent / "msg_phish_model.joblib"):
            if candidate.exists():
                models[TEXT_URL_MODEL_NAME] = load_compatible_model(candidate, TEXT_URL_MODEL_NAME)
                break

    best_path = base_dir / "best_model.joblib"
    if best_path.exists():
        label = best_model_name or "Best Model"
        if label not in models:
            models[label] = load_compatible_model(best_path, label)

    rf_path = base_dir / "random_forest.joblib"
    if rf_path.exists():
        models["Random Forest"] = load_compatible_model(rf_path, "Random Forest")

    dt_path = base_dir / "decision_tree_tuned.joblib"
    if dt_path.exists():
        models["Decision Tree (Tuned)"] = load_compatible_model(dt_path, "Decision Tree (Tuned)")

    if include_suite:
        suite_path = base_dir / "model_suite.joblib"
        if suite_path.exists():
            suite = joblib.load(suite_path)
            if isinstance(suite, dict):
                for name, est in suite.items():
                    if name not in models:
                        validate_model_schema(est, str(name))
                        models[str(name)] = est

    return models


def combine_model_probabilities(
    models: Mapping[str, Any],
    features: pd.DataFrame | Mapping[str, Any],
    weights: Mapping[str, float] | None = None,
    urls: Sequence[str] | None = None,
) -> tuple[dict[str, np.ndarray], np.ndarray]:
    """Run multiple validated URL models on shared inputs and compute ensemble P(phishing)."""
    if not models:
        raise ValueError("At least one compatible model is required.")

    aligned = align_model_features(features)
    per_model: dict[str, np.ndarray] = {}
    weighted_sum = np.zeros(len(aligned), dtype=float)
    total_weight = 0.0

    for name, model in models.items():
        validate_model_schema(model, name)
        probs = phishing_probabilities(model, aligned, urls=urls)
        per_model[name] = probs
        weight = float(weights[name]) if weights and name in weights else 1.0
        if weight < 0:
            raise ValueError(f"Model weight for {name} cannot be negative: {weight}")
        weighted_sum += weight * probs
        total_weight += weight

    if total_weight <= 0:
        raise ValueError("Sum of model weights must be positive.")

    ensemble_probs = weighted_sum / total_weight
    return per_model, ensemble_probs


def predict_urls_with_models(
    urls: str | list[str],
    models: Mapping[str, Any],
    threshold: float = 0.5,
    weights: Mapping[str, float] | None = None,
) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Extract 24 URL features once and predict across all connected models + ensemble."""
    if isinstance(urls, str):
        features = extract_url_feature_frame(urls)
        valid_urls = [urls]
        errors: list[dict[str, Any]] = []
    else:
        features, errors = extract_batch_features(urls)
        bad_idx = {err["index"] for err in errors}
        valid_urls = [u for idx, u in enumerate(urls) if idx not in bad_idx]

    if features.empty:
        return pd.DataFrame(), errors

    per_model, ensemble_probs = combine_model_probabilities(
        models, features, weights=weights, urls=valid_urls
    )
    rows: list[dict[str, Any]] = []
    for i, url in enumerate(valid_urls):
        ens_prob = float(ensemble_probs[i])
        row: dict[str, Any] = {
            "URL": url,
            "Ensemble_Phishing_Prob": ens_prob,
            "Ensemble_Prediction": int(ens_prob >= threshold),
        }
        for name, probs in per_model.items():
            row[f"{name}_Prob"] = float(probs[i])
            row[f"{name}_Pred"] = int(probs[i] >= threshold)
        rows.append(row)
    return pd.DataFrame(rows), errors
