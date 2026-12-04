"""Dataset loading, feature auditing, cleaning, and leakage-free splitting."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd
from sklearn.model_selection import train_test_split

from src.feature_extractor import FEATURE_COLUMNS

TARGET_COLUMN = "CLASS_LABEL"
CLASS_NAMES = {0: "Legitimate", 1: "Phishing"}
ROOT_DIR = Path(__file__).resolve().parent.parent

DROPPED_FEATURE_GROUPS: dict[str, dict[str, Any]] = {
    "target_leakage": {
        "reason": "Sequential row ID strictly ordered by class (1-5000=Phishing, 5001-10000=Legitimate).",
        "columns": ["id"],
    },
    "zero_variance": {
        "reason": "Constant value (0) across all 10,000 rows; carries zero predictive information.",
        "columns": ["HttpsInHostname"],
    },
    "html_dom_js_unavailable_from_url": {
        "reason": (
            "Webpage HTML/DOM/JavaScript features originally extracted via headless Selenium crawling. "
            "Cannot be reliably extracted from a URL alone and fail on offline, expired, or bot-protected links."
        ),
        "columns": [
            "PctExtHyperlinks",
            "PctExtResourceUrls",
            "ExtFavicon",
            "InsecureForms",
            "RelativeFormAction",
            "ExtFormAction",
            "AbnormalFormAction",
            "PctNullSelfRedirectHyperlinks",
            "FrequentDomainNameMismatch",
            "FakeLinkInStatusBar",
            "RightClickDisabled",
            "PopUpWindow",
            "SubmitInfoToEmail",
            "IframeOrFrame",
            "MissingTitle",
            "ImagesOnlyInForm",
            "PctExtResourceUrlsRT",
            "AbnormalExtFormActionR",
            "ExtMetaScriptLinkRT",
            "PctExtNullSelfRedirectHyperlinksRT",
        ],
    },
    "proprietary_or_undisclosed": {
        "reason": (
            "Relies on proprietary/undisclosed external brand lists or Markov/dictionary randomness models "
            "that are not publicly standardized for deterministic URL extraction."
        ),
        "columns": ["RandomString", "EmbeddedBrandName"],
    },
    "temporal_collection_bias": {
        "reason": (
            "In this 2015-2017 benchmark, 99.64% of legitimate URLs had NoHttps=1 (HTTP), creating an "
            "inverted bias where modern HTTPS URLs are penalized as phishing."
        ),
        "columns": ["NoHttps"],
    },
}


def get_dropped_columns() -> list[str]:
    """Return flat list of all excluded dataset columns."""
    cols: list[str] = []
    for group in DROPPED_FEATURE_GROUPS.values():
        cols.extend(group["columns"])
    return cols


def select_model_features(df: pd.DataFrame) -> pd.DataFrame:
    """Keep exactly the ordered 24 URL features used by training and inference.

    Extra dataset columns are intentionally discarded; missing required URL
    features are an error because filling or inventing them would change the
    model's input semantics.
    """
    missing = [column for column in FEATURE_COLUMNS if column not in df.columns]
    if missing:
        raise ValueError(f"Input is missing required URL features: {missing}")
    return df.loc[:, FEATURE_COLUMNS].copy()


def load_and_clean_dataset(
    csv_path: str | Path = ROOT_DIR / "dataset6.csv",
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load raw CSV, audit schema/quality, drop unusable columns, and deduplicate."""
    raw_df = pd.read_csv(csv_path)

    expected_all = set(FEATURE_COLUMNS) | set(get_dropped_columns()) | {TARGET_COLUMN}
    missing_expected = sorted(expected_all - set(raw_df.columns))
    if missing_expected:
        raise ValueError(f"Dataset missing expected columns: {missing_expected}")

    missing_values = int(raw_df.isnull().sum().sum())
    full_row_duplicates = int(raw_df.drop(columns=["id"]).duplicated().sum())

    # Base conflict detection and deduplication on the exact model input space.
    # Dropped HTML/browser columns must not allow identical 24-feature vectors
    # into both train and test, and contradictory labels are not learnable.
    clean_df = select_model_features(raw_df)
    clean_df[TARGET_COLUMN] = raw_df[TARGET_COLUMN]
    label_counts = clean_df.groupby(FEATURE_COLUMNS, dropna=False)[TARGET_COLUMN].nunique()
    conflicting_groups = label_counts[label_counts > 1]
    feature_index = pd.MultiIndex.from_frame(clean_df[FEATURE_COLUMNS])
    conflicting_mask = feature_index.isin(conflicting_groups.index)
    conflicting_rows_removed = int(conflicting_mask.sum())
    conflict_free_df = clean_df.loc[~conflicting_mask].copy()
    model_feature_duplicates_removed = int(
        conflict_free_df.duplicated(subset=FEATURE_COLUMNS).sum()
    )
    clean_df = conflict_free_df.drop_duplicates(subset=FEATURE_COLUMNS).reset_index(drop=True)

    audit_report: dict[str, Any] = {
        "raw_rows": int(raw_df.shape[0]),
        "raw_columns": int(raw_df.shape[1]),
        "missing_values": missing_values,
        "full_source_row_duplicates": full_row_duplicates,
        "model_feature_duplicates_removed": model_feature_duplicates_removed,
        "conflicting_feature_groups": int(len(conflicting_groups)),
        "conflicting_feature_rows_removed": conflicting_rows_removed,
        "clean_rows": int(clean_df.shape[0]),
        "kept_feature_count": len(FEATURE_COLUMNS),
        "dropped_column_count": len(get_dropped_columns()),
        "raw_class_counts": {int(k): int(v) for k, v in raw_df[TARGET_COLUMN].value_counts().items()},
        "clean_class_counts": {int(k): int(v) for k, v in clean_df[TARGET_COLUMN].value_counts().items()},
        "dropped_feature_groups": DROPPED_FEATURE_GROUPS,
    }
    return clean_df, audit_report


def get_train_test_split(
    clean_df: pd.DataFrame,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
    """Create a reproducible stratified train/holdout-test split."""
    X = select_model_features(clean_df)
    y = clean_df[TARGET_COLUMN]
    return train_test_split(X, y, test_size=test_size, random_state=random_state, stratify=y)
