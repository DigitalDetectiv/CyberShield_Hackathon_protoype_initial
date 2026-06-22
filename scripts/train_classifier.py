"""
scripts/train_classifier.py
════════════════════════════
Train the XGBoost malware family classifier.

You need labeled APK samples to train. Options:
  1. Download from AndroZoo (https://androzoo.uni.lu) — free with API key
  2. Use VirusShare or MalShare
  3. Use benign APKs from F-Droid (https://f-droid.org)

Usage:
  # With a CSV of already-extracted features:
  python scripts/train_classifier.py --from-csv data/features.csv

  # Extract features from a directory of labeled APKs:
  python scripts/train_classifier.py --apk-dir /path/to/apks --labels labels.json

Labels JSON format:
  {"com.evil.bank.apk": "Banking Trojan", "good_app.apk": "Benign", ...}
"""
import sys
import json
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import numpy as np
import pandas as pd
from loguru import logger


LABEL_CLASSES = [
    "Banking Trojan", "Spyware", "SMS Fraud",
    "Remote Access Trojan (RAT)", "Benign",
]


def extract_from_apks(apk_dir: str, labels_path: str) -> tuple[np.ndarray, np.ndarray]:
    """Extract features from a directory of APKs with a labels JSON."""
    from analysis.static.static_analyzer import run_static_analysis
    from intelligence.ml_classifier import extract_features

    labels_map = json.loads(Path(labels_path).read_text())
    X_rows, y_rows = [], []

    for apk_file in Path(apk_dir).glob("*.apk"):
        label = labels_map.get(apk_file.name)
        if label is None:
            logger.warning(f"No label for {apk_file.name} — skipping")
            continue
        if label not in LABEL_CLASSES:
            logger.warning(f"Unknown label '{label}' for {apk_file.name} — skipping")
            continue
        try:
            logger.info(f"Processing {apk_file.name} → {label}")
            static = run_static_analysis(str(apk_file))
            X_rows.append(extract_features(static))
            y_rows.append(LABEL_CLASSES.index(label))
        except Exception as e:
            logger.error(f"Failed on {apk_file.name}: {e}")

    return np.array(X_rows), np.array(y_rows)


def train_and_save(X: np.ndarray, y: np.ndarray, models_dir: Path):
    """Train XGBoost and save model + label file."""
    from xgboost import XGBClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report
    import joblib

    logger.info(f"Training on {len(X)} samples, {len(np.unique(y))} classes")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        use_label_encoder=False,
        eval_metric="mlogloss",
        random_state=42,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    label_names = [LABEL_CLASSES[i] for i in sorted(np.unique(y))]
    logger.info("\n" + classification_report(y_test, y_pred, target_names=label_names))

    models_dir.mkdir(parents=True, exist_ok=True)
    model_path  = models_dir / "classifier.pkl"
    labels_path = models_dir / "labels.json"

    joblib.dump(clf, model_path)
    labels_path.write_text(json.dumps(LABEL_CLASSES))

    logger.success(f"Model saved: {model_path}")
    logger.success(f"Labels saved: {labels_path}")
    return clf


def main():
    parser = argparse.ArgumentParser(description="Train CyberShield ML classifier")
    parser.add_argument("--apk-dir",    help="Directory of labeled APK files")
    parser.add_argument("--labels",     help="JSON file: filename → label")
    parser.add_argument("--from-csv",   help="CSV with pre-extracted features + 'label' column")
    parser.add_argument("--models-dir", default="data/models", help="Output directory")
    args = parser.parse_args()

    models_dir = Path(args.models_dir)

    if args.from_csv:
        # Load pre-extracted features
        df = pd.read_csv(args.from_csv)
        if "label" not in df.columns:
            logger.error("CSV must have a 'label' column")
            sys.exit(1)
        y = np.array([LABEL_CLASSES.index(l) for l in df["label"]])
        X = df.drop(columns=["label"]).values.astype(np.float32)
    elif args.apk_dir and args.labels:
        X, y = extract_from_apks(args.apk_dir, args.labels)
    else:
        logger.error("Provide either --from-csv or both --apk-dir and --labels")
        parser.print_help()
        sys.exit(1)

    if len(X) < 10:
        logger.error(f"Too few samples ({len(X)}). Need at least 10.")
        sys.exit(1)

    train_and_save(X, y, models_dir)


if __name__ == "__main__":
    main()
