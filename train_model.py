"""
Leak-free training pipeline for the NetFlow Random Forest classifier.

Usage:
    python train_model.py --data netflow_prediction_data.CSV --output users/netflow.pkl
"""
import argparse
import os

import joblib
import pandas as pd
from imblearn.over_sampling import RandomOverSampler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, hamming_loss
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

DROP_COLUMNS = ['Source_IP', 'Destination_IP', 'Start_Time', 'End_Time']
TARGET_COLUMN = 'Threat_Type'


def train(data_path: str, output_path: str) -> None:
    df = pd.read_csv(data_path)
    initial_rows = len(df)

    # Drop non-predictive identifier/timestamp columns if present
    cols_to_drop = [col for col in DROP_COLUMNS if col in df.columns]
    df = df.drop(columns=cols_to_drop)

    # Remove missing values and exact duplicates BEFORE splitting to avoid data leakage
    df = df.dropna().drop_duplicates().reset_index(drop=True)
    print(f"Loaded {initial_rows} rows -> {len(df)} unique clean rows.")

    # Encode categorical columns
    encoders = {}
    for col in df.select_dtypes(include=['object', 'category']).columns:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col])
        encoders[col] = le

    X = df.drop(columns=[TARGET_COLUMN])
    y = df[TARGET_COLUMN]

    # Split BEFORE oversampling so test samples remain completely unseen
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    ros = RandomOverSampler(random_state=42)
    X_train_res, y_train_res = ros.fit_resample(X_train, y_train)

    model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    model.fit(X_train_res, y_train_res)

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    h_loss = hamming_loss(y_test, y_pred)

    print(f"\nTest Accuracy: {acc * 100:.2f}%")
    print(f"Hamming Loss : {h_loss * 100:.2f}%\n")

    target_names = (
        list(encoders[TARGET_COLUMN].classes_)
        if TARGET_COLUMN in encoders
        else None
    )
    print(classification_report(y_test, y_pred, target_names=target_names))

    os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
    joblib.dump(model, output_path)
    print(f"Model saved to: {output_path}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Train NetFlow IDS Random Forest model.')
    parser.add_argument(
        '--data',
        default='netflow_prediction_data.CSV',
        help='Path to the NetFlow CSV dataset.',
    )
    parser.add_argument(
        '--output',
        default=os.path.join('users', 'netflow.pkl'),
        help='Output path for the serialized model.',
    )
    args = parser.parse_args()
    train(args.data, args.output)
