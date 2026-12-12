
import pandas as pd
import joblib

from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)


# =====================================
# PROJECT PATHS
# =====================================

BASE_DIR = Path(__file__).resolve().parent

DATA_PATH = BASE_DIR / "data" / "scamshield_iiitd_indian_sms.csv"
MODEL_PATH = BASE_DIR / "models" / "message_model.pkl"


# =====================================
# LOAD DATASET
# =====================================

print("=" * 50)
print("       SCAM SHIELD - MODEL TRAINING")
print("=" * 50)

print("\nLoading Indian SMS dataset...")

if not DATA_PATH.exists():
    raise FileNotFoundError(
        f"Dataset not found: {DATA_PATH}"
    )

data = pd.read_csv(DATA_PATH)

# Check required columns
required_columns = {"message", "label"}

if not required_columns.issubset(data.columns):
    raise ValueError(
        "Dataset must contain message and label columns."
    )


# =====================================
# DATA CLEANING
# =====================================

data = data.dropna(subset=["message", "label"])

data["message"] = data["message"].astype(str).str.strip()
data["label"] = data["label"].astype(str).str.lower().str.strip()

data = data[data["label"].isin(["safe", "spam"])]
data = data[data["message"] != ""]
data = data.drop_duplicates(subset=["message"])

if data["label"].nunique() != 2:
    raise ValueError(
        "Dataset must contain both safe and spam classes."
    )

X = data["message"]
y = data["label"]


# =====================================
# DATASET INFORMATION
# =====================================

print("\nDATASET INFORMATION")
print("-" * 50)

print("Total Messages:", len(data))
print("\nClass Distribution:")
print(y.value_counts())

print("\nTraining and Testing Split:")
print("Training: 80%")
print("Testing : 20%")


# =====================================
# TRAIN TEST SPLIT
# =====================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining Records:", len(X_train))
print("Testing Records :", len(X_test))


# =====================================
# BUILD MACHINE LEARNING MODEL
# =====================================

model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
            max_features=10000,
            sublinear_tf=True
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42
        )
    )
])


# =====================================
# MODEL TRAINING
# =====================================

print("\nTraining model...")

model.fit(X_train, y_train)

print("Model training completed!")


# =====================================
# MODEL PREDICTION
# =====================================

predictions = model.predict(X_test)


# =====================================
# MODEL EVALUATION
# =====================================

accuracy = accuracy_score(y_test, predictions)

precision = precision_score(
    y_test,
    predictions,
    pos_label="spam",
    zero_division=0
)

recall = recall_score(
    y_test,
    predictions,
    pos_label="spam",
    zero_division=0
)

f1 = f1_score(
    y_test,
    predictions,
    pos_label="spam",
    zero_division=0
)


# =====================================
# DISPLAY EVALUATION RESULTS
# =====================================

print("\n")
print("=" * 50)
print("          MODEL EVALUATION RESULTS")
print("=" * 50)

print(f"\nAccuracy  : {accuracy * 100:.2f}%")
print(f"Precision : {precision * 100:.2f}%")
print(f"Recall    : {recall * 100:.2f}%")
print(f"F1-Score  : {f1 * 100:.2f}%")


# =====================================
# CLASSIFICATION REPORT
# =====================================

print("\nCLASSIFICATION REPORT")
print("-" * 50)

print(
    classification_report(
        y_test,
        predictions,
        labels=["safe", "spam"],
        target_names=["Safe", "Spam"],
        zero_division=0
    )
)


# =====================================
# CONFUSION MATRIX
# =====================================

cm = confusion_matrix(
    y_test,
    predictions,
    labels=["safe", "spam"]
)

print("\nCONFUSION MATRIX")
print("-" * 50)

print("Rows = Actual | Columns = Predicted")
print("\n             Predicted")
print("             Safe    Spam")
print(f"Actual Safe  {cm[0][0]:5d}   {cm[0][1]:5d}")
print(f"Actual Spam  {cm[1][0]:5d}   {cm[1][1]:5d}")


# =====================================
# SAVE TRAINED MODEL
# =====================================

MODEL_PATH.parent.mkdir(
    parents=True,
    exist_ok=True
)

joblib.dump(model, MODEL_PATH)

print("\n")
print("=" * 50)
print("       MODEL SAVED SUCCESSFULLY!")
print("=" * 50)

print("Model Location:", MODEL_PATH)

print("\nScam Shield training completed successfully!")
