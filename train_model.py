
import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)
from sklearn.model_selection import StratifiedKFold, cross_validate

# Project directory
BASE_DIR = Path(__file__).resolve().parent

# Dataset path
DATA_PATH = BASE_DIR / "data" / "messages.csv"

# Model save path
MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(exist_ok=True)

MODEL_PATH = MODEL_DIR / "message_model.pkl"


# 1. Load dataset
print("Loading dataset...")

data = pd.read_csv(DATA_PATH)

# 2. Validate dataset
data = data.dropna(subset=["message", "label"])

data["message"] = data["message"].astype(str).str.strip()
data["label"] = data["label"].astype(str).str.strip().str.lower()

data = data[data["message"] != ""]

if not set(data["label"].unique()).issubset({"normal", "scam"}):
    raise ValueError("Labels must be normal or scam.")

if data["label"].nunique() != 2:
    raise ValueError("Dataset must contain both normal and scam messages.")

if data["label"].value_counts().min() < 2:
    raise ValueError("At least two examples per class are required.")

print("Total messages:", len(data))
print("\nLabel distribution:")
print(data["label"].value_counts())


# 3. Separate input and output
X = data["message"]
y = data["label"]


# 4. Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))


# 5. Create ML pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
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


# 6. Train model
print("\nTraining Logistic Regression model...")

# 5-Fold Cross Validation

print("\nPerforming 5-Fold Cross Validation...")

cv = StratifiedKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

cv_results = cross_validate(
    model,
    X,
    y,
    cv=cv,
    scoring=[
        "accuracy",
        "precision_macro",
        "recall_macro",
        "f1_macro"
    ]
)

print("\nCross Validation Results:")

print(
    "Average Accuracy:",
    round(cv_results["test_accuracy"].mean() * 100, 2), "%"
)

print(
    "Average Precision:",
    round(cv_results["test_precision_macro"].mean(), 3)
)

print(
    "Average Recall:",
    round(cv_results["test_recall_macro"].mean(), 3)
)

print(
    "Average F1 Score:",
    round(cv_results["test_f1_macro"].mean(), 3)
)

model.fit(X_train, y_train)


# 7. Evaluate model
predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\nModel Accuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        zero_division=0
    )
)

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))


# 8. Save trained model
joblib.dump(model, MODEL_PATH)

print("\nModel successfully saved!")
print("Location:", MODEL_PATH)
