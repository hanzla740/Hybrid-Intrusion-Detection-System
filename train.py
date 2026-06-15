import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score

# Load data
X_train, X_test, y_train, y_test = joblib.load("data/dataset.pkl")

# 🔥 MODEL (with imbalance fix)
model = RandomForestClassifier(
    n_estimators=120,
    class_weight="balanced",
    n_jobs=-1
)

model.fit(X_train, y_train)

# Predictions
y_pred = model.predict(X_test)

# Evaluation
print("\nConfusion Matrix:\n", confusion_matrix(y_test, y_pred))

print("\nClassification Report:\n", classification_report(y_test, y_pred))

print("F1 Score (macro):", f1_score(y_test, y_pred, average="macro"))

# Save model
joblib.dump(model, "model/model.pkl")

print("✅ Model trained and saved")