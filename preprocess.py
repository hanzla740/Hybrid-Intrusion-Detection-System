import pandas as pd
import joblib

# Load datasets
train_df = pd.read_csv("data/Monday-WorkingHours.pcap_ISCX.csv")
test_df = pd.read_csv("data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")

# Clean function
def clean(df):
    df.columns = df.columns.str.strip()
    df = df.replace([float('inf'), -float('inf')], 0)
    df = df.dropna()
    return df

train_df = clean(train_df)
test_df = clean(test_df)

# 🔥 MULTI-CLASS LABEL ENCODING (CORRECT)
train_df['Label'] = train_df['Label'].astype('category')

# Save mapping
label_map = dict(enumerate(train_df['Label'].cat.categories))
joblib.dump(label_map, "model/labels.pkl")

# Encode train labels
train_df['Label'] = train_df['Label'].cat.codes

# Apply same mapping to test
reverse_map = {v: k for k, v in label_map.items()}
test_df['Label'] = test_df['Label'].map(reverse_map)

# Remove unknown labels
test_df = test_df.dropna()
test_df['Label'] = test_df['Label'].astype(int)

# FEATURES (consistent with live system)
features = [
    'Total Fwd Packets',
    'Total Backward Packets',
    'Flow Duration',
    'Total Length of Fwd Packets',
    'Flow Bytes/s',
    'Fwd Packet Length Mean',
    'Bwd Packet Length Mean'
]

X_train = train_df[features]
y_train = train_df['Label']

X_test = test_df[features]
y_test = test_df['Label']

# SCALE
from sklearn.preprocessing import StandardScaler
scaler = StandardScaler()

X_train = scaler.fit_transform(X_train)
X_test = scaler.transform(X_test)

# SAVE
joblib.dump((X_train, X_test, y_train, y_test), "data/dataset.pkl")
joblib.dump(scaler, "model/scaler.pkl")

print("✅ Preprocessing DONE")