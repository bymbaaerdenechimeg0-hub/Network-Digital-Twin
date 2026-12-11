
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data/raw"

files = sorted(RAW.glob("*.csv"))

print("=== RAW DATA INSPECTION ===")
print("Total CSV files:", len(files))

for file in files:

    print("\n" + "=" * 70)
    print("File:", file.name)
    print("Size (MB):", round(
        file.stat().st_size / 1024**2, 3
    ))

    try:
        df = pd.read_csv(
            file,
            nrows=5,
            sep=None,
            engine="python"
        )

        print("Number of columns:", len(df.columns))

        print("\nColumn names:")
        for column in df.columns:
            print(" -", column)

        print("\nFirst 5 rows:")
        print(df.to_string(index=False))

        print("\nSample data types:")
        print(df.dtypes)

    except Exception as e:
        print("Error:", e)

print("\n=== INSPECTION COMPLETED ===")
