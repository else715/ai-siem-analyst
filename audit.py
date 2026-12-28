"""Validate data integrity and class support before fitting any detectors."""
import json
from dataset import read_data, histogram, split

if __name__ == "__main__":
    frame, audit = read_data()
    print(json.dumps(audit))
    for key, rows in split(frame).items():
        print(key, len(rows), histogram(frame.iloc[rows]))
