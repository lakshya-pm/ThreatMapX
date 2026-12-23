# DDoS flow classifier on CIC-DDoS2019

This is the first version's machine learning work: a classifier that sorts network flows into SYN flood, UDP flood, application flood and normal traffic. It is kept as a separate experiment. **The live monitor does not use it**, because its 41 inputs are packet statistics (sizes, flags, timing between packets) and a web or SSH log contains none of them.

## Recorded result

From `results/metrics.json`, written by the training run on 16 April 2026 on an RTX 4060:

| Measure | Value |
|---|---|
| Model | XGBoost, isotonic calibration |
| Accuracy | 97.6% |
| Weighted F1 | 0.976 |
| F1 for SYN, UDP, application, normal | 0.994, 0.971, 0.957, 0.998 |
| Random Forest, for comparison | weighted F1 0.971 |

The run has not been repeated since. The trained model file is not in the repository.

## How to read that number

- **Random split.** Training and test flows come from the same captures, so they are very similar. A test on another day or another network would be a fairer check and would probably score lower.
- **The winner was picked on the test set.** Random Forest and XGBoost were compared on the same rows that the accuracy is reported on. That makes the result slightly optimistic.
- **The classes are a choice.** `LDAP`, `MSSQL`, `NetBIOS`, `Portmap` and `TFTP` floods are counted as "application" here, although they also travel over UDP. Another grouping would give other numbers.
- **The benign class is small in the raw data.** Read the score for each class, not only the accuracy.

## Run it again

Download the flow files from the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ddos-2019.html) into `data/cicddos2019/`, then:

```bash
cd research/cic-ddos2019
pip install pandas pyarrow scikit-learn imbalanced-learn xgboost shap joblib
python train.py          # add --cpu or --gpu to choose
```

The script used to invent random data when the files were missing. It now stops with an error instead.

## Papers read for this work

Shieh (2021), Abu Bakar (2023), Al-Turjman (2023), Chen (2023), O'Brien (2023), Patil (2023), Alashhab et al. (2024), Patel (2024), Sharma (2024), Apostu (2025), Arafat (2025), and Dong & Sarem (2020).
