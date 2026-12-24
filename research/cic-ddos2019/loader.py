"""Loads the CIC-DDoS2019 flow files and maps their labels to four classes."""
from __future__ import annotations

import glob
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

# ── CICFlowMeter 60-feature list ──────────────────────────────────────────────
FEATURES: list[str] = [
    'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
    'Fwd Packet Length Max', 'Fwd Packet Length Min',
    'Fwd Packet Length Mean', 'Bwd Packet Length Max',
    'Bwd Packet Length Min', 'Bwd Packet Length Mean',
    'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std',
    'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Mean', 'Fwd IAT Std',
    'Bwd IAT Mean', 'Bwd IAT Std', 'Fwd PSH Flags', 'Bwd PSH Flags',
    'Fwd URG Flags', 'Bwd URG Flags', 'Fwd Header Length',
    'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
    'Min Packet Length', 'Max Packet Length', 'Packet Length Mean',
    'Packet Length Std', 'Packet Length Variance', 'FIN Flag Count',
    'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count',
    'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count',
    'ECE Flag Count', 'Down/Up Ratio', 'Average Packet Size',
    'Avg Fwd Segment Size', 'Avg Bwd Segment Size',
    'Subflow Fwd Packets', 'Subflow Fwd Bytes', 'Subflow Bwd Packets',
    'Subflow Bwd Bytes', 'Init_Win_bytes_forward',
    'Init_Win_bytes_backward', 'act_data_pkt_fwd',
    'min_seg_size_forward', 'Active Mean', 'Active Std', 'Active Max',
    'Active Min', 'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min'
]

# ── Label mapping ──────────────────────────────────────────────────────────────
# Attack class taxonomy for ThreatMapX:
# SYN  = TCP SYN flood (T1498.001)
# UDP  = UDP volumetric + DrDoS reflection/amplification (T1498.002)
# HTTP = Direct application/service layer floods — WebDDoS, TFTP, LDAP,
#        MSSQL, NetBIOS, Portmap (T1499.003)
# Note: DrDoS_* variants use UDP reflection and belong to the UDP class.
#       Non-DrDoS application floods belong to HTTP/App class.
LABEL_MAP: dict[str, str] = {
    # Benign traffic
    'BENIGN': 'BENIGN',
    'Benign': 'BENIGN',
    'benign': 'BENIGN',
    # TCP SYN flood
    'Syn': 'SYN',
    # UDP amplification and reflection attacks (DrDoS prefix = UDP transport + reflection)
    'UDP': 'UDP',
    'UDPLag': 'UDP',
    'UDP-lag': 'UDP',
    'DrDoS_UDP': 'UDP',
    'DrDoS_DNS': 'UDP',
    'DrDoS_LDAP': 'UDP',
    'DrDoS_MSSQL': 'UDP',
    'DrDoS_NTP': 'UDP',
    'DrDoS_NetBIOS': 'UDP',
    'DrDoS_Portmap': 'UDP',
    'DrDoS_SNMP': 'UDP',
    'DrDoS_SSDP': 'UDP',
    # Application/service layer floods (direct floods targeting application services)
    'WebDDoS': 'HTTP',
    'TFTP': 'HTTP',
    'LDAP': 'HTTP',
    'MSSQL': 'HTTP',
    'NetBIOS': 'HTTP',
    'Portmap': 'HTTP',
}


def load_dataset(data_dir: str = './data/cicddos2019') -> pd.DataFrame:
    """
    Load the CIC-DDoS2019 Parquet or CSV files in data_dir.
    Returns a DataFrame with 'Attack_Type' column and dataset_type attribute.
    """
    csv_files = glob.glob(f'{data_dir}/**/*.csv', recursive=True)
    parquet_files = glob.glob(f'{data_dir}/**/*.parquet', recursive=True)
    data_files = parquet_files + csv_files

    if data_files:
        print(f'[REAL DATA] Found {len(data_files)} data file(s) ({len(parquet_files)} parquet, {len(csv_files)} csv). Loading...')
        dfs: list[pd.DataFrame] = []
        for fp in data_files:
            try:
                if fp.endswith('.parquet'):
                    df_chunk = pd.read_parquet(fp)
                else:
                    df_chunk = pd.read_csv(fp, encoding='latin-1', low_memory=False)
                # Strip whitespace from column names
                df_chunk.columns = df_chunk.columns.str.strip()
                dfs.append(df_chunk)
                print(f'  Loaded {len(df_chunk):,} rows from {Path(fp).name}')
            except Exception as e:
                print(f'  [WARN] Could not load {fp}: {e}')

        if not dfs:
            raise SystemExit(f'None of the data files in {data_dir} could be read.')

        df = pd.concat(dfs, ignore_index=True)
        print(f'[REAL DATA] Total rows before cleaning: {len(df):,}')

        # Identify label column (CIC-DDoS2019 uses ' Label' with leading space)
        label_col: Optional[str] = None
        for candidate in ['Label', ' Label', 'label']:
            if candidate in df.columns:
                label_col = candidate
                break
        if label_col is None:
            raise ValueError(
                'Could not find label column in data file. '
                f'Columns found: {list(df.columns)[:20]}'
            )

        # Print raw labels for diagnostics
        raw_labels = df[label_col].astype(str).str.strip().unique()
        print(f'[REAL DATA] Raw unique labels: {raw_labels}')

        # Map labels
        df['Attack_Type'] = df[label_col].astype(str).str.strip().map(LABEL_MAP)

        # Drop rows with unmapped labels
        unknown_before = df['Attack_Type'].isna().sum()
        if unknown_before > 0:
            unknown_labels = df.loc[df['Attack_Type'].isna(), label_col].unique()
            print(f'[WARN] Dropping {unknown_before:,} rows with unknown labels: {unknown_labels[:10]}')
        df = df[df['Attack_Type'].notna()].copy()

        print(f'\n=== CLASS DISTRIBUTION (after mapping) ===')
        print(df['Attack_Type'].value_counts())
        print(df['Attack_Type'].value_counts(normalize=True).round(3))
        print(f'==========================================\n')

        # Drop non-feature columns
        drop_cols = [label_col, 'Flow ID', 'Source IP', 'Destination IP',
                     'Source Port', 'Destination Port', 'Protocol', 'Timestamp']
        df = df.drop(columns=[c for c in drop_cols if c in df.columns], errors='ignore')

        # Keep only known features that exist in the CSV
        available_features = [f for f in FEATURES if f in df.columns]
        df = df[available_features + ['Attack_Type']].copy()

        # Replace Inf / -Inf with NaN then drop
        df.replace([np.inf, -np.inf], np.nan, inplace=True)
        df.dropna(inplace=True)

        print(f'[REAL DATA] Rows after cleaning: {len(df):,}')
        print(f'[REAL DATA] Final label distribution:\n{df["Attack_Type"].value_counts()}')
        df.attrs['dataset_type'] = 'real_cicddos2019'
        return df

    else:
        raise SystemExit(f'No data files in {data_dir}. Download them from https://www.unb.ca/cic/datasets/ddos-2019.html')
